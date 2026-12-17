package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"github.com/deweysasser/authority-service/internal/client"
	"github.com/deweysasser/authority-service/internal/workflow"
)

// Clock skew tolerated on a task's validity against the local limit.
const skew = time.Minute

// Options configure an Executor.
type Options struct {
	API       *client.Client
	Config    *Config
	Types     map[string]workflow.Type // by instance; built from Config if nil
	StateDir  string
	Now       func() time.Time
	Log       zerolog.Logger
	Version   string
	Wait      time.Duration // long-poll wait (default 30s)
	Heartbeat time.Duration // default 30s
	Deadline  time.Duration // deadline check interval (default 1s)
	// GrantPage is the page size asked of GET /executor/{id}/grants
	// (0: the server's default). Reconcile always reads every page.
	GrantPage int
}

// Executor runs tasks for its configured instances.
type Executor struct {
	o     Options
	id    string
	state *State
	locks map[string]*sync.Mutex

	verifiers evidenceVerifiers

	// retryAt backs off deadline revokes that keep failing (RunDeadlines
	// runs every second): grant id -> next try and current delay.
	retryAt map[string]deadlineRetry
}

type deadlineRetry struct {
	at    time.Time
	delay time.Duration
}

// maxDeadlineBackoff caps the wait between retries of a failing deadline
// revoke.
const maxDeadlineBackoff = 5 * time.Minute

// New prepares an executor: it loads state, builds instances and learns
// its id from the server.
func New(ctx context.Context, o Options) (*Executor, error) {
	if o.Config == nil || o.API == nil {
		return nil, errors.New("executor: Config and API are required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Wait <= 0 {
		o.Wait = 30 * time.Second
	}
	if o.Heartbeat <= 0 {
		o.Heartbeat = 30 * time.Second
	}
	if o.Deadline <= 0 {
		o.Deadline = time.Second
	}
	st, err := LoadState(o.StateDir)
	if err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	if o.Types == nil {
		if o.Types, err = o.Config.Build(o.StateDir, o.Now); err != nil {
			return nil, err
		}
	}
	e := &Executor{o: o, state: st, locks: map[string]*sync.Mutex{}, retryAt: map[string]deadlineRetry{}}
	for name := range o.Types {
		e.locks[name] = &sync.Mutex{}
	}
	return e, nil
}

// State exposes the local grant state (tests, status).
func (e *Executor) State() *State { return e.state }

func (e *Executor) whoami(ctx context.Context) error {
	if e.id != "" {
		return nil
	}
	me, err := e.o.API.Me(ctx)
	if err != nil {
		return err
	}
	if me.Kind != "executor" {
		return fmt.Errorf("the token is a %s token, not an executor's", me.Kind)
	}
	if me.State != "active" {
		return fmt.Errorf("executor %s is %s: an admin must approve it", me.Name, me.State)
	}
	e.id = me.ID
	return nil
}

func (e *Executor) instances() []string {
	out := make([]string, 0, len(e.o.Types))
	for n := range e.o.Types {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Run claims and runs tasks, revokes at deadlines and reconciles until ctx
// ends. Deadlines are enforced even while the server is unreachable.
func (e *Executor) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); e.deadlineLoop(ctx) }()
	go func() { defer wg.Done(); e.reconcileLoop(ctx) }()
	for name, typ := range e.o.Types {
		if srv, ok := typ.(workflow.Server); ok {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := srv.Serve(ctx); err != nil && ctx.Err() == nil {
					e.o.Log.Error().Err(err).Str("instance", name).Msg("instance server stopped")
				}
			}()
		}
	}
	backoff := time.Second
	for ctx.Err() == nil {
		_, err := e.Step(ctx, e.o.Wait)
		if err == nil {
			backoff = time.Second
			continue
		}
		if ctx.Err() != nil {
			break
		}
		e.o.Log.Warn().Err(err).Dur("retry_in", backoff).Msg("claim failed")
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
	wg.Wait()
	return nil
}

func (e *Executor) deadlineLoop(ctx context.Context) {
	t := time.NewTicker(e.o.Deadline)
	defer t.Stop()
	for {
		e.RunDeadlines(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (e *Executor) reconcileLoop(ctx context.Context) {
	t := time.NewTicker(e.o.Config.ReconcileInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := e.Reconcile(ctx); err != nil && ctx.Err() == nil {
			e.o.Log.Warn().Err(err).Msg("reconcile")
		}
	}
}

// Step claims one task (waiting up to wait) and runs it. It reports
// whether there was a task.
func (e *Executor) Step(ctx context.Context, wait time.Duration) (bool, error) {
	if err := e.whoami(ctx); err != nil {
		return false, err
	}
	var t workflow.Task
	path := fmt.Sprintf("/executor/%s/tasks?wait=%s", url.PathEscape(e.id), wait)
	if err := e.o.API.Do(ctx, "POST", path, map[string]any{"instances": e.instances(), "version": e.o.Version}, &t); err != nil {
		return false, err
	}
	if t.LeaseID == "" {
		return false, nil
	}
	e.handle(ctx, t)
	return true, nil
}

func (e *Executor) handle(ctx context.Context, t workflow.Task) {
	log := e.o.Log.With().Str("kind", t.Kind).Str("instance", t.Instance).Str("grant", t.GrantID).Logger()
	tctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var lost atomic.Bool
	go e.heartbeat(tctx, t.LeaseID, log, func() { lost.Store(true); cancel() })

	out, err := e.run(tctx, t)
	if lost.Load() {
		// The server gave the task to someone else (we stalled past the
		// lease). Whatever we did is not ours to report or undo here: the
		// new holder runs it again, and reconcile and the local deadline
		// take back anything stray.
		log.Warn().Err(err).Msg("lease lost; task abandoned")
		return
	}
	lease := "/lease/" + url.PathEscape(t.LeaseID)
	if err != nil {
		retry := !workflow.IsPermanent(err)
		log.Warn().Err(err).Bool("retryable", retry).Msg("task failed")
		if rerr := e.o.API.Do(ctx, "POST", lease+"/failure", workflow.Failure{Reason: err.Error(), Retryable: retry}, nil); rerr != nil {
			log.Warn().Err(rerr).Msg("reporting the failure")
		}
		return
	}
	if rerr := e.o.API.Do(ctx, "PUT", lease+"/result", out, nil); rerr != nil {
		// The work is done and idempotent; a lost lease means it runs again.
		log.Warn().Err(rerr).Msg("reporting the result")
		return
	}
	log.Info().Msg("task done")
}

// heartbeat extends the lease until ctx ends; if the server says the lease
// is gone (410), it calls lost, which stops the task.
func (e *Executor) heartbeat(ctx context.Context, lease string, log zerolog.Logger, lost func()) {
	t := time.NewTicker(e.o.Heartbeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := e.o.API.Do(ctx, "POST", "/lease/"+url.PathEscape(lease)+"/heartbeat", nil, nil)
		var ce *client.Error
		if errors.As(err, &ce) && ce.Status == http.StatusGone {
			lost()
			return
		}
		if err != nil && ctx.Err() == nil {
			log.Warn().Err(err).Msg("heartbeat")
		}
	}
}

// run checks local limits and runs the task on its instance.
func (e *Executor) run(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	typ, ok := e.o.Types[t.Instance]
	cfg := e.o.Config.Instances[t.Instance]
	if !ok {
		return workflow.Outcome{}, workflow.Permanentf("instance %q is not configured on this executor", t.Instance)
	}
	if cfg.Type != "" && cfg.Type != t.Type {
		return workflow.Outcome{}, workflow.Permanentf("instance %q is %s here, not %s", t.Instance, cfg.Type, t.Type)
	}
	now := e.o.Now()
	if t.Kind != workflow.KindRevoke {
		switch {
		case t.ValidUntil == nil:
			return workflow.Outcome{}, workflow.Permanentf("no valid_until: this executor grants nothing open-ended")
		case !t.ValidUntil.After(now):
			return workflow.Outcome{}, workflow.Permanentf("the approval has already ended")
		case cfg.MaxDuration > 0 && t.ValidUntil.Sub(now) > cfg.MaxDuration+skew:
			return workflow.Outcome{}, workflow.Permanentf("validity %s is over this executor's limit of %s",
				t.ValidUntil.Sub(now).Round(time.Second), cfg.MaxDuration)
		}
	}
	if t.Kind != workflow.KindRevoke && cfg.Evidence != nil {
		v, err := e.verifiers.get(ctx, cfg.Evidence)
		if err != nil {
			return workflow.Outcome{}, err // retryable: the IdP may be back soon
		}
		if err := verifyEvidence(ctx, v, cfg.Evidence, t); err != nil {
			return workflow.Outcome{}, err
		}
	}
	mu := e.locks[t.Instance]
	mu.Lock()
	defer mu.Unlock()
	switch t.Kind {
	case workflow.KindGrant, workflow.KindUpdate:
		// Record the deadline before touching anything: a grant that fails
		// halfway (one host done, the next unreachable) is still revoked
		// on this executor's clock if the server is gone. What was
		// installed before is kept until the type reports anew (exec
		// scripts revoke from it); anything a failed update reached beyond
		// it is removed by reconcile (and sshkeys' expiry-time).
		installed := t.Installed
		if prev, known := e.state.Get(t.GrantID); known && len(installed) == 0 {
			installed = prev.Installed
		}
		if err := e.state.Put(t.GrantID, LocalGrant{Instance: t.Instance, RequestID: t.RequestID,
			ValidUntil: *t.ValidUntil, Installed: installed}); err != nil {
			return workflow.Outcome{}, fmt.Errorf("saving state: %w", err)
		}
		var out workflow.Outcome
		var err error
		if t.Kind == workflow.KindGrant {
			out, err = typ.Grant(ctx, t)
		} else {
			out, err = typ.Update(ctx, t)
		}
		if err != nil {
			return workflow.Outcome{}, err
		}
		// Remember what was installed: the deadline holds even if
		// reporting fails.
		if err := e.state.Put(t.GrantID, LocalGrant{Instance: t.Instance, RequestID: t.RequestID,
			ValidUntil: *t.ValidUntil, Installed: out.Installed}); err != nil {
			return workflow.Outcome{}, fmt.Errorf("saving state: %w", err)
		}
		return out, nil
	case workflow.KindRevoke:
		g, known := e.state.Get(t.GrantID)
		if known && g.Instance != t.Instance {
			return workflow.Outcome{}, workflow.Permanentf("grant %s belongs to instance %s here, not %s", t.GrantID,
				g.Instance, t.Instance)
		}
		if len(t.Installed) == 0 && known {
			t.Installed = g.Installed
		}
		if err := typ.Revoke(ctx, t); err != nil {
			return workflow.Outcome{}, err
		}
		return workflow.Outcome{}, e.state.Delete(t.GrantID)
	}
	return workflow.Outcome{}, workflow.Permanentf("unknown task kind %q", t.Kind)
}

// RunDeadlines revokes, on the executor's own clock, every grant whose
// valid_until has passed (layer 2: works without the server).
// Failing revokes back off up to maxDeadlineBackoff. Not safe to call
// concurrently (the deadline loop is its one caller).
func (e *Executor) RunDeadlines(ctx context.Context) {
	now := e.o.Now()
	for id, g := range e.state.Due(now) {
		typ, ok := e.o.Types[g.Instance]
		if !ok {
			continue
		}
		if r, ok := e.retryAt[id]; ok && now.Before(r.at) {
			continue
		}
		mu := e.locks[g.Instance]
		mu.Lock()
		err := typ.Revoke(ctx, workflow.Task{Kind: workflow.KindRevoke, GrantID: id, RequestID: g.RequestID,
			Instance: g.Instance, Installed: g.Installed})
		mu.Unlock()
		log := e.o.Log.With().Str("instance", g.Instance).Str("grant", id).Logger()
		if err != nil {
			r := e.retryAt[id]
			r.delay = min(max(2*r.delay, 5*time.Second), maxDeadlineBackoff)
			r.at = now.Add(r.delay)
			e.retryAt[id] = r
			log.Error().Err(err).Dur("retry_in", r.delay).Msg("deadline revoke failed; retrying")
			continue
		}
		delete(e.retryAt, id)
		if err := e.state.Delete(id); err != nil {
			log.Error().Err(err).Msg("saving state")
		}
		log.Info().Str("event", "grant.deadline").Msg("revoked at deadline")
	}
}

// Reconcile removes, per instance, whatever is installed without a live
// grant. If the server can't be asked, nothing is removed.
func (e *Executor) Reconcile(ctx context.Context) error {
	if err := e.whoami(ctx); err != nil {
		return err
	}
	var errs []error
	for _, name := range e.instances() {
		if err := e.reconcileInstance(ctx, name); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// reconcileListTimeout bounds one reconcile's listing of the server's grants.
const reconcileListTimeout = 2 * time.Minute

// reconcileInstance removes what the server doesn't list as active. A
// grant installed while the list was fetched is in local state and kept.
func (e *Executor) reconcileInstance(ctx context.Context, name string) error {
	// List outside the instance lock, so a slow server can't hold up
	// grants and deadline revokes; grants this executor records while the
	// list is fetched count as active.
	before := map[string]bool{}
	for id := range e.state.Snapshot() {
		before[id] = true
	}
	active := map[string]bool{}
	now := e.o.Now()
	lctx, cancel := context.WithTimeout(ctx, reconcileListTimeout)
	defer cancel()
	path := fmt.Sprintf("/executor/%s/grants?instance=%s", url.PathEscape(e.id), url.QueryEscape(name))
	if e.o.GrantPage > 0 {
		path += fmt.Sprintf("&limit=%d", e.o.GrantPage)
	}
	err := e.o.API.All(lctx, path, func(raw json.RawMessage) error {
		var page struct {
			Grants []workflow.ActiveGrant `json:"grants"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, g := range page.Grants {
			switch g.State {
			case workflow.StateProvisioning, workflow.StateActive, workflow.StateUpdating:
			default:
				continue // failed or revoking: nothing should stay installed
			}
			if g.ValidUntil != nil && !g.ValidUntil.After(now) {
				continue
			}
			active[g.GrantID] = true
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("listing grants: %w", err)
	}
	mu := e.locks[name]
	mu.Lock()
	defer mu.Unlock()
	for id, g := range e.state.Snapshot() {
		if g.Instance == name && !before[id] {
			active[id] = true
		}
	}
	removed, err := e.o.Types[name].Reconcile(ctx, active)
	if err != nil {
		return err
	}
	// Forget local records only for what reconcile removed; any other
	// record keeps its deadline (an expired one is the deadline loop's).
	gone := map[string]bool{}
	for _, id := range removed {
		gone[id] = true
	}
	for id, g := range e.state.Snapshot() {
		if g.Instance == name && gone[id] {
			if err := e.state.Delete(id); err != nil {
				return err
			}
		}
	}
	if len(removed) > 0 {
		e.o.Log.Warn().Str("event", "grant.reconcile").Str("instance", name).Strs("removed", removed).
			Msg("removed grants with no active approval")
	}
	return nil
}
