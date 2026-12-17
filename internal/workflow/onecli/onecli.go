// Package onecli implements the "onecli" workflow type (spec §9.5): it
// gives an agent's existing OneCLI agent session access to allow-listed
// OneCLI services (secrets) and takes it away again.
//
// The OneCLI model (docs/research/onecli.md) is a plain
// AgentSessionAccess(session, service) row: no expiry, no label, no tag.
// So:
//
//   - The requester is mapped to a session id by the instance's
//     `sessions` table, never from the request.
//   - Expiry relies on the executor deadline and server lapse (layers 2
//     and 3); Caps reports no native expiry.
//   - Reconcile can't tell grants apart by tag. It treats every
//     allow-listed service attached to a mapped session as owned by this
//     executor: anything not covered by an active grant is removed,
//     including a service someone attached to a mapped session by hand.
//     That is intended. Which services active grants cover is known from
//     a small ledger in StateDir (grant id -> session + services), written
//     before the access is changed and dropped on revoke.
//   - Access rows aren't reference counted, so two grants giving the same
//     session the same service share one row. Revoking one grant leaves a
//     service another ledger entry for the same session still covers.
package onecli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/deweysasser/authority-service/internal/workflow"
)

// TypeName is the registered workflow type.
const TypeName = "onecli"

// DefaultTimeout bounds one API request.
const DefaultTimeout = 30 * time.Second

// Config is the instance's type-specific configuration.
type Config struct {
	URL       string            `yaml:"url"`        // API base, e.g. https://onecli.internal:10256
	TokenFile string            `yaml:"token_file"` // managing key (oc_key_…); not group/world readable
	Services  map[string]string `yaml:"services"`   // allowlist: scope secret name -> OneCLI service id
	Sessions  map[string]string `yaml:"sessions"`   // identity mapping: requester name -> agent session id
	Timeout   string            `yaml:"timeout"`    // per request; default 30s
	CAFile    string            `yaml:"ca_file"`    // optional PEM bundle to trust instead of system roots
	AllowHTTP bool              `yaml:"allow_http"` // permit an http:// url (tests only)
}

// Installed is the non-secret record of a grant.
type Installed struct {
	Session  string   `json:"session"`
	Services []string `json:"services"`
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

func init() {
	workflow.Register(TypeName, func(env workflow.Env) (workflow.Type, error) { return New(env) })
}

// OneCLI is a configured onecli instance.
type OneCLI struct {
	instance string
	cfg      Config
	api      *client
	state    string
	now      func() time.Time
	allowed  map[string]bool // allow-listed service ids
	owned    map[string]bool // mapped session ids
	mu       sync.Mutex
}

// New builds an instance from env, validating its config strictly.
func New(env workflow.Env) (*OneCLI, error) {
	var cfg Config
	if env.Decode != nil {
		if err := env.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("%s: config: %w", TypeName, err)
		}
	}
	o := &OneCLI{instance: env.Instance, cfg: cfg, state: env.StateDir, now: env.Now,
		allowed: map[string]bool{}, owned: map[string]bool{}}
	if o.now == nil {
		o.now = time.Now
	}
	if err := o.validate(); err != nil {
		return nil, fmt.Errorf("%s %s: %w", TypeName, env.Instance, err)
	}
	return o, nil
}

func (o *OneCLI) validate() error {
	c := &o.cfg
	if o.state == "" {
		return errors.New("no state directory")
	}
	timeout := DefaultTimeout
	if c.Timeout != "" {
		d, err := time.ParseDuration(c.Timeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("timeout: bad duration %q", c.Timeout)
		}
		timeout = d
	}
	if len(c.Services) == 0 {
		return errors.New("services: at least one service is required")
	}
	for name, id := range c.Services {
		if name == "" || strings.ContainsAny(name, " \t\r\n") {
			return fmt.Errorf("services: bad name %q", name)
		}
		if !idRE.MatchString(id) {
			return fmt.Errorf("services: %s: bad service id %q", name, id)
		}
		o.allowed[id] = true
	}
	if len(c.Sessions) == 0 {
		return errors.New("sessions: at least one requester mapping is required")
	}
	for name, id := range c.Sessions {
		if name == "" {
			return errors.New("sessions: empty requester name")
		}
		if !idRE.MatchString(id) {
			return fmt.Errorf("sessions: %s: bad session id %q", name, id)
		}
		o.owned[id] = true
	}
	api, err := newClient(c.URL, c.TokenFile, c.CAFile, c.AllowHTTP, timeout)
	if err != nil {
		return err
	}
	o.api = api
	return nil
}

// Caps implements workflow.Type.
func (o *OneCLI) Caps() workflow.Caps {
	return workflow.Caps{NativeExpiry: false, EarlyEnd: workflow.EarlyEndYes}
}

// desired maps t to the session and service ids it should have, enforcing
// the instance's local limits.
func (o *OneCLI) desired(t workflow.Task) (Installed, error) {
	if t.GrantID == "" || strings.ContainsAny(t.GrantID, " \t\r\n") {
		return Installed{}, workflow.Permanentf("bad grant id %q", t.GrantID)
	}
	session, ok := o.cfg.Sessions[t.Requester.Name]
	if !ok {
		return Installed{}, workflow.Permanentf("requester %q has no OneCLI session mapping on this instance", t.Requester.Name)
	}
	names := workflow.Strings(t.Scope, "secrets")
	if len(names) == 0 {
		return Installed{}, workflow.Permanentf("no secrets in scope")
	}
	var ids []string
	for _, n := range names {
		id, ok := o.cfg.Services[n]
		if !ok {
			return Installed{}, workflow.Permanentf("secret %q is not allowed on this instance", n)
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return Installed{Session: session, Services: slices.Compact(ids)}, nil
}

// previous is what the grant may hold: t.Installed and its ledger entry.
// Only sessions and services this instance can own are kept, so a forged
// Installed can't make it remove anything else.
func (o *OneCLI) previous(installed json.RawMessage, led ledger, grantID string) []Installed {
	var out []Installed
	add := func(in Installed, trusted bool) {
		if in.Session == "" || !idRE.MatchString(in.Session) {
			return
		}
		if !trusted && !o.owned[in.Session] && !led.hasSession(in.Session) {
			return
		}
		var svcs []string
		for _, s := range in.Services {
			if idRE.MatchString(s) && (trusted || o.allowed[s] || led.hasService(in.Session, s)) {
				svcs = append(svcs, s)
			}
		}
		if len(svcs) > 0 {
			out = append(out, Installed{Session: in.Session, Services: svcs})
		}
	}
	if e, ok := led[grantID]; ok {
		add(e, true)
	}
	var in Installed
	if len(installed) > 0 && json.Unmarshal(installed, &in) == nil {
		add(in, false)
	}
	return out
}

// apply makes the grant hold exactly t's services on t's session.
func (o *OneCLI) apply(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	want, err := o.desired(t)
	if err != nil {
		return workflow.Outcome{}, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	led, err := o.loadLedger()
	if err != nil {
		return workflow.Outcome{}, err
	}
	prev := o.previous(t.Installed, led, t.GrantID)
	// Record first: a crash after this leaves the new services covered and
	// the dropped ones uncovered, which reconcile then removes.
	led[t.GrantID] = want
	if err := o.saveLedger(led); err != nil {
		return workflow.Outcome{}, err
	}
	for _, id := range want.Services {
		if err := o.api.attach(ctx, want.Session, id); err != nil {
			return workflow.Outcome{}, err
		}
	}
	for _, p := range prev {
		for _, id := range p.Services {
			if p.Session == want.Session && slices.Contains(want.Services, id) {
				continue
			}
			if led.coveredElsewhere(t.GrantID, p.Session, id) {
				continue
			}
			if err := o.api.detach(ctx, p.Session, id); err != nil {
				return workflow.Outcome{}, err
			}
		}
	}
	in, _ := json.Marshal(want)
	return workflow.Outcome{
		Installed: in,
		Details:   fmt.Sprintf("OneCLI session %s granted %s", want.Session, strings.Join(o.names(want.Services), ", ")),
	}, nil
}

// names maps service ids back to their allowlist names, for display.
func (o *OneCLI) names(ids []string) []string {
	var out []string
	for _, id := range ids {
		n := id
		for name, sid := range o.cfg.Services {
			if sid == id {
				n = name
				break
			}
		}
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// Grant implements workflow.Type. Repeating it converges on the scope.
func (o *OneCLI) Grant(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	return o.apply(ctx, t)
}

// Update implements workflow.Type: attach added services, detach dropped
// ones.
func (o *OneCLI) Update(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	return o.apply(ctx, t)
}

// Revoke implements workflow.Type. It works from t.Installed and the
// ledger; a service or session already gone counts as removed.
func (o *OneCLI) Revoke(ctx context.Context, t workflow.Task) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	led, err := o.loadLedger()
	if err != nil {
		return err
	}
	for _, p := range o.previous(t.Installed, led, t.GrantID) {
		for _, id := range p.Services {
			if led.coveredElsewhere(t.GrantID, p.Session, id) {
				continue
			}
			if err := o.api.detach(ctx, p.Session, id); err != nil {
				return err
			}
		}
	}
	if _, ok := led[t.GrantID]; !ok {
		return nil
	}
	delete(led, t.GrantID)
	return o.saveLedger(led)
}

// Reconcile implements workflow.Type. Ledger entries whose grant isn't
// active are dropped (their ids are returned). Then, for every mapped
// session (and any session a dropped entry used), every allow-listed
// service attached to it that no remaining ledger entry covers is
// detached. Sessions are found both by fetching each one and by listing
// the sessions holding each allow-listed service (paginated to the end).
func (o *OneCLI) Reconcile(ctx context.Context, active map[string]bool) ([]string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	led, err := o.loadLedger()
	if err != nil {
		return nil, err
	}
	keep := ledger{}
	var dropped []string
	candidates := maps.Clone(o.owned)
	removable := maps.Clone(o.allowed)
	for id, e := range led {
		if active[id] {
			keep[id] = e
			continue
		}
		dropped = append(dropped, id)
		candidates[e.Session] = true
		for _, s := range e.Services {
			removable[s] = true
		}
	}
	covered := map[[2]string]bool{}
	for _, e := range keep {
		for _, s := range e.Services {
			covered[[2]string{e.Session, s}] = true
		}
	}

	attached := map[[2]string]bool{}
	for _, sid := range slices.Sorted(maps.Keys(candidates)) {
		svcs, err := o.api.sessionServices(ctx, sid)
		if err != nil {
			return nil, err
		}
		for _, s := range svcs {
			attached[[2]string{sid, s}] = true
		}
	}
	for _, svc := range slices.Sorted(maps.Keys(removable)) {
		holders, err := o.api.sessionsWithService(ctx, svc)
		if err != nil {
			return nil, err
		}
		for _, sid := range holders {
			if candidates[sid] {
				attached[[2]string{sid, svc}] = true
			}
		}
	}
	pairs := slices.SortedFunc(maps.Keys(attached), func(a, b [2]string) int {
		if c := strings.Compare(a[0], b[0]); c != 0 {
			return c
		}
		return strings.Compare(a[1], b[1])
	})
	for _, p := range pairs {
		if !removable[p[1]] || covered[p] {
			continue
		}
		if err := o.api.detach(ctx, p[0], p[1]); err != nil {
			return nil, err
		}
	}
	if len(dropped) > 0 {
		if err := o.saveLedger(keep); err != nil {
			return nil, err
		}
	}
	slices.Sort(dropped)
	return dropped, nil
}
