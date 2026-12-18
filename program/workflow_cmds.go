package program

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"

	"github.com/deweysasser/authority-service/internal/client"
	"github.com/deweysasser/authority-service/internal/executor"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/store"
	"github.com/deweysasser/authority-service/internal/workflow"
)

// ---- approval request / done ----

// RequestCmd files a case on a workflow-backed standing request for
// myself (spec §11).
type RequestCmd struct {
	APIFlags
	Standing          string        `arg:"" help:"Standing request key"`
	Set               []string      `short:"s" help:"Scope value: field=value (sets: a,b,c; flags: true/false)"`
	ScopeFile         string        `help:"Requested scope values as a JSON object"`
	Duration          time.Duration `short:"d" help:"For up to this long, from when it is approved (at most the standing request's maximum)"`
	Until             string        `help:"Not past this time: 18:00, \"2026-12-18 18:00\" (local time) or RFC 3339"`
	Justification     string        `short:"j" help:"Why (markdown)"`
	JustificationFile string        `help:"Read the justification from a file (- for stdin)"`
	Key               string        `help:"Public key to use (default: generate ~/.ssh/approval_<key>)"`
	NoWait            bool          `help:"Print the link and exit"`
	NoAgent           bool          `help:"Don't load the certificate into ssh-agent"`
	JSON              bool          `help:"Print the request document as JSON"`
}

func (c *RequestCmd) scopeValues(st store.StandingRequest) (scope.Values, error) {
	vals := scope.Values{}
	if b, err := readFileOrEmpty(c.ScopeFile); err != nil {
		return nil, err
	} else if b != nil {
		if err := json.Unmarshal(b, &vals); err != nil {
			return nil, fmt.Errorf("--scope-file: %w", err)
		}
	}
	for _, kv := range c.Set {
		name, v, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, fmt.Errorf("--set %q: want field=value", kv)
		}
		var f *scope.Field
		for i := range st.Scope.Fields {
			if st.Scope.Fields[i].Name == name {
				f = &st.Scope.Fields[i]
			}
		}
		if f == nil {
			return nil, fmt.Errorf("--set %s: %s has no such field", name, st.Key)
		}
		var raw any = v
		switch f.Type {
		case scope.TypeSet:
			raw = strings.Split(v, ",")
		case scope.TypeFlag:
			b, err := strconv.ParseBool(v)
			if err != nil {
				return nil, fmt.Errorf("--set %s: %w", name, err)
			}
			raw = b
		case scope.TypeNumber:
			n, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return nil, fmt.Errorf("--set %s: %w", name, err)
			}
			raw = n
		}
		vals[name], _ = json.Marshal(raw)
	}
	return vals, nil
}

// keyPair returns the public key to send and the private key path, making
// a new ed25519 pair if none is given. The private key never leaves.
func (c *RequestCmd) keyPair() (pub, priv string, err error) {
	if c.Key != "" {
		b, err := os.ReadFile(c.Key) // #nosec G304 -- the user's own key
		if err != nil {
			return "", "", err
		}
		return strings.TrimSpace(string(b)), strings.TrimSuffix(c.Key, ".pub"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	priv = filepath.Join(home, ".ssh", "approval_"+c.Standing)
	if b, err := os.ReadFile(priv + ".pub"); err == nil { // #nosec G304
		return strings.TrimSpace(string(b)), priv, nil
	}
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(sk, "approval "+c.Standing)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(filepath.Dir(priv), 0o700); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(priv, pem.EncodeToMemory(block), 0o600); err != nil {
		return "", "", err
	}
	spk, err := ssh.NewPublicKey(pk)
	if err != nil {
		return "", "", err
	}
	pub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(spk)))
	if err := os.WriteFile(priv+".pub", []byte(pub+"\n"), 0o600); err != nil {
		return "", "", err
	}
	_, _ = fmt.Fprintf(stderr, "generated %s\n", priv)
	return pub, priv, nil
}

type grantView struct {
	State       string     `json:"state"`
	HasArtifact bool       `json:"has_artifact"`
	LastError   string     `json:"last_error"`
	ValidUntil  *time.Time `json:"valid_until"`
	Details     string     `json:"details"`
}

func grantOf(d client.Doc) *grantView {
	if d.Grant == nil {
		return nil
	}
	b, _ := json.Marshal(d.Grant)
	var g grantView
	if json.Unmarshal(b, &g) != nil || g.State == "" {
		return nil
	}
	return &g
}

// Run implements approval request.
func (c *RequestCmd) Run(ctx context.Context) error {
	cl := c.client()
	var st store.StandingRequest
	if err := cl.Do(ctx, "GET", "/standing/"+url.PathEscape(c.Standing), nil, &st); err != nil {
		return err
	}
	vals, err := c.scopeValues(st)
	if err != nil {
		return err
	}
	body := map[string]any{"scope": vals, "justification": c.Justification}
	if b, err := readFileOrEmpty(c.JustificationFile); err != nil {
		return err
	} else if b != nil {
		body["justification"] = string(b)
	}
	until, err := parseUntil(c.Until, time.Now())
	if err != nil {
		return err
	}
	if c.Duration > 0 || until != nil {
		body["duration"] = scope.DurationPolicy{Requested: scope.Duration(c.Duration), Until: until}
	}
	priv := ""
	for _, f := range st.Scope.Fields {
		if f.Name == store.PublicKeyField {
			var pub string
			if pub, priv, err = c.keyPair(); err != nil {
				return err
			}
			if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub)); err == nil {
				_, _ = fmt.Fprintf(stderr, "key %s\n", ssh.FingerprintSHA256(k))
			}
			body["public_key"] = pub
		}
	}
	var doc client.Doc
	if err := cl.Do(ctx, "POST", "/standing/"+url.PathEscape(c.Standing)+"/requests", body, &doc); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stderr, "request %s\napproval link: %s\ncode: %s\n", doc.ID, doc.URL, doc.Code)
	if c.NoWait {
		return printDoc(doc, c.JSON)
	}
	if doc, err = waitResult(ctx, cl, doc.ID, 0); err != nil {
		return err
	}
	if code := exitCode(doc); code != 0 {
		_ = printDoc(doc, c.JSON)
		exitFunc(code)
		return nil
	}
	// Approved: wait for the workflow to carry it out.
	g, err := waitGrant(ctx, cl, doc.ID)
	if err != nil {
		return err
	}
	if g.State != workflow.StateActive {
		return fmt.Errorf("approved, but the grant is %s: %s (approval retry-grant %s)", g.State, g.LastError, doc.ID)
	}
	if g.HasArtifact && priv != "" {
		if err := c.installCert(ctx, cl, doc.ID, priv, g); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(stderr, "granted%s\n", untilText(g.ValidUntil))
	return printDoc(doc, c.JSON)
}

func untilText(t *time.Time) string {
	if t == nil {
		return ""
	}
	return " until " + t.Local().Format("15:04 MST")
}

// waitGrant polls the request until its grant settles.
func waitGrant(ctx context.Context, cl *client.Client, id string) (grantView, error) {
	for i := 0; ; i++ {
		doc, err := cl.Get(ctx, id, 0, 0)
		if err != nil {
			return grantView{}, err
		}
		if g := grantOf(doc); g != nil {
			switch g.State {
			case workflow.StateActive, workflow.StateFailed, workflow.StateRevoked, workflow.StateRevoking,
				workflow.StateRevokeFailed:
				return *g, nil
			}
			if i == 0 {
				_, _ = fmt.Fprintln(stderr, "approved; waiting for the grant…")
			}
		}
		select {
		case <-ctx.Done():
			return grantView{}, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func (c *RequestCmd) installCert(ctx context.Context, cl *client.Client, id, priv string, g grantView) error {
	var art struct {
		Artifact string `json:"artifact"`
	}
	if err := cl.Do(ctx, "GET", "/request/"+url.PathEscape(id)+"/artifact", nil, &art); err != nil {
		return err
	}
	cert, _, _, _, err := ssh.ParseAuthorizedKey([]byte(art.Artifact))
	if err != nil {
		return fmt.Errorf("the artifact is not an SSH certificate: %w", err)
	}
	if _, ok := cert.(*ssh.Certificate); !ok {
		return errors.New("the artifact is not an SSH certificate")
	}
	path := priv + "-cert.pub"
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(cert), 0o600); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stderr, "wrote %s\n", path)
	if c.NoAgent || os.Getenv("SSH_AUTH_SOCK") == "" || g.ValidUntil == nil {
		return nil
	}
	secs := int(time.Until(*g.ValidUntil).Seconds())
	if secs <= 0 {
		return nil
	}
	out, err := exec.CommandContext(ctx, "ssh-add", "-t", strconv.Itoa(secs), priv).CombinedOutput() // #nosec G204 -- fixed binary, our own key path
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ssh-add: %v: %s\n", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// DoneCmd relinquishes my grant now.
type DoneCmd struct {
	APIFlags
	ID   string `arg:""`
	JSON bool   `help:"Print the request document as JSON"`
}

// Run implements approval done.
func (c *DoneCmd) Run(ctx context.Context) error {
	var doc client.Doc
	if err := c.client().Do(ctx, "POST", "/request/"+url.PathEscape(c.ID)+"/relinquish", nil, &doc); err != nil {
		return err
	}
	return printDoc(doc, c.JSON)
}

// RetryGrantCmd retries a failed grant.
type RetryGrantCmd struct {
	APIFlags
	ID string `arg:""`
}

// Run implements approval retry-grant.
func (c *RetryGrantCmd) Run(ctx context.Context) error {
	return c.client().Do(ctx, "POST", "/request/"+url.PathEscape(c.ID)+"/retry-grant", nil, nil)
}

// ---- approval executor ----

// ExecutorCmd runs or manages an executor.
type ExecutorCmd struct {
	Run      ExecutorRunCmd      `cmd:"" default:"withargs" help:"Run the executor"`
	Register ExecutorRegisterCmd `cmd:"" help:"Register a new executor (an admin approves it)"`
	Test     ExecutorTestCmd     `cmd:"" help:"Run grant, update, revoke and reconcile for an instance, without the server"`
}

// ExecutorRunCmd runs the executor.
type ExecutorRunCmd struct {
	Config    string `required:"" type:"existingfile" help:"Executor config (YAML)"`
	State     string `default:"/var/lib/approval-executor" help:"State directory"`
	ServerURL string `name:"server" env:"APPROVAL_SERVER" help:"Server base URL (overrides the config)"`
	Token     string `env:"APPROVAL_TOKEN" help:"Executor token (apx_); default: the config's token_file"`
}

// Run implements approval executor.
func (c *ExecutorRunCmd) Run(ctx context.Context) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := log.Logger
	cfg, err := executor.LoadConfig(c.Config)
	if err != nil {
		return err
	}
	srv := c.ServerURL
	if srv == "" {
		srv = cfg.Server
	}
	tok := c.Token
	if tok == "" && cfg.TokenFile != "" {
		b, err := os.ReadFile(cfg.TokenFile)
		if err != nil {
			return err
		}
		tok = strings.TrimSpace(string(b))
	}
	if srv == "" || tok == "" {
		return errors.New("need a server and an executor token")
	}
	ex, err := executor.New(ctx, executor.Options{API: client.New(srv, tok), Config: cfg, StateDir: c.State,
		Log: logger, Version: Version})
	if err != nil {
		return err
	}
	logger.Info().Str("server", srv).Int("instances", len(cfg.Instances)).Msg("executor running")
	return ex.Run(ctx)
}

// ExecutorRegisterCmd registers an executor.
type ExecutorRegisterCmd struct {
	ServerURL   string `name:"server" env:"APPROVAL_SERVER" required:"" help:"Server base URL"`
	Name        string `required:"" help:"Executor name (one per trust zone)"`
	Description string `help:"What it runs and where"`
}

// Run implements approval executor register.
func (c *ExecutorRegisterCmd) Run(ctx context.Context) error {
	var out struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := client.New(c.ServerURL, "").Do(ctx, "POST", "/executors",
		map[string]string{"name": c.Name, "description": c.Description}, &out); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, out.Token)
	_, _ = fmt.Fprintf(stderr, "executor %s registered (id %s); an admin must approve it and assign groups:\n"+
		"  approval executors approve %s --group <group>\n", c.Name, out.ID, c.Name)
	return nil
}

// ExecutorTestCmd exercises an instance against its real target.
type ExecutorTestCmd struct {
	Config    string        `required:"" type:"existingfile" help:"Executor config (YAML)"`
	Instance  string        `required:"" help:"Instance to test"`
	State     string        `help:"State directory (default: a temporary one)"`
	Set       []string      `short:"s" help:"Granted scope value: field=value (sets: a,b)"`
	Requester string        `default:"approval-test" help:"Requester name to map"`
	Key       string        `type:"existingfile" help:"Public key file (default: a throwaway key)"`
	Duration  time.Duration `default:"5m" help:"Validity of the test grant"`
}

// Run implements approval executor test.
func (c *ExecutorTestCmd) Run(ctx context.Context) error {
	cfg, err := executor.LoadConfig(c.Config)
	if err != nil {
		return err
	}
	ic, ok := cfg.Instances[c.Instance]
	if !ok {
		return fmt.Errorf("no instance %q in %s", c.Instance, c.Config)
	}
	cfg.Instances = map[string]executor.InstanceConfig{c.Instance: ic}
	dir := c.State
	if dir == "" {
		if dir, err = os.MkdirTemp("", "approval-executor-test-"); err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(dir) }()
	}
	types, err := cfg.Build(dir, time.Now)
	if err != nil {
		return err
	}
	typ := types[c.Instance]
	pub := ""
	if c.Key != "" {
		b, err := os.ReadFile(c.Key)
		if err != nil {
			return err
		}
		pub = strings.TrimSpace(string(b))
	} else {
		pk, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		spk, _ := ssh.NewPublicKey(pk)
		pub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(spk)))
	}
	vals := scope.Values{}
	for _, kv := range c.Set {
		name, v, ok := strings.Cut(kv, "=")
		if !ok {
			return fmt.Errorf("--set %q: want field=value", kv)
		}
		if strings.Contains(v, ",") || name == "hosts" {
			vals[name], _ = json.Marshal(strings.Split(v, ","))
		} else if b, err := strconv.ParseBool(v); err == nil {
			vals[name], _ = json.Marshal(b)
		} else {
			vals[name], _ = json.Marshal(v)
		}
	}
	vu := time.Now().Add(c.Duration)
	gid := fmt.Sprintf("test-%d", time.Now().UnixNano())
	t := workflow.Task{Kind: workflow.KindGrant, GrantID: gid, RequestID: gid, Instance: c.Instance, Type: ic.Type,
		Scope: vals, ValidUntil: &vu, PublicKey: pub, Requester: workflow.Requester{Name: c.Requester, Kind: "human"}}
	step := func(name string, f func() error) error {
		err := f()
		mark := "ok"
		if err != nil {
			mark = "FAILED: " + err.Error()
		}
		_, _ = fmt.Fprintf(stdout, "%-22s %s\n", name, mark)
		return err
	}
	var out workflow.Outcome
	steps := []struct {
		name string
		f    func() error
	}{
		{"grant", func() error { out, err = typ.Grant(ctx, t); return err }},
		{"grant again (idem)", func() error { t.Installed = out.Installed; out, err = typ.Grant(ctx, t); return err }},
		{"update", func() error {
			t.Kind, t.Installed = workflow.KindUpdate, out.Installed
			short := vu.Add(-time.Minute)
			t.ValidUntil = &short
			out, err = typ.Update(ctx, t)
			return err
		}},
		{"reconcile (keeps it)", func() error {
			removed, err := typ.Reconcile(ctx, map[string]bool{gid: true})
			if err == nil && len(removed) > 0 {
				_, _ = fmt.Fprintf(stdout, "  removed other grants: %v\n", removed)
			}
			return err
		}},
		{"revoke", func() error { t.Kind, t.Installed = workflow.KindRevoke, out.Installed; return typ.Revoke(ctx, t) }},
		{"revoke again (idem)", func() error { return typ.Revoke(ctx, t) }},
		{"reconcile (empty)", func() error { _, err := typ.Reconcile(ctx, map[string]bool{}); return err }},
	}
	for _, s := range steps {
		if err := step(s.name, s.f); err != nil {
			return fmt.Errorf("%s failed; the target may hold a test grant tagged approval:%s", s.name, gid)
		}
	}
	caps := typ.Caps()
	_, _ = fmt.Fprintf(stdout, "capabilities: native expiry %v, early end %s\n", caps.NativeExpiry, caps.EarlyEnd)
	return nil
}

// ---- admin: workflows and executors (API, admin role) ----

// WorkflowsCmd lists or defines workflow instances.
type WorkflowsCmd struct {
	List WorkflowsListCmd `cmd:"" default:"withargs" help:"List workflow instances"`
	Put  WorkflowsPutCmd  `cmd:"" help:"Create or replace a workflow instance (admin)"`
}

// WorkflowsListCmd lists instances.
type WorkflowsListCmd struct {
	APIFlags
	JSON bool `help:"Print JSON"`
}

// Run implements workflows list.
func (c *WorkflowsListCmd) Run(ctx context.Context) error {
	var out struct {
		Workflows []store.Instance `json:"workflows"`
	}
	if err := c.client().Do(ctx, "GET", "/workflows", nil, &out); err != nil {
		return err
	}
	if c.JSON {
		return json.NewEncoder(stdout).Encode(out.Workflows)
	}
	for _, w := range out.Workflows {
		maxd := ""
		if w.Limits.MaxDuration > 0 {
			maxd = " max " + time.Duration(w.Limits.MaxDuration).String()
		}
		_, _ = fmt.Fprintf(stdout, "%-20s %-20s group %-12s native expiry %-5v early end %s%s\n",
			w.Name, w.Type, w.Group, w.Caps.NativeExpiry, w.Caps.EarlyEnd, maxd)
	}
	return nil
}

// WorkflowsPutCmd defines an instance.
type WorkflowsPutCmd struct {
	APIFlags
	Name         string        `arg:""`
	Type         string        `required:"" enum:"ssh-authorized-keys,ssh-ca,onecli,exec" help:"Workflow type"`
	Group        string        `required:"" help:"Executor group that runs it"`
	MaxDuration  time.Duration `help:"Longest grant standing requests may ask for"`
	KRL          bool          `help:"ssh-ca: the executor publishes a KRL, so grants can end early"`
	NativeExpiry bool          `help:"exec: the mechanism expires grants itself"`
	EarlyEnd     string        `enum:"yes,krl,no," default:"" help:"exec: can grants end early (yes, krl, no)"`
	Evidence     bool          `help:"Verified approvals: each human approval needs a fresh IdP sign-in the executor checks (configure evidence on the executor too)"`
}

// Run implements workflows put.
func (c *WorkflowsPutCmd) Run(ctx context.Context) error {
	in := store.InstanceInput{Type: c.Type, Group: c.Group, Limits: store.InstanceLimits{MaxDuration: scope.Duration(c.MaxDuration)}}
	if c.Evidence {
		in.Limits.Evidence = workflow.EvidenceOIDC
	}
	if c.KRL {
		in.Config = json.RawMessage(`{"krl": true}`)
	}
	if c.Type == "exec" && (c.EarlyEnd != "" || c.NativeExpiry) {
		ee := c.EarlyEnd
		if ee == "" {
			ee = workflow.EarlyEndYes
		}
		in.Caps = &workflow.Caps{NativeExpiry: c.NativeExpiry, EarlyEnd: ee}
	}
	var out store.Instance
	if err := c.client().Do(ctx, "PUT", "/admin/workflows/"+url.PathEscape(c.Name), in, &out); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "%s: %s, group %s, early end %s\n", out.Name, out.Type, out.Group, out.Caps.EarlyEnd)
	return nil
}

// ExecutorsCmd lists and approves executors (admin).
type ExecutorsCmd struct {
	List    ExecutorsListCmd   `cmd:"" default:"withargs" help:"List executors"`
	Approve ExecutorApproveCmd `cmd:"" help:"Approve a pending executor into groups"`
	Reject  ExecutorRejectCmd  `cmd:"" help:"Reject a pending executor"`
	Suspend ExecutorSuspendCmd `cmd:"" help:"Suspend an executor (its leases are released)"`
	Resume  ExecutorResumeCmd  `cmd:"" help:"Resume a suspended executor"`
	Groups  ExecutorGroupsCmd  `cmd:"" help:"Set an executor's groups"`
}

// ExecutorsListCmd lists executors.
type ExecutorsListCmd struct {
	APIFlags
	JSON bool `help:"Print JSON"`
}

func listExecutors(ctx context.Context, cl *client.Client) ([]store.ExecutorInfo, error) {
	var out struct {
		Executors []store.ExecutorInfo `json:"executors"`
	}
	err := cl.Do(ctx, "GET", "/admin/executors", nil, &out)
	return out.Executors, err
}

// Run implements executors list.
func (c *ExecutorsListCmd) Run(ctx context.Context) error {
	es, err := listExecutors(ctx, c.client())
	if err != nil {
		return err
	}
	if c.JSON {
		return json.NewEncoder(stdout).Encode(es)
	}
	for _, e := range es {
		seen := "never"
		if e.LastSeen != nil {
			seen = time.Since(*e.LastSeen).Round(time.Second).String() + " ago"
		}
		_, _ = fmt.Fprintf(stdout, "%-16s %-10s groups %-20s %-12s seen %s\n", e.Name, e.State, strings.Join(e.Groups, ","),
			e.Version, seen)
	}
	return nil
}

// ExecutorVerbCmd changes an executor.
type ExecutorVerbCmd struct {
	APIFlags
	Executor string   `arg:"" help:"Executor name or id"`
	Group    []string `help:"Groups (approve, groups)"`
}

func (c *ExecutorVerbCmd) do(ctx context.Context, verb string) error {
	cl := c.client()
	es, err := listExecutors(ctx, cl)
	if err != nil {
		return err
	}
	id := ""
	for _, e := range es {
		if e.Name == c.Executor || e.ID == c.Executor {
			id = e.ID
		}
	}
	if id == "" {
		return fmt.Errorf("no executor %q", c.Executor)
	}
	body := map[string]any{}
	if c.Group != nil {
		body["groups"] = c.Group
	}
	var out store.ExecutorInfo
	if err := cl.Do(ctx, "POST", "/admin/executor/"+url.PathEscape(id)+"/"+verb, body, &out); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "%s: %s, groups %s\n", out.Name, out.State, strings.Join(out.Groups, ","))
	return nil
}

// ExecutorApproveCmd approves an executor.
type ExecutorApproveCmd struct{ ExecutorVerbCmd }

// Run implements executors approve.
func (c *ExecutorApproveCmd) Run(ctx context.Context) error { return c.do(ctx, "approve") }

// ExecutorRejectCmd rejects an executor.
type ExecutorRejectCmd struct{ ExecutorVerbCmd }

// Run implements executors reject.
func (c *ExecutorRejectCmd) Run(ctx context.Context) error { return c.do(ctx, "reject") }

// ExecutorSuspendCmd suspends an executor.
type ExecutorSuspendCmd struct{ ExecutorVerbCmd }

// Run implements executors suspend.
func (c *ExecutorSuspendCmd) Run(ctx context.Context) error { return c.do(ctx, "suspend") }

// ExecutorResumeCmd resumes an executor.
type ExecutorResumeCmd struct{ ExecutorVerbCmd }

// Run implements executors resume.
func (c *ExecutorResumeCmd) Run(ctx context.Context) error { return c.do(ctx, "resume") }

// ExecutorGroupsCmd sets groups.
type ExecutorGroupsCmd struct{ ExecutorVerbCmd }

// Run implements executors groups.
func (c *ExecutorGroupsCmd) Run(ctx context.Context) error { return c.do(ctx, "groups") }
