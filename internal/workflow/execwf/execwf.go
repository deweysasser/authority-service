// Package execwf implements the "exec" workflow type (spec §9.5): the
// executor runs configured commands for grant, update, revoke and
// reconcile.
//
// Protocol. Each command is run directly (no shell) with an allow-listed
// environment and a timeout. It gets one JSON document on stdin:
//
//	{"kind": "grant|update|revoke", "grant_id": "...", "request_id": "...",
//	 "instance": "...", "requester": {"name","kind","email","subject"},
//	 "scope": {...}, "valid_until": "RFC 3339", "public_key": "...",
//	 "installed": <the previous outcome's installed record>}
//
// and for reconcile {"kind": "reconcile", "instance": "...", "active": [ids]}.
//
// It may print one JSON document on stdout (at most 1 MiB):
//
//	{"state": "...", "installed": <any JSON>, "artifact": "...", "details": "..."}
//
// for reconcile {"removed": [ids]}. Empty stdout is an empty result. A
// "state" of "failed" is treated as a failure carrying details.
//
// Exit status 0 is success. Exit status 3 (ExitPermanent) is a permanent
// failure that retrying can't fix (a local limit, bad input). Any other
// non-zero status, a timeout, or unparseable stdout is a retryable failure
// carrying the tail of stderr. Commands must be idempotent.
package execwf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/workflow"
)

// TypeName is the registered workflow type.
const TypeName = "exec"

// ExitPermanent is the exit status a command uses for a permanent failure.
const ExitPermanent = 3

// Limits.
const (
	MaxStdout      = 1 << 20
	StderrTail     = 1024
	DefaultTimeout = 30 * time.Second
)

// Config is the instance's type-specific configuration.
type Config struct {
	Grant        []string `yaml:"grant"`
	Update       []string `yaml:"update"`    // optional: absent means revoke then grant
	Revoke       []string `yaml:"revoke"`    // required
	Reconcile    []string `yaml:"reconcile"` // optional
	Timeout      string   `yaml:"timeout"`   // default 30s
	Env          []string `yaml:"env"`       // names passed through; default [PATH]
	NativeExpiry bool     `yaml:"native_expiry"`
	EarlyEnd     string   `yaml:"early_end"` // yes | krl | no; default yes
}

// Requester is the identity passed to commands.
type Requester struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Email   string `json:"email,omitempty"`
	Subject string `json:"subject,omitempty"`
}

// Input is a grant/update/revoke command's stdin.
type Input struct {
	Kind       string          `json:"kind"`
	GrantID    string          `json:"grant_id"`
	RequestID  string          `json:"request_id,omitempty"`
	Instance   string          `json:"instance"`
	Requester  Requester       `json:"requester"`
	Scope      scope.Values    `json:"scope,omitempty"`
	ValidUntil *time.Time      `json:"valid_until,omitempty"`
	PublicKey  string          `json:"public_key,omitempty"`
	Installed  json.RawMessage `json:"installed,omitempty"`
}

// Output is a grant/update/revoke command's stdout.
type Output struct {
	State     string          `json:"state,omitempty"`
	Installed json.RawMessage `json:"installed,omitempty"`
	Artifact  string          `json:"artifact,omitempty"`
	Details   string          `json:"details,omitempty"`
}

// ReconcileInput is the reconcile command's stdin.
type ReconcileInput struct {
	Kind     string   `json:"kind"`
	Instance string   `json:"instance"`
	Active   []string `json:"active"`
}

// ReconcileOutput is the reconcile command's stdout.
type ReconcileOutput struct {
	Removed []string `json:"removed"`
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func init() {
	workflow.Register(TypeName, func(env workflow.Env) (workflow.Type, error) { return New(env) })
}

// Exec is a configured exec instance.
type Exec struct {
	instance string
	cfg      Config
	timeout  time.Duration
	now      func() time.Time
}

// New builds an instance from env, validating its config.
func New(env workflow.Env) (*Exec, error) {
	var cfg Config
	if env.Decode != nil {
		if err := env.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("%s: config: %w", TypeName, err)
		}
	}
	e := &Exec{instance: env.Instance, cfg: cfg, timeout: DefaultTimeout, now: env.Now}
	if e.now == nil {
		e.now = time.Now
	}
	if err := e.validate(); err != nil {
		return nil, fmt.Errorf("%s %s: %w", TypeName, env.Instance, err)
	}
	return e, nil
}

func (e *Exec) validate() error {
	c := &e.cfg
	check := func(name string, argv []string, required bool) error {
		if len(argv) == 0 {
			if required {
				return fmt.Errorf("%s command is required", name)
			}
			return nil
		}
		if argv[0] == "" {
			return fmt.Errorf("%s: empty program", name)
		}
		return nil
	}
	if err := check("grant", c.Grant, true); err != nil {
		return err
	}
	if err := check("revoke", c.Revoke, true); err != nil {
		return err
	}
	if err := check("update", c.Update, false); err != nil {
		return err
	}
	if err := check("reconcile", c.Reconcile, false); err != nil {
		return err
	}
	if c.Timeout != "" {
		d, err := time.ParseDuration(c.Timeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("timeout: bad duration %q", c.Timeout)
		}
		e.timeout = d
	}
	if c.Env == nil {
		c.Env = []string{"PATH"}
	}
	for _, n := range c.Env {
		if !envNameRE.MatchString(n) {
			return fmt.Errorf("env: bad variable name %q", n)
		}
	}
	switch c.EarlyEnd {
	case "":
		c.EarlyEnd = workflow.EarlyEndYes
	case workflow.EarlyEndYes, workflow.EarlyEndKRL, workflow.EarlyEndNo:
	default:
		return fmt.Errorf("early_end: %q is not yes, krl or no", c.EarlyEnd)
	}
	return nil
}

// Caps implements workflow.Type: as declared in the config.
func (e *Exec) Caps() workflow.Caps {
	return workflow.Caps{NativeExpiry: e.cfg.NativeExpiry, EarlyEnd: e.cfg.EarlyEnd}
}

func (e *Exec) input(kind string, t workflow.Task) Input {
	return Input{
		Kind: kind, GrantID: t.GrantID, RequestID: t.RequestID, Instance: e.instance,
		Requester: Requester{Name: t.Requester.Name, Kind: t.Requester.Kind, Email: t.Requester.Email, Subject: t.Requester.Subject},
		Scope:     t.Scope, ValidUntil: t.ValidUntil, PublicKey: t.PublicKey, Installed: t.Installed,
	}
}

func (e *Exec) checkTask(t workflow.Task) error {
	if t.GrantID == "" {
		return workflow.Permanentf("task has no grant id")
	}
	if t.ValidUntil != nil && !t.ValidUntil.After(e.now()) {
		return workflow.Permanentf("valid_until %s is in the past", t.ValidUntil.UTC().Format(time.RFC3339))
	}
	return nil
}

func (e *Exec) outcome(name string, stdout []byte) (workflow.Outcome, error) {
	var out Output
	if len(bytes.TrimSpace(stdout)) > 0 {
		if err := json.Unmarshal(stdout, &out); err != nil {
			return workflow.Outcome{}, fmt.Errorf("%s: stdout is not a JSON result: %v", name, err)
		}
	}
	if out.State == workflow.StateFailed {
		return workflow.Outcome{}, fmt.Errorf("%s reported failure: %s", name, clean(out.Details, StderrTail))
	}
	return workflow.Outcome{Installed: out.Installed, Artifact: out.Artifact, Details: out.Details}, nil
}

// Grant implements workflow.Type.
func (e *Exec) Grant(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	if err := e.checkTask(t); err != nil {
		return workflow.Outcome{}, err
	}
	stdout, err := e.run(ctx, "grant", e.cfg.Grant, e.input(workflow.KindGrant, t))
	if err != nil {
		return workflow.Outcome{}, err
	}
	return e.outcome("grant", stdout)
}

// Update implements workflow.Type. Without an update command it runs
// revoke then grant.
func (e *Exec) Update(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	if err := e.checkTask(t); err != nil {
		return workflow.Outcome{}, err
	}
	if len(e.cfg.Update) == 0 {
		if err := e.Revoke(ctx, t); err != nil {
			return workflow.Outcome{}, err
		}
		g := t
		g.Installed = nil
		return e.Grant(ctx, g)
	}
	stdout, err := e.run(ctx, "update", e.cfg.Update, e.input(workflow.KindUpdate, t))
	if err != nil {
		return workflow.Outcome{}, err
	}
	return e.outcome("update", stdout)
}

// Revoke implements workflow.Type. The command gets whatever the task
// carries; at an executor deadline that is only grant_id, instance and
// installed.
func (e *Exec) Revoke(ctx context.Context, t workflow.Task) error {
	if t.GrantID == "" {
		return workflow.Permanentf("task has no grant id")
	}
	stdout, err := e.run(ctx, "revoke", e.cfg.Revoke, e.input(workflow.KindRevoke, t))
	if err != nil {
		return err
	}
	_, err = e.outcome("revoke", stdout)
	return err
}

// Reconcile implements workflow.Type. Without a reconcile command it does
// nothing.
func (e *Exec) Reconcile(ctx context.Context, active map[string]bool) ([]string, error) {
	if len(e.cfg.Reconcile) == 0 {
		return nil, nil
	}
	ids := []string{}
	for id, ok := range active {
		if ok {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	stdout, err := e.run(ctx, "reconcile", e.cfg.Reconcile, ReconcileInput{Kind: "reconcile", Instance: e.instance, Active: ids})
	if err != nil {
		return nil, err
	}
	var out ReconcileOutput
	if len(bytes.TrimSpace(stdout)) > 0 {
		if err := json.Unmarshal(stdout, &out); err != nil {
			return nil, fmt.Errorf("reconcile: stdout is not a JSON result: %v", err)
		}
	}
	return out.Removed, nil
}

func (e *Exec) environ() []string {
	var env []string
	for _, n := range e.cfg.Env {
		if v, ok := os.LookupEnv(n); ok {
			env = append(env, n+"="+v)
		}
	}
	if env == nil {
		env = []string{} // never inherit the executor's environment
	}
	return env
}

// errStdoutTooLarge reports a command that printed more than MaxStdout.
var errStdoutTooLarge = errors.New("stdout exceeds 1 MiB")

type limitWriter struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (w *limitWriter) Write(p []byte) (int, error) {
	// Excess is discarded rather than refused, so the command isn't left
	// blocked on a full pipe until the timeout.
	if w.overflow || w.buf.Len()+len(p) > w.limit {
		w.overflow = true
		return len(p), nil
	}
	return w.buf.Write(p)
}

// tailWriter keeps the last n bytes written.
type tailWriter struct {
	b []byte
	n int
}

func (w *tailWriter) Write(p []byte) (int, error) {
	w.b = append(w.b, p...)
	if len(w.b) > 2*w.n {
		w.b = append([]byte(nil), w.b[len(w.b)-w.n:]...)
	}
	return len(p), nil
}

func (w *tailWriter) String() string {
	b := w.b
	if len(b) > w.n {
		b = b[len(b)-w.n:]
	}
	return clean(string(b), w.n)
}

// clean strips control characters (keeping newlines and tabs as spaces)
// and truncates to n bytes.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0xfffd:
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		s = strings.ToValidUTF8(s[len(s)-n:], "")
	}
	return strings.TrimSpace(s)
}

func (e *Exec) run(ctx context.Context, name string, argv []string, in any) ([]byte, error) {
	stdin, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = e.environ()
	cmd.Stdin = bytes.NewReader(stdin)
	stdout := &limitWriter{limit: MaxStdout}
	stderr := &tailWriter{n: StderrTail}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second
	setProcessGroup(cmd)
	err = cmd.Run()
	switch {
	case stdout.overflow:
		return nil, fmt.Errorf("%s: %w", name, errStdoutTooLarge)
	case ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, fmt.Errorf("%s: timed out after %s: %s", name, e.timeout, stderr.String())
	case err != nil:
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == ExitPermanent {
			return nil, workflow.Permanentf("%s: permanent failure (exit %d): %s", name, ExitPermanent, stderr.String())
		}
		return nil, fmt.Errorf("%s: %v: %s", name, err, stderr.String())
	}
	return stdout.buf.Bytes(), nil
}
