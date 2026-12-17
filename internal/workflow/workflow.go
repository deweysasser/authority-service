// Package workflow holds what the server and executors share about
// workflows (spec §9): the task and outcome wire format, capabilities,
// local limits, and the interface each built-in type implements in the
// executor.
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/deweysasser/authority-service/internal/scope"
)

// Task kinds.
const (
	KindGrant  = "grant"
	KindUpdate = "update"
	KindRevoke = "revoke"
)

// Grant states (spec §9.1).
const (
	StateProvisioning = "provisioning"
	StateActive       = "active"
	StateUpdating     = "updating"
	StateRevoking     = "revoking"
	StateRevoked      = "revoked"
	StateFailed       = "failed"
	StateRevokeFailed = "revoke_failed"
)

// Early-end capabilities.
const (
	EarlyEndYes = "yes"
	EarlyEndKRL = "krl" // only through a key revocation list
	EarlyEndNo  = "no"
)

// Caps are a type's (or configured instance's) capabilities.
type Caps struct {
	NativeExpiry bool   `json:"native_expiry"`
	EarlyEnd     string `json:"early_end"` // yes | krl | no
}

// Requester is who a grant is for. The executor maps it to a principal
// with its own configuration, never from the request.
type Requester struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"` // human | agent
	Email   string `json:"email,omitempty"`
	Subject string `json:"subject,omitempty"` // OIDC sub
	Issuer  string `json:"issuer,omitempty"`
}

// Task is one unit of executor work, as leased from the server.
type Task struct {
	LeaseID    string          `json:"lease_id"`
	Kind       string          `json:"kind"` // grant | update | revoke
	GrantID    string          `json:"grant_id"`
	RequestID  string          `json:"request_id"`
	Instance   string          `json:"instance"`
	Type       string          `json:"type"`
	Scope      scope.Values    `json:"scope,omitempty"` // granted
	ValidUntil *time.Time      `json:"valid_until,omitempty"`
	Requester  Requester       `json:"requester"`
	PublicKey  string          `json:"public_key,omitempty"`
	Installed  json.RawMessage `json:"installed,omitempty"` // the last outcome's record
	// Schema and Evidence: instances with evidence "oidc" only (spec §9.6).
	Schema    *scope.Schema `json:"schema,omitempty"`
	Evidence  []Evidence    `json:"evidence,omitempty"`
	ExpiresAt time.Time     `json:"expires_at"` // lease expiry
}

// Outcome is what a grant or update produced.
type Outcome struct {
	// Installed is a non-secret record of what was installed (hosts, a
	// certificate serial). It comes back as Task.Installed on the next
	// task for the grant, and the executor keeps it for its own deadline
	// revoke. Never secrets or keys.
	Installed json.RawMessage `json:"installed,omitempty"`
	// Artifact is handed to the requester (a certificate, connection
	// details). Never a private key. The server stores it sealed.
	Artifact string `json:"artifact,omitempty"`
	Details  string `json:"details,omitempty"` // shown on the page
}

// Failure reports a failed task.
type Failure struct {
	Reason    string `json:"reason"`
	Retryable bool   `json:"retryable"`
}

// ActiveGrant is a grant the server considers installed, for reconcile.
type ActiveGrant struct {
	GrantID    string          `json:"grant_id"`
	RequestID  string          `json:"request_id"`
	State      string          `json:"state"`
	ValidUntil *time.Time      `json:"valid_until,omitempty"`
	Installed  json.RawMessage `json:"installed,omitempty"`
}

// Type is a configured workflow instance inside an executor. Every method
// must be idempotent: granting twice, or removing what is already gone,
// succeeds.
type Type interface {
	Caps() Caps
	// Grant installs a new grant.
	Grant(ctx context.Context, t Task) (Outcome, error)
	// Update changes an installed grant to t's (narrower) scope and
	// validity. t.Installed is what the last grant or update reported.
	Update(ctx context.Context, t Task) (Outcome, error)
	// Revoke removes a grant. Only t.GrantID, t.Instance and t.Installed
	// are guaranteed: the executor also calls it on its own at a grant's
	// deadline, without the server.
	Revoke(ctx context.Context, t Task) error
	// Reconcile removes anything this instance installed that is not in
	// active (grant ids), and returns what it removed.
	Reconcile(ctx context.Context, active map[string]bool) ([]string, error)
}

// Server is implemented by types that serve something while the executor
// runs (sshkeys in command mode). Serve returns when ctx ends.
type Server interface {
	Serve(ctx context.Context) error
}

// Env is what a type gets at construction.
type Env struct {
	Instance string
	// Decode decodes the instance's type-specific config section.
	Decode func(v any) error
	// StateDir is a private directory for the instance's own state
	// (a CA serial counter, a KRL).
	StateDir string
	Now      func() time.Time
}

// Factory builds a Type for an instance.
type Factory func(env Env) (Type, error)

var factories = map[string]Factory{}

// Register makes a type available to executors (call from init).
func Register(name string, f Factory) { factories[name] = f }

// New builds a configured instance of a registered type.
func New(typ string, env Env) (Type, error) {
	f, ok := factories[typ]
	if !ok {
		return nil, fmt.Errorf("unknown workflow type %q", typ)
	}
	return f(env)
}

// Types lists the registered types.
func Types() []string {
	var out []string
	for k := range factories {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Built-in type names. The server knows these without the executor-side
// implementations.
var BuiltIn = map[string]Caps{
	"ssh-authorized-keys": {NativeExpiry: true, EarlyEnd: EarlyEndYes},
	"ssh-ca":              {NativeExpiry: true, EarlyEnd: EarlyEndKRL},
	"onecli":              {NativeExpiry: false, EarlyEnd: EarlyEndYes},
	"exec":                {NativeExpiry: false, EarlyEnd: EarlyEndYes},
}

// PermanentError marks a failure retrying can't fix (a local limit, bad
// config): the task fails without retry.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// Permanent wraps err as a PermanentError.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &PermanentError{Err: err}
}

// Permanentf formats a PermanentError.
func Permanentf(format string, a ...any) error { return Permanent(fmt.Errorf(format, a...)) }

// IsPermanent reports whether err is permanent.
func IsPermanent(err error) bool {
	var p *PermanentError
	return errors.As(err, &p)
}

// String returns a string scope value ("" if absent or not a string).
func String(v scope.Values, name string) string {
	var s string
	if raw, ok := v[name]; ok {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

// Strings returns a set scope value.
func Strings(v scope.Values, name string) []string {
	var s []string
	if raw, ok := v[name]; ok {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

// Flag returns a flag scope value.
func Flag(v scope.Values, name string) bool {
	var b bool
	if raw, ok := v[name]; ok {
		_ = json.Unmarshal(raw, &b)
	}
	return b
}

// Tag is the marker a grant leaves where the mechanism allows one
// (an authorized_keys comment, a certificate key id).
func Tag(grantID string) string { return "approval:" + grantID }
