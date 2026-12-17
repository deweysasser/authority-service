package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/workflow"
)

// Executor limits.
const (
	MaxPendingExecutors = 20
	MaxGroups           = 20
)

// Instance is a workflow instance (spec §9.1).
type Instance struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Type     string          `json:"type"`
	Group    string          `json:"executor_group"`
	Config   json.RawMessage `json:"config,omitempty"` // non-secret, for display
	Limits   InstanceLimits  `json:"limits"`
	Caps     workflow.Caps   `json:"capabilities"`
	Created  time.Time       `json:"created_at"`
	Updated  time.Time       `json:"updated_at"`
	Archived bool            `json:"-"`
}

// InstanceLimits are the server's copy of an instance's limits. The
// executor enforces its own; these refuse standing requests that ask for
// more up front.
type InstanceLimits struct {
	MaxDuration scope.Duration `json:"max_duration,omitempty"`
	// Evidence "oidc": every human approval needs a fresh IdP sign-in
	// bound to the vote, which executors verify (spec §9.6).
	Evidence string `json:"evidence,omitempty"`
}

// InstanceInput creates or replaces an instance.
type InstanceInput struct {
	Type   string          `json:"type"`
	Group  string          `json:"executor_group"`
	Config json.RawMessage `json:"config,omitempty"`
	Limits InstanceLimits  `json:"limits"`
	Caps   *workflow.Caps  `json:"capabilities,omitempty"` // exec: declared; others: the type's
}

// PutInstance creates or replaces a workflow instance (admin).
func (s *Store) PutInstance(ctx context.Context, by By, name string, in InstanceInput) (Instance, error) {
	if !nameRE.MatchString(name) {
		return Instance{}, invalid("name %q must match %s", name, nameRE)
	}
	caps, ok := workflow.BuiltIn[in.Type]
	if !ok {
		return Instance{}, invalid("unknown workflow type %q", in.Type)
	}
	if in.Caps != nil {
		if in.Type != "exec" {
			return Instance{}, invalid("only exec instances declare capabilities")
		}
		caps = *in.Caps
	}
	if in.Type == "ssh-ca" && in.Caps == nil {
		caps.EarlyEnd = workflow.EarlyEndNo // unless the instance says it has a KRL
	}
	if c, ok := capsFromConfig(in.Config); ok && in.Type == "ssh-ca" && c {
		caps.EarlyEnd = workflow.EarlyEndKRL
	}
	switch caps.EarlyEnd {
	case workflow.EarlyEndYes, workflow.EarlyEndKRL, workflow.EarlyEndNo:
	default:
		return Instance{}, invalid("early_end must be yes, krl or no")
	}
	if in.Limits.Evidence != "" && in.Limits.Evidence != workflow.EvidenceOIDC {
		return Instance{}, invalid("evidence must be empty or %q", workflow.EvidenceOIDC)
	}
	if !nameRE.MatchString(in.Group) {
		return Instance{}, invalid("executor_group %q must match %s", in.Group, nameRE)
	}
	if len(in.Config) == 0 {
		in.Config = json.RawMessage(`{}`)
	}
	if !json.Valid(in.Config) || len(in.Config) > 16<<10 {
		return Instance{}, invalid("config must be a JSON object under 16 KiB")
	}
	limits, _ := json.Marshal(in.Limits)
	capsJSON, _ := json.Marshal(caps)
	now := toMS(s.now())
	err := s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO workflow_instances
			(id, name, type, executor_group, config, limits, capabilities, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)
			ON CONFLICT(name) DO UPDATE SET type = excluded.type, executor_group = excluded.executor_group,
			  config = excluded.config, limits = excluded.limits, capabilities = excluded.capabilities,
			  updated_at = excluded.updated_at`,
			newID(), name, in.Type, in.Group, string(in.Config), string(limits), string(capsJSON), now, now)
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, by, "workflow.put", "workflow", name,
			map[string]any{"type": in.Type, "group": in.Group, "evidence": in.Limits.Evidence})
	})
	if err != nil {
		return Instance{}, err
	}
	return s.InstanceByName(ctx, name)
}

// capsFromConfig reports whether a display config declares a KRL.
func capsFromConfig(cfg json.RawMessage) (krl bool, ok bool) {
	var c struct {
		KRL any `json:"krl"`
	}
	if json.Unmarshal(cfg, &c) != nil {
		return false, false
	}
	return c.KRL != nil, true
}

const instanceCols = `id, name, type, executor_group, config, limits, capabilities, created_at, updated_at`

func scanInstance(row interface{ Scan(...any) error }) (Instance, error) {
	var in Instance
	var cfg, limits, caps string
	var created, updated int64
	if err := row.Scan(&in.ID, &in.Name, &in.Type, &in.Group, &cfg, &limits, &caps, &created, &updated); err != nil {
		return Instance{}, err
	}
	in.Config = json.RawMessage(cfg)
	_ = json.Unmarshal([]byte(limits), &in.Limits)
	_ = json.Unmarshal([]byte(caps), &in.Caps)
	in.Created, in.Updated = fromMS(created), fromMS(updated)
	return in, nil
}

// InstanceByName returns a workflow instance.
func (s *Store) InstanceByName(ctx context.Context, name string) (Instance, error) {
	in, err := scanInstance(s.r.QueryRowContext(ctx, `SELECT `+instanceCols+` FROM workflow_instances WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return Instance{}, ErrNotFound
	}
	return in, err
}

// Instances lists workflow instances.
func (s *Store) Instances(ctx context.Context) ([]Instance, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+instanceCols+` FROM workflow_instances ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Instance
	for rows.Next() {
		in, err := scanInstance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// checkInstance validates a standing request's workflow binding: the
// instance exists, the scope has what its type needs, and the duration is
// within the instance's limit.
func (s *Store) checkInstance(ctx context.Context, q Querier, name string, sc scope.Schema, dur *scope.DurationPolicy) error {
	in, err := scanInstance(q.QueryRowContext(ctx, `SELECT `+instanceCols+` FROM workflow_instances WHERE name = ?`, name))
	if err != nil {
		return invalid("no workflow instance %q", name)
	}
	field := func(n string) *scope.Field {
		for i := range sc.Fields {
			if sc.Fields[i].Name == n {
				return &sc.Fields[i]
			}
		}
		return nil
	}
	switch in.Type {
	case "ssh-authorized-keys", "ssh-ca":
		if f := field(PublicKeyField); f == nil || f.Type != "text" {
			return invalid("workflow %q needs a text scope field %q", name, PublicKeyField)
		}
		if f := field("account"); f == nil || f.Type != "level" {
			return invalid("workflow %q needs a level scope field \"account\"", name)
		}
		if in.Type == "ssh-authorized-keys" {
			if f := field("hosts"); f == nil || f.Type != "set" {
				return invalid("workflow %q needs a set scope field \"hosts\"", name)
			}
		}
	}
	if !in.Caps.NativeExpiry || in.Limits.MaxDuration > 0 {
		if dur == nil || dur.Requested <= 0 || !dur.Required {
			return invalid("workflow %q needs a required duration", name)
		}
	}
	if in.Limits.MaxDuration > 0 && dur != nil && dur.Requested > in.Limits.MaxDuration {
		return invalid("duration %s is over workflow %q's limit of %s", time.Duration(dur.Requested), name,
			time.Duration(in.Limits.MaxDuration))
	}
	return nil
}

// ---- Executors ----

// ExecutorInfo is an executor as admins see it.
type ExecutorInfo struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	State       string     `json:"state"`
	Groups      []string   `json:"groups"`
	Version     string     `json:"version,omitempty"`
	LastSeen    *time.Time `json:"last_seen_at,omitempty"`
	Created     time.Time  `json:"created_at"`
}

// RegisterExecutor creates a pending executor and its token (spec §9.6).
func (s *Store) RegisterExecutor(ctx context.Context, name, description string) (ExecutorInfo, string, error) {
	if !nameRE.MatchString(name) {
		return ExecutorInfo{}, "", invalid("name %q must match %s", name, nameRE)
	}
	if len(description) > MaxNoteLen {
		return ExecutorInfo{}, "", invalid("description too long")
	}
	tok, err := auth.NewToken(auth.KindExecutor)
	if err != nil {
		return ExecutorInfo{}, "", err
	}
	e := ExecutorInfo{ID: newID(), Name: name, Description: description, State: StatePending, Groups: []string{},
		Created: s.now()}
	err = s.write(ctx, func(tx *sql.Tx) error {
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM executors WHERE state = 'pending'`).Scan(&pending); err != nil {
			return err
		}
		if pending >= MaxPendingExecutors {
			return fmt.Errorf("%w: too many executors await approval", ErrConflict)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO executors (id, name, description, state, created_at) VALUES (?,?,?,?,?)`,
			e.ID, name, description, StatePending, toMS(e.Created))
		if isUnique(err) {
			return fmt.Errorf("%w: name %q is taken", ErrConflict, name)
		}
		if err != nil {
			return err
		}
		if err := s.insertToken(ctx, tx, auth.KindExecutor, e.ID, tok); err != nil {
			return err
		}
		return s.audit(ctx, tx, By{Kind: "executor", ID: e.ID}, "executor.register", "executor", e.ID,
			map[string]any{"name": name})
	})
	return e, tok, err
}

func (s *Store) executorAuthFn(ctx context.Context, id string) (string, string, error) {
	var name, state string
	err := s.r.QueryRowContext(ctx, `SELECT name, state FROM executors WHERE id = ?`, id).Scan(&name, &state)
	return name, state, err
}

const executorCols = `id, name, description, state, groups, version, last_seen_at, created_at`

func scanExecutor(row interface{ Scan(...any) error }) (ExecutorInfo, error) {
	var e ExecutorInfo
	var groups string
	var seen sql.NullInt64
	var created int64
	if err := row.Scan(&e.ID, &e.Name, &e.Description, &e.State, &groups, &e.Version, &seen, &created); err != nil {
		return ExecutorInfo{}, err
	}
	_ = json.Unmarshal([]byte(groups), &e.Groups)
	e.LastSeen, e.Created = ptrMS(seen), fromMS(created)
	return e, nil
}

// Executors lists executors, pending first.
func (s *Store) Executors(ctx context.Context) ([]ExecutorInfo, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+executorCols+` FROM executors
		ORDER BY state != 'pending', name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExecutorInfo
	for rows.Next() {
		e, err := scanExecutor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ExecutorByName finds an executor.
func (s *Store) ExecutorByName(ctx context.Context, name string) (ExecutorInfo, error) {
	e, err := scanExecutor(s.r.QueryRowContext(ctx, `SELECT `+executorCols+` FROM executors WHERE name = ? OR id = ?`, name, name))
	if errors.Is(err, sql.ErrNoRows) {
		return ExecutorInfo{}, ErrNotFound
	}
	return e, err
}

// SetExecutor changes an executor's state (approve, reject, suspend,
// resume) and, if groups is not nil, its groups.
func (s *Store) SetExecutor(ctx context.Context, by By, id, verb string, groups []string) (ExecutorInfo, error) {
	if len(groups) > MaxGroups {
		return ExecutorInfo{}, invalid("at most %d groups", MaxGroups)
	}
	for _, g := range groups {
		if !nameRE.MatchString(g) {
			return ExecutorInfo{}, invalid("group %q must match %s", g, nameRE)
		}
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		var state string
		if err := tx.QueryRowContext(ctx, `SELECT state FROM executors WHERE id = ?`, id).Scan(&state); err != nil {
			return ErrNotFound
		}
		to := state
		switch {
		case verb == "approve" && state == StatePending:
			to = StateActive
		case verb == "reject" && state == StatePending:
			to = "rejected"
		case verb == "suspend" && state == StateActive:
			to = "suspended"
		case verb == "resume" && state == "suspended":
			to = StateActive
		case verb == "groups":
		default:
			return fmt.Errorf("%w: can't %s an executor that is %s", ErrConflict, verb, state)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE executors SET state = ? WHERE id = ?`, to, id); err != nil {
			return err
		}
		if verb == "approve" {
			if _, err := tx.ExecContext(ctx, `UPDATE executors SET approved_by = ? WHERE id = ?`, by.ID, id); err != nil {
				return err
			}
		}
		if groups != nil {
			slices.Sort(groups)
			b, _ := json.Marshal(slices.Compact(groups))
			if _, err := tx.ExecContext(ctx, `UPDATE executors SET groups = ? WHERE id = ?`, string(b), id); err != nil {
				return err
			}
		}
		if to != state || verb == "suspend" || verb == "reject" {
			// Leases held by an executor that is no longer active are released.
			if to != StateActive {
				if _, err := tx.ExecContext(ctx, `UPDATE grant_tasks SET state = 'queued', lease_id = NULL,
					lease_expires_at = NULL, executor_id = NULL WHERE executor_id = ? AND state = 'leased'`, id); err != nil {
					return err
				}
			}
		}
		return s.audit(ctx, tx, by, "executor."+verb, "executor", id, map[string]any{"groups": groups})
	})
	if err != nil {
		return ExecutorInfo{}, err
	}
	return scanExecutor(s.r.QueryRowContext(ctx, `SELECT `+executorCols+` FROM executors WHERE id = ?`, id))
}
