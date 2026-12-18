package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/scope"
)

// Requesters lists who may file cases of a standing request for themselves
// (spec §9.3). "*" in Humans or Agents means any active one.
type Requesters struct {
	Humans []string            `json:"humans,omitempty"`
	Agents []string            `json:"agents,omitempty"`
	Claims map[string][]string `json:"claims,omitempty"` // e.g. {"groups": ["oncall"]}
}

// StandingRequest is a named, reusable class of requests (spec §4.1).
type StandingRequest struct {
	ID                string                `json:"id"`
	Key               string                `json:"key"`
	Client            Ref                   `json:"client"`
	Owner             Ref                   `json:"owner"`
	Panel             []Ref                 `json:"panel"`
	Quorum            int                   `json:"quorum"`
	Veto              bool                  `json:"veto"`
	MinHumanApprovals int                   `json:"min_human_approvals"`
	Title             string                `json:"title"`
	Question          string                `json:"question"`
	Description       string                `json:"description,omitempty"`
	Scope             scope.Schema          `json:"scope"`
	Duration          *scope.DurationPolicy `json:"duration,omitempty"`
	DefaultExpiry     *scope.Duration       `json:"default_expiry,omitempty"`
	FreshAuth         *time.Duration        `json:"-"`
	FreshAuthJSON     *scope.Duration       `json:"fresh_auth,omitempty"`
	Requesters        *Requesters           `json:"requesters,omitempty"`
	Workflow          string                `json:"workflow,omitempty"`
	CreatedAt         time.Time             `json:"created_at"`
	Archived          bool                  `json:"archived"`
}

// StandingInput creates or replaces a standing request.
type StandingInput struct {
	Client            string                `json:"client"` // client name; create only
	Key               string                `json:"key"`    // create only
	Panel             []string              `json:"panel"`
	Quorum            int                   `json:"quorum,omitempty"`
	Veto              *bool                 `json:"veto,omitempty"`
	MinHumanApprovals int                   `json:"min_human_approvals,omitempty"`
	Title             string                `json:"title"`
	Question          string                `json:"question,omitempty"`
	Description       string                `json:"description,omitempty"`
	Scope             scope.Schema          `json:"scope"`
	Duration          *scope.DurationPolicy `json:"duration,omitempty"`
	DefaultExpiry     *scope.Duration       `json:"default_expiry,omitempty"`
	FreshAuth         *scope.Duration       `json:"fresh_auth,omitempty"`
	Requesters        *Requesters           `json:"requesters,omitempty"`
	Workflow          string                `json:"workflow,omitempty"`
}

var keyRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// Querier is the read interface shared by *sql.DB and *sql.Tx.
type Querier = querier

func (in *StandingInput) validate() error {
	if n := len(in.Panel); n == 0 || n > MaxSeats {
		return invalid(`"panel" needs 1 to %d humans`, MaxSeats)
	}
	seen := map[string]bool{}
	for _, n := range in.Panel {
		if seen[n] {
			return invalid("%q appears twice in \"panel\"", n)
		}
		seen[n] = true
	}
	if in.Quorum == 0 {
		in.Quorum = 1
	}
	if in.Quorum < 1 || in.Quorum > len(in.Panel) {
		return invalid(`"quorum" must be between 1 and %d`, len(in.Panel))
	}
	if in.MinHumanApprovals < 0 || in.MinHumanApprovals > in.Quorum {
		return invalid(`"min_human_approvals" must be between 0 and quorum`)
	}
	if t := strings.TrimSpace(in.Title); t == "" || len(t) > MaxTitleLen {
		return invalid(`"title" must be 1 to %d characters`, MaxTitleLen)
	}
	if len(in.Question) > MaxQuestionLen || len(in.Description) > MaxJustificationLen {
		return invalid(`"question" or "description" too long`)
	}
	if err := in.Scope.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := in.Duration.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if in.Duration != nil && in.Duration.Until != nil {
		return invalid("a standing request's duration can't have an until: each case may give its own")
	}
	for _, d := range []*scope.Duration{in.DefaultExpiry, in.FreshAuth} {
		if d != nil && *d <= 0 {
			return invalid("durations must be positive")
		}
	}
	return nil
}

// CreateStanding creates a standing request owned by the human owner, on
// one of the owner's clients.
func (s *Store) CreateStanding(ctx context.Context, owner Principal, in StandingInput) (StandingRequest, error) {
	if !keyRE.MatchString(in.Key) {
		return StandingRequest{}, invalid("key %q must match %s", in.Key, keyRE)
	}
	if err := in.validate(); err != nil {
		return StandingRequest{}, err
	}
	id := newID()
	err := s.write(ctx, func(tx *sql.Tx) error {
		var clientID string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM clients WHERE name = ? AND owner_id = ? AND revoked_at IS NULL`,
			in.Client, owner.ID).Scan(&clientID); err != nil {
			return invalid("you own no client %q", in.Client)
		}
		panel, err := s.checkPanel(ctx, tx, owner.ID, clientID, in.Panel)
		if err != nil {
			return err
		}
		if err := s.checkWorkflow(ctx, tx, owner, "", in); err != nil {
			return err
		}
		cols := standingCols(in, panel)
		_, err = tx.ExecContext(ctx, `
			INSERT INTO standing_requests (id, client_id, key, owner_id, panel, quorum, veto, min_human_approvals,
			  title, question, description, scope, duration, default_expiry_ms, fresh_auth_ms, requesters, workflow, created_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			append([]any{id, clientID, in.Key, owner.ID}, append(cols, toMS(s.now()))...)...)
		if isUnique(err) {
			return fmt.Errorf("%w: standing request %q exists", ErrConflict, in.Key)
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, owner.By(), "standing.create", "standing", id,
			map[string]any{"key": in.Key, "panel": len(panel), "quorum": in.Quorum, "workflow": in.Workflow})
	})
	if err != nil {
		return StandingRequest{}, err
	}
	return standingByKey(ctx, s.r, in.Key)
}

// UpdateStanding replaces a standing request's policy. Existing cases keep
// what they were filed with.
func (s *Store) UpdateStanding(ctx context.Context, owner Principal, key string, in StandingInput) (StandingRequest, error) {
	if err := in.validate(); err != nil {
		return StandingRequest{}, err
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		st, err := standingByKey(ctx, tx, key)
		if err != nil || st.Owner.ID != owner.ID || st.Archived {
			return ErrNotFound
		}
		panel, err := s.checkPanel(ctx, tx, owner.ID, st.Client.ID, in.Panel)
		if err != nil {
			return err
		}
		if err := s.checkWorkflow(ctx, tx, owner, st.Workflow, in); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE standing_requests SET panel = ?, quorum = ?, veto = ?, min_human_approvals = ?, title = ?,
			  question = ?, description = ?, scope = ?, duration = ?, default_expiry_ms = ?, fresh_auth_ms = ?,
			  requesters = ?, workflow = ? WHERE id = ?`,
			append(standingCols(in, panel), st.ID)...); err != nil {
			return err
		}
		return s.audit(ctx, tx, owner.By(), "standing.update", "standing", st.ID, map[string]any{"key": key})
	})
	if err != nil {
		return StandingRequest{}, err
	}
	return standingByKey(ctx, s.r, key)
}

// ArchiveStanding stops new cases of a standing request.
func (s *Store) ArchiveStanding(ctx context.Context, owner Principal, key string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		st, err := standingByKey(ctx, tx, key)
		if err != nil || st.Owner.ID != owner.ID || st.Archived {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `UPDATE standing_requests SET archived_at = ? WHERE id = ?`,
			toMS(s.now()), st.ID); err != nil {
			return err
		}
		return s.audit(ctx, tx, owner.By(), "standing.archive", "standing", st.ID, map[string]any{"key": key})
	})
}

func standingCols(in StandingInput, panel []string) []any {
	veto := true
	if in.Veto != nil {
		veto = *in.Veto
	}
	panelJSON, _ := json.Marshal(panel)
	scopeJSON, _ := json.Marshal(in.Scope)
	var dur, req, wf sql.NullString
	if in.Duration != nil {
		b, _ := json.Marshal(in.Duration)
		dur = sql.NullString{String: string(b), Valid: true}
	}
	if in.Requesters != nil {
		b, _ := json.Marshal(in.Requesters)
		req = sql.NullString{String: string(b), Valid: true}
	}
	wf = sql.NullString{String: in.Workflow, Valid: in.Workflow != ""}
	ms := func(d *scope.Duration) sql.NullInt64 {
		if d == nil {
			return sql.NullInt64{}
		}
		return sql.NullInt64{Int64: time.Duration(*d).Milliseconds(), Valid: true}
	}
	return []any{string(panelJSON), in.Quorum, veto, in.MinHumanApprovals, strings.TrimSpace(in.Title),
		in.Question, in.Description, string(scopeJSON), dur, ms(in.DefaultExpiry), ms(in.FreshAuth), req, wf}
}

// checkPanel resolves panel names to active humans who own or accepted the
// client (D5).
func (s *Store) checkPanel(ctx context.Context, tx *sql.Tx, ownerID, clientID string, names []string) ([]string, error) {
	ids := make([]string, len(names))
	for i, n := range names {
		err := tx.QueryRowContext(ctx, `
			SELECT a.id FROM actors a WHERE a.name = ? AND a.kind = 'human' AND a.state = 'active'
			  AND (a.id = ? OR EXISTS (SELECT 1 FROM client_acceptance ca WHERE ca.human_id = a.id AND ca.client_id = ?))`,
			n, ownerID, clientID).Scan(&ids[i])
		if err != nil {
			return nil, fmt.Errorf("%w: cannot ask %q", ErrNotAccepted, n)
		}
	}
	return ids, nil
}

// checkWorkflow guards workflow bindings. A workflow-backed standing
// request makes executors act on its panel's say-so, so only admins may
// create one, bind or unbind a workflow, or edit one (panel, quorum,
// requesters, limits).
func (s *Store) checkWorkflow(ctx context.Context, tx *sql.Tx, owner Principal, prev string, in StandingInput) error {
	if in.Workflow == "" && prev == "" {
		return nil
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM roles WHERE actor_id = ? AND role = ?`, owner.ID, RoleAdmin).
		Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: only admins create or change workflow-backed standing requests", ErrForbidden)
	}
	if in.Workflow == "" {
		return nil
	}
	return s.checkInstance(ctx, tx, in.Workflow, in.Scope, in.Duration)
}

// Standing returns a standing request by key.
func (s *Store) Standing(ctx context.Context, key string) (StandingRequest, error) {
	return standingByKey(ctx, s.r, key)
}

func standingByKey(ctx context.Context, q querier, key string) (StandingRequest, error) {
	var id string
	if err := q.QueryRowContext(ctx, `SELECT id FROM standing_requests WHERE key = ?`, key).Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return StandingRequest{}, ErrNotFound
		}
		return StandingRequest{}, err
	}
	return standingByID(ctx, q, id)
}

func standingByID(ctx context.Context, q querier, id string) (StandingRequest, error) {
	var st StandingRequest
	var panelJSON, scopeJSON string
	var dur, req, wf sql.NullString
	var defExp, fresh, archived sql.NullInt64
	var created int64
	err := q.QueryRowContext(ctx, `
		SELECT s.id, s.key, s.client_id, c.name, s.owner_id, o.name, s.panel, s.quorum, s.veto, s.min_human_approvals,
		       s.title, s.question, s.description, s.scope, s.duration, s.default_expiry_ms, s.fresh_auth_ms,
		       s.requesters, s.workflow, s.created_at, s.archived_at
		FROM standing_requests s JOIN clients c ON c.id = s.client_id JOIN actors o ON o.id = s.owner_id
		WHERE s.id = ?`, id).Scan(
		&st.ID, &st.Key, &st.Client.ID, &st.Client.Name, &st.Owner.ID, &st.Owner.Name, &panelJSON, &st.Quorum,
		&st.Veto, &st.MinHumanApprovals, &st.Title, &st.Question, &st.Description, &scopeJSON, &dur, &defExp,
		&fresh, &req, &wf, &created, &archived)
	if errors.Is(err, sql.ErrNoRows) {
		return st, ErrNotFound
	}
	if err != nil {
		return st, err
	}
	st.Client.Kind, st.Owner.Kind = "client", "human"
	var panel []string
	if err := json.Unmarshal([]byte(panelJSON), &panel); err != nil {
		return st, err
	}
	for _, pid := range panel {
		var r Ref
		if err := q.QueryRowContext(ctx, `SELECT id, name, kind FROM actors WHERE id = ?`, pid).
			Scan(&r.ID, &r.Name, &r.Kind); err != nil {
			return st, err
		}
		st.Panel = append(st.Panel, r)
	}
	if err := json.Unmarshal([]byte(scopeJSON), &st.Scope); err != nil {
		return st, err
	}
	if dur.Valid {
		st.Duration = &scope.DurationPolicy{}
		if err := json.Unmarshal([]byte(dur.String), st.Duration); err != nil {
			return st, err
		}
	}
	if req.Valid {
		st.Requesters = &Requesters{}
		if err := json.Unmarshal([]byte(req.String), st.Requesters); err != nil {
			return st, err
		}
	}
	if defExp.Valid {
		d := scope.Duration(time.Duration(defExp.Int64) * time.Millisecond)
		st.DefaultExpiry = &d
	}
	if fresh.Valid {
		d := time.Duration(fresh.Int64) * time.Millisecond
		st.FreshAuth = &d
		sd := scope.Duration(d)
		st.FreshAuthJSON = &sd
	}
	st.Workflow = wf.String
	st.CreatedAt = fromMS(created)
	st.Archived = archived.Valid
	return st, nil
}

// ListStanding lists standing requests visible to p: a client's own; for a
// human, those they own, sit on, or may file cases of; for an agent, those
// it may file cases of.
func (s *Store) ListStanding(ctx context.Context, p Principal) ([]StandingRequest, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id FROM standing_requests WHERE archived_at IS NULL ORDER BY key`)
	if err != nil {
		return nil, err
	}
	ids, err := scanIDs(rows)
	if err != nil {
		return nil, err
	}
	var out []StandingRequest
	for _, id := range ids {
		st, err := standingByID(ctx, s.r, id)
		if err != nil {
			return nil, err
		}
		ok, err := s.canSeeStanding(ctx, p, st)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, st)
		}
	}
	return out, nil
}

func (s *Store) canSeeStanding(ctx context.Context, p Principal, st StandingRequest) (bool, error) {
	switch string(p.Kind) {
	case "client":
		return st.Client.ID == p.ID, nil
	case "human", "agent":
		if st.Owner.ID == p.ID || slices.ContainsFunc(st.Panel, func(r Ref) bool { return r.ID == p.ID }) {
			return true, nil
		}
		var n int
		if err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM delegations WHERE scope_kind = 'standing'
			AND scope_id = ? AND delegate_id = ? AND revoked_at IS NULL`, st.ID, p.ID).Scan(&n); err != nil {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
		return s.mayRequest(ctx, s.r, st, p.ID)
	}
	return false, nil
}

// mayRequest reports whether actor may file cases of st.
func (s *Store) mayRequest(ctx context.Context, q querier, st StandingRequest, actorID string) (bool, error) {
	if st.Requesters == nil {
		return false, nil
	}
	var kind, name, state string
	var claimsJSON sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT kind, name, state, claims FROM actors WHERE id = ?`, actorID).
		Scan(&kind, &name, &state, &claimsJSON); err != nil {
		return false, nil
	}
	if state != StateActive {
		return false, nil
	}
	list := st.Requesters.Agents
	if kind == "human" {
		list = st.Requesters.Humans
	}
	if slices.Contains(list, "*") || slices.Contains(list, name) {
		return true, nil
	}
	if kind != "human" || len(st.Requesters.Claims) == 0 || !claimsJSON.Valid {
		return false, nil
	}
	var claims map[string]any
	if err := json.Unmarshal([]byte(claimsJSON.String), &claims); err != nil {
		return false, nil
	}
	for k, want := range st.Requesters.Claims {
		if claimMatches(claims[k], want) {
			return true, nil
		}
	}
	return false, nil
}

// claimMatches reports whether a claim value (a string or list of strings)
// contains any of want.
func claimMatches(v any, want []string) bool {
	switch x := v.(type) {
	case string:
		return slices.Contains(want, x)
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok && slices.Contains(want, s) {
				return true
			}
		}
	}
	return false
}
