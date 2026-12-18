package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/deweysasser/authority-service/internal/route"
)

// Delegation errors (spec §4.3).
var (
	ErrAlreadySeated   = errors.New("already seated")
	ErrDelegationCycle = errors.New("delegation cycle")
)

// Delegation hands what routes to a human on to another actor.
type Delegation struct {
	ID        string     `json:"id"`
	Delegator Ref        `json:"delegator"`
	Delegate  Ref        `json:"delegate"`
	ScopeKind string     `json:"scope_kind"` // request | standing
	ScopeID   string     `json:"scope_id"`
	ScopeName string     `json:"scope_name"` // request title or standing key
	Note      string     `json:"note,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// actorInfo caches kind and state lookups within one transaction.
type actorInfo struct {
	ctx   context.Context
	q     querier
	cache map[string][2]string
}

func newActorInfo(ctx context.Context, q querier) *actorInfo {
	return &actorInfo{ctx: ctx, q: q, cache: map[string][2]string{}}
}

func (a *actorInfo) get(id string) [2]string {
	if v, ok := a.cache[id]; ok {
		return v
	}
	var v [2]string
	_ = a.q.QueryRowContext(a.ctx, `SELECT kind, state FROM actors WHERE id = ?`, id).Scan(&v[0], &v[1])
	a.cache[id] = v
	return v
}

func (a *actorInfo) isHuman(id string) bool { return a.get(id)[0] == "human" }
func (a *actorInfo) active(id string) bool  { return a.get(id)[1] == StateActive }

// graphFor loads the live delegations that apply to a request.
func graphFor(ctx context.Context, q querier, reqID, standingID string) (route.Graph, error) {
	g := route.Graph{Request: map[string]string{}, Standing: map[string]string{}}
	rows, err := q.QueryContext(ctx, `
		SELECT scope_kind, delegator_id, delegate_id FROM delegations
		WHERE revoked_at IS NULL AND ((scope_kind = 'request' AND scope_id = ?) OR (scope_kind = 'standing' AND scope_id = ?))`,
		reqID, standingID)
	if err != nil {
		return g, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var kind, from, to string
		if err := rows.Scan(&kind, &from, &to); err != nil {
			return g, err
		}
		if kind == "request" {
			g.Request[from] = to
		} else {
			g.Standing[from] = to
		}
	}
	return g, rows.Err()
}

type seatRow struct {
	no              int
	owner, assignee string
	chain           []string
}

func loadSeatRows(ctx context.Context, q querier, reqID string) ([]seatRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT seat_no, owner_id, assignee_id, chain FROM seats WHERE request_id = ? ORDER BY seat_no`, reqID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []seatRow
	for rows.Next() {
		var sr seatRow
		var chain string
		if err := rows.Scan(&sr.no, &sr.owner, &sr.assignee, &chain); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(chain), &sr.chain); err != nil {
			return nil, err
		}
		out = append(out, sr)
	}
	return out, rows.Err()
}

// reroute recomputes every seat's chain of an open request (pending, or
// resolved but still revisable) and records
// the changes, emitting EvAssigned for each seat whose assignee changed (for
// every seat when initial). It returns the number of seats re-routed.
func (s *Store) reroute(ctx context.Context, tx *sql.Tx, reqID string, initial ...bool) (int, error) {
	first := len(initial) > 0 && initial[0]
	var state string
	var standingID, requester sql.NullString
	var freshAuth sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT state, standing_id, requested_by, fresh_auth_ms FROM requests WHERE id = ?`, reqID).
		Scan(&state, &standingID, &requester, &freshAuth); err != nil {
		return 0, err
	}
	if state != ReqPending && state != ReqApproved && state != ReqRejected {
		return 0, nil
	}
	seats, err := loadSeatRows(ctx, tx, reqID)
	if err != nil {
		return 0, err
	}
	g, err := graphFor(ctx, tx, reqID, standingID.String)
	if err != nil {
		return 0, err
	}
	in := make([]route.Seat, len(seats))
	voted := make([]map[string]bool, len(seats))
	for i, st := range seats {
		in[i] = route.Seat{Owner: st.owner, Skip: map[string]bool{}}
		voted[i] = map[string]bool{}
	}
	rows, err := tx.QueryContext(ctx, `SELECT seat_no, actor_id FROM escalation_skips WHERE request_id = ?`, reqID)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var no int
		var a string
		if err := rows.Scan(&no, &a); err != nil {
			_ = rows.Close()
			return 0, err
		}
		in[no-1].Skip[a] = true
	}
	if err := closeRows(rows); err != nil {
		return 0, err
	}
	rows, err = tx.QueryContext(ctx, `SELECT DISTINCT seat_no, actor_id FROM votes WHERE request_id = ?`, reqID)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var no int
		var a string
		if err := rows.Scan(&no, &a); err != nil {
			_ = rows.Close()
			return 0, err
		}
		voted[no-1][a] = true
	}
	if err := closeRows(rows); err != nil {
		return 0, err
	}

	ai := newActorInfo(ctx, tx)
	routable := ai.active
	if freshAuth.Valid {
		// fresh_auth asks for a human who signed in recently; agents can't
		// step up, so such requests never route to them.
		routable = func(a string) bool { return ai.active(a) && ai.isHuman(a) }
	}
	chains := route.Route(g, in, route.Options{IsHuman: ai.isHuman, Active: routable,
		Requester: requester.String, Voted: voted})

	var changed []int
	for i, c := range chains {
		if !slices.Equal(c, seats[i].chain) {
			changed = append(changed, i)
		}
	}
	// Two passes keep UNIQUE(request_id, assignee_id) satisfied: an owner is
	// never another seat's assignee, so parking each seat on its owner first
	// can't collide.
	for _, i := range changed {
		if _, err := tx.ExecContext(ctx, `UPDATE seats SET assignee_id = owner_id WHERE request_id = ? AND seat_no = ?`,
			reqID, seats[i].no); err != nil {
			return 0, err
		}
	}
	n := 0
	for i, c := range chains {
		newAssignee := c[len(c)-1]
		if slices.Contains(changed, i) {
			b, _ := json.Marshal(c)
			if _, err := tx.ExecContext(ctx, `UPDATE seats SET assignee_id = ?, chain = ? WHERE request_id = ? AND seat_no = ?`,
				newAssignee, string(b), reqID, seats[i].no); err != nil {
				return 0, err
			}
		}
		if first || newAssignee != seats[i].assignee {
			if !first {
				n++
				if err := s.audit(ctx, tx, System, "request.reroute", "request", reqID,
					map[string]any{"seat": seats[i].no, "from": seats[i].assignee, "to": newAssignee}); err != nil {
					return 0, err
				}
			}
			// Only a pending request asks its new assignee to vote; on a
			// resolved one the seat just moves (audited above).
			if state == ReqPending {
				if err := s.emit(ctx, tx, Event{Kind: EvAssigned, RequestID: reqID, Seat: seats[i].no,
					Actor: newAssignee, PrevActor: seats[i].assignee}); err != nil {
					return 0, err
				}
			}
		}
	}
	return n, nil
}

// rerouteStanding re-routes every open case of a standing request: an
// unvoted seat on a resolved request can still vote (and veto), so a
// revoked delegate must lose it there too.
func (s *Store) rerouteStanding(ctx context.Context, tx *sql.Tx, standingID string) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM requests WHERE standing_id = ? AND state IN ('pending', 'approved', 'rejected')`, standingID)
	if err != nil {
		return 0, err
	}
	ids, err := scanIDs(rows)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, id := range ids {
		n, err := s.reroute(ctx, tx, id)
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

// rerouteActor re-routes every open request where actor is in a chain
// (after it was suspended, rejected or resumed).
func (s *Store) rerouteActor(ctx context.Context, tx *sql.Tx, actorID string) error {
	// Requests where the actor is in a chain now, or could be (a live
	// delegation to it applies).
	rows, err := tx.QueryContext(ctx, `
		SELECT DISTINCT r.id FROM requests r JOIN seats st ON st.request_id = r.id
		WHERE r.state IN ('pending', 'approved', 'rejected') AND (
		  EXISTS (SELECT 1 FROM json_each(st.chain) WHERE value = ?1)
		  OR EXISTS (SELECT 1 FROM delegations d WHERE d.delegate_id = ?1 AND d.revoked_at IS NULL
		    AND ((d.scope_kind = 'request' AND d.scope_id = r.id) OR (d.scope_kind = 'standing' AND d.scope_id = r.standing_id))))`,
		actorID)
	if err != nil {
		return err
	}
	ids, err := scanIDs(rows)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := s.reroute(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}

func checkErr(err error) error {
	switch {
	case errors.Is(err, route.ErrCycle):
		return fmt.Errorf("%w: it would form a cycle", ErrDelegationCycle)
	case errors.Is(err, route.ErrTooDeep):
		return fmt.Errorf("%w: chains are limited to %d hops", ErrDelegationCycle, route.MaxHops)
	}
	return err
}

func (s *Store) activeActorByName(ctx context.Context, tx *sql.Tx, name string) (string, string, error) {
	var id, kind, state string
	err := tx.QueryRowContext(ctx, `SELECT id, kind, state FROM actors WHERE name = ?`, name).Scan(&id, &kind, &state)
	if err != nil || state != StateActive {
		return "", "", invalid("no active actor %q", name)
	}
	return id, kind, nil
}

// Delegate hands the caller's place on a pending request to the actor
// named to (spec §4.3). A later delegation by the same human re-points it.
func (s *Store) Delegate(ctx context.Context, p Principal, reqID, to, note string) (Request, error) {
	if len(note) > MaxNoteLen {
		return Request{}, invalid("note too long")
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		req, err := loadRequest(ctx, tx, reqID, s.now())
		if err != nil || !req.CanSee(p.ID) {
			return ErrNotFound
		}
		if string(p.Kind) != "human" {
			return fmt.Errorf("%w: agents escalate instead of delegating", ErrForbidden)
		}
		if req.State != ReqPending {
			return fmt.Errorf("%w: request is %s", ErrClosed, req.State)
		}
		var roots []string
		var mySeats []int
		for _, st := range req.Seats {
			roots = append(roots, st.Owner.ID)
			if slices.Contains(st.chainIDs, p.ID) {
				mySeats = append(mySeats, st.Seat)
			}
		}
		if len(mySeats) == 0 {
			return fmt.Errorf("%w: nothing on this request routes to you", ErrForbidden)
		}
		delegate, _, err := s.activeActorByName(ctx, tx, to)
		if err != nil {
			return err
		}
		if delegate == p.ID {
			return invalid("cannot delegate to yourself")
		}
		standingID := ""
		if req.Standing != nil {
			standingID = req.Standing.ID
		}
		g, err := graphFor(ctx, tx, reqID, standingID)
		if err != nil {
			return err
		}
		if err := route.Check(g, true, p.ID, delegate, roots); err != nil {
			return checkErr(err)
		}
		if err := s.createDelegation(ctx, tx, p, delegate, "request", reqID, note); err != nil {
			return err
		}
		n, err := s.reroute(ctx, tx, reqID)
		if err != nil {
			return err
		}
		after, err := loadSeatRows(ctx, tx, reqID)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(after, func(sr seatRow) bool {
			return slices.Contains(mySeats, sr.no) && slices.Contains(sr.chain, delegate)
		}) {
			return fmt.Errorf("%w: %s already holds or voted on another seat", ErrAlreadySeated, to)
		}
		return s.audit(ctx, tx, p.By(), "delegation.create", "request", reqID,
			map[string]any{"delegate": delegate, "rerouted": n})
	})
	if err != nil {
		return Request{}, err
	}
	return s.Request(ctx, reqID)
}

// DelegateStanding delegates the caller's seat on every case of a standing
// request (current pending ones and future ones).
func (s *Store) DelegateStanding(ctx context.Context, p Principal, key, to, note string) (Delegation, error) {
	if len(note) > MaxNoteLen {
		return Delegation{}, invalid("note too long")
	}
	var id string
	err := s.write(ctx, func(tx *sql.Tx) error {
		st, err := standingByKey(ctx, tx, key)
		if err != nil || st.Archived {
			return ErrNotFound
		}
		if string(p.Kind) != "human" {
			return fmt.Errorf("%w: only humans delegate", ErrForbidden)
		}
		var roots []string
		for _, m := range st.Panel {
			roots = append(roots, m.ID)
		}
		g, err := graphFor(ctx, tx, "", st.ID)
		if err != nil {
			return err
		}
		// The caller must sit on the panel or be a standing delegate already.
		if !slices.Contains(roots, p.ID) && !slices.Contains(mapValues(g.Standing), p.ID) {
			return ErrNotFound
		}
		delegate, _, err := s.activeActorByName(ctx, tx, to)
		if err != nil {
			return err
		}
		if delegate == p.ID {
			return invalid("cannot delegate to yourself")
		}
		if err := route.Check(g, false, p.ID, delegate, roots); err != nil {
			return checkErr(err)
		}
		if err := s.createDelegation(ctx, tx, p, delegate, "standing", st.ID, note); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT id FROM delegations WHERE delegator_id = ? AND scope_kind = 'standing'
			AND scope_id = ? AND revoked_at IS NULL`, p.ID, st.ID).Scan(&id); err != nil {
			return err
		}
		n, err := s.rerouteStanding(ctx, tx, st.ID)
		if err != nil {
			return err
		}
		if err := s.audit(ctx, tx, p.By(), "delegation.create", "standing", st.ID,
			map[string]any{"delegate": delegate, "rerouted": n}); err != nil {
			return err
		}
		return s.emit(ctx, tx, Event{Kind: EvDelegated, Standing: st.ID, Actor: delegate, PrevActor: p.ID})
	})
	if err != nil {
		return Delegation{}, err
	}
	return s.delegation(ctx, s.r, id)
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// createDelegation revokes the delegator's live delegation for the same
// scope (re-pointing) and inserts the new one.
func (s *Store) createDelegation(ctx context.Context, tx *sql.Tx, p Principal, delegate, kind, scopeID, note string) error {
	now := toMS(s.now())
	if _, err := tx.ExecContext(ctx, `UPDATE delegations SET revoked_at = ? WHERE delegator_id = ? AND scope_kind = ?
		AND scope_id = ? AND revoked_at IS NULL`, now, p.ID, kind, scopeID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO delegations (id, delegator_id, delegate_id, scope_kind, scope_id, note, created_at)
		VALUES (?,?,?,?,?,?,?)`, newID(), p.ID, delegate, kind, scopeID, note, now)
	if err != nil {
		return err
	}
	if kind == "request" {
		return s.emit(ctx, tx, Event{Kind: EvDelegated, RequestID: scopeID, Actor: delegate, PrevActor: p.ID, Note: note})
	}
	return nil
}

// RevokeDelegation revokes a delegation. The delegator may, and so may any
// human whose own delegation leads to the delegator (anyone up the chain).
func (s *Store) RevokeDelegation(ctx context.Context, p Principal, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		d, err := s.delegation(ctx, tx, id)
		if err != nil || d.RevokedAt != nil {
			return ErrNotFound
		}
		if d.Delegator.ID != p.ID {
			ok, err := s.upstreamOf(ctx, tx, d, p.ID)
			if err != nil {
				return err
			}
			if !ok {
				return ErrNotFound
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE delegations SET revoked_at = ? WHERE id = ?`, toMS(s.now()), id); err != nil {
			return err
		}
		var n int
		if d.ScopeKind == "request" {
			n, err = s.reroute(ctx, tx, d.ScopeID)
		} else {
			n, err = s.rerouteStanding(ctx, tx, d.ScopeID)
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, p.By(), "delegation.revoke", d.ScopeKind, d.ScopeID,
			map[string]any{"delegation": id, "rerouted": n})
	})
}

// upstreamOf reports whether actor reaches d's delegator by following live
// delegations of the same scope.
func (s *Store) upstreamOf(ctx context.Context, tx *sql.Tx, d Delegation, actor string) (bool, error) {
	reqID, standingID := "", ""
	if d.ScopeKind == "request" {
		reqID = d.ScopeID
		var sid sql.NullString
		_ = tx.QueryRowContext(ctx, `SELECT standing_id FROM requests WHERE id = ?`, reqID).Scan(&sid)
		standingID = sid.String
	} else {
		standingID = d.ScopeID
	}
	g, err := graphFor(ctx, tx, reqID, standingID)
	if err != nil {
		return false, err
	}
	cur := actor
	for range route.MaxHops + 1 {
		nxt, ok := g.Request[cur]
		if !ok {
			nxt, ok = g.Standing[cur]
		}
		if !ok {
			return false, nil
		}
		if nxt == d.Delegator.ID {
			return true, nil
		}
		cur = nxt
	}
	return false, nil
}

func (s *Store) delegation(ctx context.Context, q querier, id string) (Delegation, error) {
	var d Delegation
	var created int64
	var revoked sql.NullInt64
	err := q.QueryRowContext(ctx, `
		SELECT d.id, d.delegator_id, a.name, a.kind, d.delegate_id, b.name, b.kind, d.scope_kind, d.scope_id, d.note,
		       d.created_at, d.revoked_at,
		       COALESCE((SELECT title FROM requests WHERE id = d.scope_id), (SELECT key FROM standing_requests WHERE id = d.scope_id), '')
		FROM delegations d JOIN actors a ON a.id = d.delegator_id JOIN actors b ON b.id = d.delegate_id
		WHERE d.id = ?`, id).Scan(&d.ID, &d.Delegator.ID, &d.Delegator.Name, &d.Delegator.Kind, &d.Delegate.ID,
		&d.Delegate.Name, &d.Delegate.Kind, &d.ScopeKind, &d.ScopeID, &d.Note, &created, &revoked, &d.ScopeName)
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	d.CreatedAt, d.RevokedAt = fromMS(created), ptrMS(revoked)
	return d, err
}

// Delegations lists the live delegations the actor gave or received.
func (s *Store) Delegations(ctx context.Context, actorID string) ([]Delegation, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id FROM delegations WHERE revoked_at IS NULL
		AND (delegator_id = ? OR delegate_id = ?) ORDER BY created_at DESC`, actorID, actorID)
	if err != nil {
		return nil, err
	}
	ids, err := scanIDs(rows)
	if err != nil {
		return nil, err
	}
	out := make([]Delegation, 0, len(ids))
	for _, id := range ids {
		d, err := s.delegation(ctx, s.r, id)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// Escalate hands a seat back up the chain: the caller (an assignee that is
// not the seat's owner) is skipped for this request (spec §4.3).
func (s *Store) Escalate(ctx context.Context, p Principal, reqID, note string) (Request, error) {
	if len(note) > MaxNoteLen {
		return Request{}, invalid("note too long")
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		req, err := loadRequest(ctx, tx, reqID, s.now())
		if err != nil || !req.CanSee(p.ID) {
			return ErrNotFound
		}
		if req.State != ReqPending {
			return fmt.Errorf("%w: request is %s", ErrClosed, req.State)
		}
		var seat *Seat
		for i := range req.Seats {
			if req.Seats[i].Assignee.ID == p.ID {
				seat = &req.Seats[i]
			}
		}
		if seat == nil || seat.Owner.ID == p.ID {
			return fmt.Errorf("%w: you are not a delegated assignee here", ErrForbidden)
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO escalation_skips (request_id, seat_no, actor_id, note, at)
			VALUES (?,?,?,?,?)`, reqID, seat.Seat, p.ID, note, toMS(s.now())); err != nil {
			return err
		}
		if _, err := s.reroute(ctx, tx, reqID); err != nil {
			return err
		}
		var back string
		if err := tx.QueryRowContext(ctx, `SELECT assignee_id FROM seats WHERE request_id = ? AND seat_no = ?`,
			reqID, seat.Seat).Scan(&back); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, p.By(), "request.escalate", "request", reqID,
			map[string]any{"seat": seat.Seat, "to": back}); err != nil {
			return err
		}
		return s.emit(ctx, tx, Event{Kind: EvEscalated, RequestID: reqID, Seat: seat.Seat, Actor: p.ID,
			PrevActor: back, Note: note})
	})
	if err != nil {
		return Request{}, err
	}
	return s.Request(ctx, reqID)
}
