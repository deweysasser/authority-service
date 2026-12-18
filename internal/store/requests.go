package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/deweysasser/authority-service/internal/scope"
)

// Request states (spec §4.2). Pending, approved and rejected are open.
const (
	ReqPending   = "pending"
	ReqApproved  = "approved"
	ReqRejected  = "rejected"
	ReqLapsed    = "lapsed"
	ReqWithdrawn = "withdrawn"
	ReqExpired   = "expired"
	ReqClosed    = "closed"
)

// Limits.
const (
	MaxSeats            = 20
	MaxTitleLen         = 200
	MaxJustificationLen = 8000
	MaxQuestionLen      = 1000
	MaxNoteLen          = 2000
	MaxContextBytes     = 16 << 10
)

// Names is a list of names that also accepts a single JSON string.
type Names []string

// UnmarshalJSON accepts "alice" or ["alice", "bob"].
func (n *Names) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*n = Names{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return errors.New(`"to" must be a name or a list of names`)
	}
	*n = many
	return nil
}

// Ref names an actor or client in a document.
type Ref struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind,omitempty"`
}

// VoteDoc is a seat's current vote. An approval lasts for up to Duration,
// counted from the request's approved_at, and not past Until.
type VoteDoc struct {
	Choice   string          `json:"choice"` // approve | reject
	Scope    scope.Values    `json:"scope,omitempty"`
	Duration *scope.Duration `json:"duration,omitempty"`
	Until    *time.Time      `json:"until,omitempty"`
	// ValidUntil is when the approval ends; absent while that isn't known
	// (a duration that hasn't started) or it is open-ended.
	ValidUntil *time.Time `json:"valid_until,omitempty"`
	// Expired means the approval has ended and no longer counts. On a
	// pending request the seat is asked again.
	Expired bool      `json:"expired,omitempty"`
	Note    string    `json:"note,omitempty"`
	By      Ref       `json:"by"`
	At      time.Time `json:"at"`
	VoteRev int       `json:"vote_rev"`
}

func (v *VoteDoc) limit() scope.Limit {
	return scope.Limit{Duration: (*time.Duration)(v.Duration), Until: v.Until}
}

// setEnd fills ValidUntil and Expired. approvedAt starts the duration.
func (v *VoteDoc) setEnd(approvedAt *time.Time, now time.Time) {
	switch {
	case approvedAt != nil:
		v.ValidUntil = v.limit().End(*approvedAt)
	case v.Duration == nil:
		v.ValidUntil = v.Until
	}
	end := v.ValidUntil
	if end == nil {
		end = v.Until // the duration hasn't started, but this can pass
	}
	v.Expired = end != nil && !end.After(now)
}

// Seat is one approver slot.
type Seat struct {
	Seat     int      `json:"seat"`
	Owner    Ref      `json:"owner"`
	Assignee Ref      `json:"assignee"`
	Chain    []Ref    `json:"chain"`
	Vote     *VoteDoc `json:"vote"`

	chainIDs []string
}

// Tally counts current votes. While a request is pending, an approval that
// has ended counts as not voted.
type Tally struct {
	Approve  int `json:"approve"`
	Reject   int `json:"reject"`
	NotVoted int `json:"not_voted"`
}

// ResultRev is one result revision.
type ResultRev struct {
	Revision   int          `json:"revision"`
	Status     string       `json:"status"`
	Scope      scope.Values `json:"scope,omitempty"`
	ValidUntil *time.Time   `json:"valid_until,omitempty"`
	Reason     string       `json:"reason"`
	Tally      Tally        `json:"tally"`
	At         time.Time    `json:"at"`
}

// Request is the request document (spec §6.1), the same for every viewer.
type Request struct {
	ID                string                `json:"id"`
	Code              string                `json:"code"`
	State             string                `json:"state"`
	Revision          int                   `json:"revision"`
	Client            Ref                   `json:"client"`
	Standing          *Ref                  `json:"standing,omitempty"` // Name is the key
	RequestedBy       *Ref                  `json:"requested_by"`
	FreshAuth         *scope.Duration       `json:"fresh_auth,omitempty"`
	Renews            string                `json:"renews,omitempty"`
	Title             string                `json:"title"`
	Justification     string                `json:"justification"`
	Question          string                `json:"question"`
	Scope             scope.Schema          `json:"scope"`
	Duration          *scope.DurationPolicy `json:"duration,omitempty"`
	Quorum            int                   `json:"quorum"`
	Veto              bool                  `json:"veto"`
	MinHumanApprovals int                   `json:"min_human_approvals"`
	Priority          string                `json:"priority"`
	Revisable         bool                  `json:"revisable"`
	Context           json.RawMessage       `json:"context,omitempty"`
	Seats             []Seat                `json:"seats"`
	Tally             Tally                 `json:"tally"`
	Result            *ResultRev            `json:"result"`
	History           []ResultRev           `json:"history"`
	CreatedAt         time.Time             `json:"created_at"`
	// ApprovedAt is when enough people first approved. It starts every
	// approval's duration, once: later votes don't move it.
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	ClosedAt   *time.Time `json:"closed_at,omitempty"`
	ActedOn    *int       `json:"acted_on,omitempty"`
	CloseNote  string     `json:"close_note,omitempty"`

	callback string
}

// Callback returns the asker's callback URL, if any. It is not part of the
// document: only the asker set it and only the dispatcher uses it.
func (r *Request) Callback() string { return r.callback }

// Terminal reports whether no further change is possible, except a closed
// time-limited approval lapsing.
func (r *Request) Terminal() bool {
	switch r.State {
	case ReqLapsed, ReqWithdrawn, ReqExpired:
		return true
	case ReqClosed:
		return r.Result == nil || r.Result.Status != ReqApproved || r.Result.ValidUntil == nil
	}
	return false
}

// CanSee reports whether actor (a human or agent id) is in any seat's chain.
func (r *Request) CanSee(actorID string) bool {
	if r.RequestedBy != nil && r.RequestedBy.ID == actorID {
		return true
	}
	for _, st := range r.Seats {
		if st.Assignee.ID == actorID || slices.Contains(st.chainIDs, actorID) ||
			(st.Vote != nil && st.Vote.By.ID == actorID) {
			return true
		}
	}
	return false
}

// MaySeat reports whether actorID holds or controls a seat (assignee, or a
// human in its chain): the seat holders of spec §5.4.
func (r *Request) MaySeat(actorID string) bool {
	for _, st := range r.Seats {
		if st.Assignee.ID == actorID || slices.Contains(st.chainIDs, actorID) {
			return true
		}
	}
	return false
}

// Request loads the full request document.
func (s *Store) Request(ctx context.Context, id string) (Request, error) {
	return loadRequest(ctx, s.r, id, s.now())
}

func loadRequest(ctx context.Context, q querier, id string, now time.Time) (Request, error) {
	var r Request
	var scopeJSON string
	var durJSON, ctxJSON, closeNote sql.NullString
	var created int64
	var expires, approved, resolved, closed sql.NullInt64
	var actedOn, freshAuth sql.NullInt64
	var standingID, standingKey, reqBy, reqByName, reqByKind, callback, renews sql.NullString
	err := q.QueryRowContext(ctx, `
		SELECT r.id, r.code, r.state, r.revision, r.client_id, c.name, r.title, r.justification, r.question,
		       r.scope, r.duration, r.quorum, r.veto, r.min_human_approvals, r.priority, r.revisable, r.context,
		       r.created_at, r.expires_at, r.approved_at, r.resolved_at, r.closed_at, r.acted_on_revision, r.close_note,
		       r.standing_id, sr.key, r.requested_by, a.name, a.kind, r.fresh_auth_ms, r.callback, r.renews
		FROM requests r JOIN clients c ON c.id = r.client_id
		LEFT JOIN standing_requests sr ON sr.id = r.standing_id
		LEFT JOIN actors a ON a.id = r.requested_by
		WHERE r.id = ?`, id).Scan(
		&r.ID, &r.Code, &r.State, &r.Revision, &r.Client.ID, &r.Client.Name, &r.Title, &r.Justification, &r.Question,
		&scopeJSON, &durJSON, &r.Quorum, &r.Veto, &r.MinHumanApprovals, &r.Priority, &r.Revisable, &ctxJSON,
		&created, &expires, &approved, &resolved, &closed, &actedOn, &closeNote,
		&standingID, &standingKey, &reqBy, &reqByName, &reqByKind, &freshAuth, &callback, &renews)
	if errors.Is(err, sql.ErrNoRows) {
		return Request{}, ErrNotFound
	}
	if err != nil {
		return Request{}, err
	}
	r.Client.Kind = "client"
	if err := json.Unmarshal([]byte(scopeJSON), &r.Scope); err != nil {
		return Request{}, err
	}
	if durJSON.Valid {
		r.Duration = &scope.DurationPolicy{}
		if err := json.Unmarshal([]byte(durJSON.String), r.Duration); err != nil {
			return Request{}, err
		}
	}
	if ctxJSON.Valid {
		r.Context = json.RawMessage(ctxJSON.String)
	}
	r.CreatedAt = fromMS(created)
	r.ExpiresAt, r.ApprovedAt = ptrMS(expires), ptrMS(approved)
	r.ResolvedAt, r.ClosedAt = ptrMS(resolved), ptrMS(closed)
	if actedOn.Valid {
		v := int(actedOn.Int64)
		r.ActedOn = &v
	}
	r.CloseNote = closeNote.String
	if standingID.Valid {
		r.Standing = &Ref{ID: standingID.String, Name: standingKey.String, Kind: "standing"}
	}
	if reqBy.Valid {
		r.RequestedBy = &Ref{ID: reqBy.String, Name: reqByName.String, Kind: reqByKind.String}
	}
	if freshAuth.Valid {
		d := scope.Duration(time.Duration(freshAuth.Int64) * time.Millisecond)
		r.FreshAuth = &d
	}
	r.callback, r.Renews = callback.String, renews.String
	if err := loadSeats(ctx, q, &r, now); err != nil {
		return Request{}, err
	}
	if err := loadHistory(ctx, q, &r); err != nil {
		return Request{}, err
	}
	return r, nil
}

func loadSeats(ctx context.Context, q querier, r *Request, now time.Time) error {
	names := map[string]Ref{}
	ref := func(id string) (Ref, error) {
		if v, ok := names[id]; ok {
			return v, nil
		}
		var v Ref
		err := q.QueryRowContext(ctx, `SELECT id, name, kind FROM actors WHERE id = ?`, id).Scan(&v.ID, &v.Name, &v.Kind)
		names[id] = v
		return v, err
	}
	rows, err := q.QueryContext(ctx,
		`SELECT seat_no, owner_id, assignee_id, chain FROM seats WHERE request_id = ? ORDER BY seat_no`, r.ID)
	if err != nil {
		return err
	}
	type raw struct {
		no              int
		owner, assignee string
		chain           string
	}
	var raws []raw
	for rows.Next() {
		var x raw
		if err := rows.Scan(&x.no, &x.owner, &x.assignee, &x.chain); err != nil {
			_ = rows.Close()
			return err
		}
		raws = append(raws, x)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	r.Seats = make([]Seat, 0, len(raws))
	for _, x := range raws {
		st := Seat{Seat: x.no}
		if st.Owner, err = ref(x.owner); err != nil {
			return err
		}
		if st.Assignee, err = ref(x.assignee); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(x.chain), &st.chainIDs); err != nil {
			return err
		}
		for _, cid := range st.chainIDs {
			c, err := ref(cid)
			if err != nil {
				return err
			}
			st.Chain = append(st.Chain, c)
		}
		v, err := currentVote(ctx, q, r.ID, x.no)
		if err != nil {
			return err
		}
		if v != nil {
			if v.By, err = ref(v.By.ID); err != nil {
				return err
			}
			v.setEnd(r.ApprovedAt, now)
			switch {
			case v.Choice != "approve":
				r.Tally.Reject++
			case v.Expired && r.State == ReqPending:
				r.Tally.NotVoted++
			default:
				r.Tally.Approve++
			}
		} else {
			r.Tally.NotVoted++
		}
		st.Vote = v
		r.Seats = append(r.Seats, st)
	}
	return nil
}

func currentVote(ctx context.Context, q querier, reqID string, seat int) (*VoteDoc, error) {
	var v VoteDoc
	var approve bool
	var scopeJSON sql.NullString
	var dur, until sql.NullInt64
	var at int64
	err := q.QueryRowContext(ctx, `
		SELECT vote_rev, approve, scope, duration_ms, until, note, actor_id, at FROM votes
		WHERE request_id = ? AND seat_no = ? ORDER BY vote_rev DESC LIMIT 1`, reqID, seat).
		Scan(&v.VoteRev, &approve, &scopeJSON, &dur, &until, &v.Note, &v.By.ID, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v.Choice = "reject"
	if approve {
		v.Choice = "approve"
	}
	if scopeJSON.Valid {
		if err := json.Unmarshal([]byte(scopeJSON.String), &v.Scope); err != nil {
			return nil, err
		}
	}
	if dur.Valid {
		d := scope.Duration(time.Duration(dur.Int64) * time.Millisecond)
		v.Duration = &d
	}
	v.Until, v.At = ptrMS(until), fromMS(at)
	return &v, nil
}

func loadHistory(ctx context.Context, q querier, r *Request) error {
	rows, err := q.QueryContext(ctx, `
		SELECT revision, status, scope, valid_until, reason, tally, at FROM result_revisions
		WHERE request_id = ? ORDER BY revision`, r.ID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	r.History = []ResultRev{}
	for rows.Next() {
		var h ResultRev
		var scopeJSON sql.NullString
		var until sql.NullInt64
		var tally string
		var at int64
		if err := rows.Scan(&h.Revision, &h.Status, &scopeJSON, &until, &h.Reason, &tally, &at); err != nil {
			return err
		}
		if scopeJSON.Valid {
			if err := json.Unmarshal([]byte(scopeJSON.String), &h.Scope); err != nil {
				return err
			}
		}
		if err := json.Unmarshal([]byte(tally), &h.Tally); err != nil {
			return err
		}
		h.ValidUntil, h.At = ptrMS(until), fromMS(at)
		r.History = append(r.History, h)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n := len(r.History); n > 0 {
		cur := r.History[n-1]
		r.Result = &cur
	}
	return nil
}

// ListRequests lists a client's requests, newest first. before is a cursor
// (a request id); state filters if non-empty.
func (s *Store) ListRequests(ctx context.Context, clientID, state, before string, limit int) ([]Request, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	q := `SELECT id FROM requests WHERE client_id = ?`
	args := []any{clientID}
	if state != "" {
		q += ` AND state = ?`
		args = append(args, state)
	}
	if before != "" {
		q += ` AND id < ?`
		args = append(args, before)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	return s.requestsByQuery(ctx, q, args...)
}

// Inbox returns pending requests where actorID is a seat's assignee and the
// seat has no standing vote, oldest first. An approval whose "until" passed
// before enough others approved no longer stands.
func (s *Store) Inbox(ctx context.Context, actorID string) ([]Request, error) {
	return s.requestsByQuery(ctx, `
		SELECT r.id FROM requests r JOIN seats st ON st.request_id = r.id
		WHERE st.assignee_id = ? AND r.state = 'pending'
		  AND NOT EXISTS (SELECT 1 FROM votes v WHERE v.request_id = r.id AND v.seat_no = st.seat_no
		    AND (v.until IS NULL OR v.until > ?)
		    AND v.vote_rev = (SELECT max(w.vote_rev) FROM votes w WHERE w.request_id = v.request_id AND w.seat_no = v.seat_no))
		ORDER BY CASE r.priority WHEN 'high' THEN 0 WHEN 'normal' THEN 1 ELSE 2 END, r.id`, actorID, toMS(s.now()))
}

func (s *Store) requestsByQuery(ctx context.Context, q string, args ...any) ([]Request, error) {
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]Request, 0, len(ids))
	for _, id := range ids {
		r, err := s.Request(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// Withdraw ends a pending request on the asker's behalf.
func (s *Store) Withdraw(ctx context.Context, clientID, id, note string) (Request, error) {
	if len(note) > MaxNoteLen {
		return Request{}, invalid("note too long")
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		state, err := clientRequestState(ctx, tx, clientID, id)
		if err != nil {
			return err
		}
		if state != ReqPending {
			return fmt.Errorf("%w: only a pending request can be withdrawn; close a resolved one", ErrClosed)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE requests SET state = ?, closed_at = ?, close_note = ? WHERE id = ?`,
			ReqWithdrawn, toMS(s.now()), note, id); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, By{Kind: "client", ID: clientID}, "request.withdraw", "request", id, nil); err != nil {
			return err
		}
		return s.emit(ctx, tx, Event{Kind: EvWithdrawn, RequestID: id, Note: note})
	})
	if err != nil {
		return Request{}, err
	}
	return s.Request(ctx, id)
}

// CloseRequest closes a resolved request: no further vote changes. actedOn,
// if given, names the result revision the asker acted on.
func (s *Store) CloseRequest(ctx context.Context, clientID, id string, actedOn *int, note string) (Request, error) {
	if len(note) > MaxNoteLen {
		return Request{}, invalid("note too long")
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		state, err := clientRequestState(ctx, tx, clientID, id)
		if err != nil {
			return err
		}
		if state != ReqApproved && state != ReqRejected {
			return fmt.Errorf("%w: request is %s", ErrClosed, state)
		}
		return s.closeTx(ctx, tx, By{Kind: "client", ID: clientID}, id, actedOn, note)
	})
	if err != nil {
		return Request{}, err
	}
	return s.Request(ctx, id)
}

func (s *Store) closeTx(ctx context.Context, tx *sql.Tx, by By, id string, actedOn *int, note string) error {
	var rev int
	if err := tx.QueryRowContext(ctx, `SELECT revision FROM requests WHERE id = ?`, id).Scan(&rev); err != nil {
		return err
	}
	var acted sql.NullInt64
	if actedOn != nil {
		if *actedOn < 1 || *actedOn > rev {
			return invalid("acted_on must be a result revision between 1 and %d", rev)
		}
		acted = sql.NullInt64{Int64: int64(*actedOn), Valid: true}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE requests SET state = ?, closed_at = ?, acted_on_revision = ?, close_note = ? WHERE id = ?`,
		ReqClosed, toMS(s.now()), acted, note, id); err != nil {
		return err
	}
	detail := map[string]any{}
	if actedOn != nil {
		detail["acted_on"] = *actedOn
	}
	if err := s.audit(ctx, tx, by, "request.close", "request", id, detail); err != nil {
		return err
	}
	ev := Event{Kind: EvClosed, RequestID: id, Revision: rev, Note: note}
	if actedOn != nil {
		ev.Revision = *actedOn
	}
	return s.emit(ctx, tx, ev)
}

func clientRequestState(ctx context.Context, tx *sql.Tx, clientID, id string) (string, error) {
	var state string
	err := tx.QueryRowContext(ctx, `SELECT state FROM requests WHERE id = ? AND client_id = ?`, id, clientID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return state, err
}

// VoteHistory lists requests the actor voted on, newest vote first. before
// is a request-id cursor from the previous page.
func (s *Store) VoteHistory(ctx context.Context, actorID, before string, limit int) ([]Request, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	q := `SELECT request_id FROM votes WHERE actor_id = ?`
	args := []any{actorID}
	if before != "" {
		q += ` AND request_id < ?`
		args = append(args, before)
	}
	q += ` GROUP BY request_id ORDER BY request_id DESC LIMIT ?`
	args = append(args, limit)
	return s.requestsByQuery(ctx, q, args...)
}

// OpenForActor lists, newest first, resolved-but-revisable requests where
// the actor holds a seat or is in a seat's chain (the inbox's Open tab).
// Pass the last id of a page as before for the next one.
func (s *Store) OpenForActor(ctx context.Context, actorID, before string, limit int) ([]Request, error) {
	return s.pagedByActor(ctx, `
		SELECT DISTINCT r.id FROM requests r JOIN seats st ON st.request_id = r.id
		WHERE r.state IN ('approved', 'rejected', 'closed') AND (r.state != 'closed' OR r.result_valid_until IS NOT NULL)
		  AND (st.assignee_id = ?1 OR EXISTS (SELECT 1 FROM json_each(st.chain) WHERE value = ?1))`, actorID, before, limit)
}

// DelegatedOut lists, newest first, pending requests where the actor is in
// a seat's chain but not its assignee. Paged like OpenForActor.
func (s *Store) DelegatedOut(ctx context.Context, actorID, before string, limit int) ([]Request, error) {
	return s.pagedByActor(ctx, `
		SELECT DISTINCT r.id FROM requests r JOIN seats st ON st.request_id = r.id
		WHERE r.state = 'pending' AND st.assignee_id != ?1
		  AND EXISTS (SELECT 1 FROM json_each(st.chain) WHERE value = ?1)`, actorID, before, limit)
}

// pagedByActor runs q (with ?1 = actorID) newest first, after the cursor.
func (s *Store) pagedByActor(ctx context.Context, q, actorID, before string, limit int) ([]Request, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	args := []any{actorID}
	if before != "" {
		q += ` AND r.id < ?2`
		args = append(args, before)
	} else {
		q += ` AND ?2 IS NULL`
		args = append(args, nil)
	}
	q += ` ORDER BY r.id DESC LIMIT ?3`
	args = append(args, limit)
	return s.requestsByQuery(ctx, q, args...)
}

// AutoClose closes resolved requests whose last revision is older than
// after (spec §4.4 --auto-close-after).
func (s *Store) AutoClose(ctx context.Context, after time.Duration) (int, error) {
	n := 0
	err := s.write(ctx, func(tx *sql.Tx) error {
		cutoff := toMS(s.now().Add(-after))
		rows, err := tx.QueryContext(ctx, `
			SELECT r.id FROM requests r WHERE r.state IN ('approved', 'rejected')
			  AND (SELECT max(at) FROM result_revisions rr WHERE rr.request_id = r.id) < ?`, cutoff)
		if err != nil {
			return err
		}
		ids, err := scanIDs(rows)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := s.closeTx(ctx, tx, System, id, nil, "auto-closed"); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// PurgeResolved deletes the bodies of requests finished more than
// retention ago (spec §13 --resolved-retention): justification, question,
// context, vote notes and evidence tokens. Results, scope, votes and audit
// stay. It returns how many requests it purged.
func (s *Store) PurgeResolved(ctx context.Context, retention time.Duration) (int, error) {
	// Finished, past retention, and nothing still resting on it: no grant
	// that isn't revoked (an update or retry would need the votes'
	// evidence) and no result still in force. Batches keep each write
	// transaction short.
	const batch = 500
	total := 0
	for {
		var ids []string
		err := s.write(ctx, func(tx *sql.Tx) error {
			now := s.now()
			rows, err := tx.QueryContext(ctx, `SELECT r.id FROM requests r
				WHERE r.state NOT IN ('pending', 'approved', 'rejected')
				  AND COALESCE(r.closed_at, r.resolved_at, r.created_at) < ?
				  AND (r.result_valid_until IS NULL OR r.result_valid_until <= ?)
				  AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.request_id = r.id AND g.state != 'revoked')
				  AND (r.justification != '' OR r.question != '' OR r.context IS NOT NULL
				    OR EXISTS (SELECT 1 FROM votes v WHERE v.request_id = r.id AND (v.note != '' OR v.evidence IS NOT NULL)))
				LIMIT ?`, toMS(now.Add(-retention)), toMS(now), batch)
			if err != nil {
				return err
			}
			if ids, err = scanIDs(rows); err != nil {
				return err
			}
			for _, id := range ids {
				if _, err := tx.ExecContext(ctx, `UPDATE votes SET note = '', evidence = NULL WHERE request_id = ?`, id); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE requests SET justification = '', question = '', context = NULL WHERE id = ?`,
					id); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return total, err
		}
		total += len(ids)
		if len(ids) < batch {
			return total, nil
		}
	}
}
