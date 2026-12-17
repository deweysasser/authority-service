package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/deweysasser/approval-service/internal/scope"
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

// NewRequest is the body of POST /requests (spec §6.1).
type NewRequest struct {
	To                Names                 `json:"to"`
	Quorum            int                   `json:"quorum,omitempty"`
	Veto              *bool                 `json:"veto,omitempty"`
	MinHumanApprovals int                   `json:"min_human_approvals,omitempty"`
	Title             string                `json:"title"`
	Justification     string                `json:"justification"`
	Question          string                `json:"question"`
	Scope             scope.Schema          `json:"scope"`
	Duration          *scope.DurationPolicy `json:"duration,omitempty"`
	Priority          string                `json:"priority,omitempty"`
	ExpiresAt         *time.Time            `json:"expires_at,omitempty"`
	Revisable         *bool                 `json:"revisable,omitempty"`
	Context           json.RawMessage       `json:"context,omitempty"`
}

// Ref names an actor or client in a document.
type Ref struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind,omitempty"`
}

// VoteDoc is a seat's current vote.
type VoteDoc struct {
	Choice     string       `json:"choice"` // approve | reject
	Scope      scope.Values `json:"scope,omitempty"`
	ValidUntil *time.Time   `json:"valid_until,omitempty"`
	Note       string       `json:"note,omitempty"`
	By         Ref          `json:"by"`
	At         time.Time    `json:"at"`
	VoteRev    int          `json:"vote_rev"`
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

// Tally counts current votes.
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
	ExpiresAt         *time.Time            `json:"expires_at,omitempty"`
	ResolvedAt        *time.Time            `json:"resolved_at,omitempty"`
	ClosedAt          *time.Time            `json:"closed_at,omitempty"`
	ActedOn           *int                  `json:"acted_on,omitempty"`
	CloseNote         string                `json:"close_note,omitempty"`
}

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
	for _, st := range r.Seats {
		if st.Assignee.ID == actorID || slices.Contains(st.chainIDs, actorID) {
			return true
		}
	}
	return false
}

func (nr *NewRequest) validate(now time.Time) error {
	if n := len(nr.To); n == 0 || n > MaxSeats {
		return invalid(`"to" needs 1 to %d humans`, MaxSeats)
	}
	seen := map[string]bool{}
	for _, n := range nr.To {
		if seen[n] {
			return invalid("%q appears twice in \"to\"", n)
		}
		seen[n] = true
	}
	if nr.Quorum == 0 {
		if len(nr.To) > 1 {
			return invalid(`"quorum" is required when "to" has more than one human`)
		}
		nr.Quorum = 1
	}
	if nr.Quorum < 1 || nr.Quorum > len(nr.To) {
		return invalid(`"quorum" must be between 1 and %d`, len(nr.To))
	}
	if nr.MinHumanApprovals < 0 || nr.MinHumanApprovals > nr.Quorum {
		return invalid(`"min_human_approvals" must be between 0 and quorum`)
	}
	if t := strings.TrimSpace(nr.Title); t == "" || len(t) > MaxTitleLen {
		return invalid(`"title" must be 1 to %d characters`, MaxTitleLen)
	}
	if len(nr.Justification) > MaxJustificationLen {
		return invalid(`"justification" is limited to %d characters`, MaxJustificationLen)
	}
	if len(nr.Question) > MaxQuestionLen {
		return invalid(`"question" is limited to %d characters`, MaxQuestionLen)
	}
	if err := nr.Scope.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := nr.Duration.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	switch nr.Priority {
	case "":
		nr.Priority = "normal"
	case "low", "normal", "high":
	default:
		return invalid(`"priority" must be low, normal or high`)
	}
	if nr.ExpiresAt != nil && !nr.ExpiresAt.After(now) {
		return invalid(`"expires_at" must be in the future`)
	}
	if len(nr.Context) > 0 {
		if len(nr.Context) > MaxContextBytes {
			return invalid(`"context" is limited to %d bytes`, MaxContextBytes)
		}
		var obj map[string]any
		if err := json.Unmarshal(nr.Context, &obj); err != nil {
			return invalid(`"context" must be a JSON object`)
		}
	}
	return nil
}

const codeAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

// newCode returns a short human-checkable code such as K7Q-2MX (spec D17).
func newCode() string {
	b := make([]byte, 7)
	for i := range b {
		if i == 3 {
			b[i] = '-'
			continue
		}
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(codeAlphabet))))
		if err != nil {
			panic(err)
		}
		b[i] = codeAlphabet[n.Int64()]
	}
	return string(b)
}

// CreateRequest creates a request from client. With a non-empty idemKey, a
// repeat returns the original request and replayed = true.
func (s *Store) CreateRequest(ctx context.Context, clientID string, nr NewRequest, idemKey string) (Request, bool, error) {
	now := s.now()
	if idemKey != "" {
		var id string
		err := s.r.QueryRowContext(ctx, `SELECT id FROM requests WHERE client_id = ? AND idempotency_key = ?`,
			clientID, idemKey).Scan(&id)
		if err == nil {
			r, err := s.Request(ctx, id)
			return r, true, err
		}
	}
	if err := nr.validate(now); err != nil {
		return Request{}, false, err
	}
	veto, revisable := true, true
	if nr.Veto != nil {
		veto = *nr.Veto
	}
	if nr.Revisable != nil {
		revisable = *nr.Revisable
	}
	scopeJSON, _ := json.Marshal(nr.Scope)
	var durJSON sql.NullString
	if nr.Duration != nil {
		b, _ := json.Marshal(nr.Duration)
		durJSON = sql.NullString{String: string(b), Valid: true}
	}
	var ctxJSON sql.NullString
	if len(nr.Context) > 0 {
		ctxJSON = sql.NullString{String: string(nr.Context), Valid: true}
	}
	id := newID()
	err := s.write(ctx, func(tx *sql.Tx) error {
		var owner string
		if err := tx.QueryRowContext(ctx, `SELECT owner_id FROM clients WHERE id = ? AND revoked_at IS NULL`, clientID).
			Scan(&owner); err != nil {
			return ErrNotFound
		}
		// Every target must be an active human who owns or accepted the client.
		humans := make([]string, len(nr.To))
		for i, name := range nr.To {
			var hid string
			err := tx.QueryRowContext(ctx, `
				SELECT a.id FROM actors a
				WHERE a.name = ? AND a.kind = 'human' AND a.state = 'active'
				  AND (a.id = ? OR EXISTS (SELECT 1 FROM client_acceptance ca WHERE ca.human_id = a.id AND ca.client_id = ?))`,
				name, owner, clientID).Scan(&hid)
			if err != nil {
				return fmt.Errorf("%w: cannot ask %q", ErrNotAccepted, name)
			}
			humans[i] = hid
		}
		var idem sql.NullString
		if idemKey != "" {
			idem = sql.NullString{String: idemKey, Valid: true}
		}
		var err error
		for range 5 {
			_, err = tx.ExecContext(ctx, `
				INSERT INTO requests (id, client_id, code, title, justification, question, scope, duration,
				  quorum, veto, min_human_approvals, priority, context, idempotency_key, revisable, state,
				  created_at, expires_at)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				id, clientID, newCode(), strings.TrimSpace(nr.Title), nr.Justification, nr.Question, string(scopeJSON), durJSON,
				nr.Quorum, veto, nr.MinHumanApprovals, nr.Priority, ctxJSON, idem, revisable, ReqPending,
				toMS(now), nullMS(nr.ExpiresAt))
			if !isUnique(err) || !strings.Contains(err.Error(), "code") {
				break
			}
		}
		if isUnique(err) {
			return fmt.Errorf("%w: duplicate idempotency key", ErrConflict)
		}
		if err != nil {
			return err
		}
		for i, hid := range humans {
			chain, _ := json.Marshal([]string{hid})
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO seats (request_id, seat_no, owner_id, assignee_id, chain) VALUES (?,?,?,?,?)`,
				id, i+1, hid, hid, string(chain)); err != nil {
				return err
			}
		}
		return s.audit(ctx, tx, By{Kind: "client", ID: clientID}, "request.create", "request", id,
			map[string]any{"seats": len(humans), "quorum": nr.Quorum, "veto": veto})
	})
	if err != nil {
		return Request{}, false, err
	}
	r, err := s.Request(ctx, id)
	return r, false, err
}

// Request loads the full request document.
func (s *Store) Request(ctx context.Context, id string) (Request, error) {
	return loadRequest(ctx, s.r, id)
}

func loadRequest(ctx context.Context, q querier, id string) (Request, error) {
	var r Request
	var scopeJSON string
	var durJSON, ctxJSON, closeNote sql.NullString
	var created int64
	var expires, resolved, closed sql.NullInt64
	var actedOn sql.NullInt64
	err := q.QueryRowContext(ctx, `
		SELECT r.id, r.code, r.state, r.revision, r.client_id, c.name, r.title, r.justification, r.question,
		       r.scope, r.duration, r.quorum, r.veto, r.min_human_approvals, r.priority, r.revisable, r.context,
		       r.created_at, r.expires_at, r.resolved_at, r.closed_at, r.acted_on_revision, r.close_note
		FROM requests r JOIN clients c ON c.id = r.client_id WHERE r.id = ?`, id).Scan(
		&r.ID, &r.Code, &r.State, &r.Revision, &r.Client.ID, &r.Client.Name, &r.Title, &r.Justification, &r.Question,
		&scopeJSON, &durJSON, &r.Quorum, &r.Veto, &r.MinHumanApprovals, &r.Priority, &r.Revisable, &ctxJSON,
		&created, &expires, &resolved, &closed, &actedOn, &closeNote)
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
	r.ExpiresAt, r.ResolvedAt, r.ClosedAt = ptrMS(expires), ptrMS(resolved), ptrMS(closed)
	if actedOn.Valid {
		v := int(actedOn.Int64)
		r.ActedOn = &v
	}
	r.CloseNote = closeNote.String
	if err := loadSeats(ctx, q, &r); err != nil {
		return Request{}, err
	}
	if err := loadHistory(ctx, q, &r); err != nil {
		return Request{}, err
	}
	return r, nil
}

func loadSeats(ctx context.Context, q querier, r *Request) error {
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
			if v.Choice == "approve" {
				r.Tally.Approve++
			} else {
				r.Tally.Reject++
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
	var until sql.NullInt64
	var at int64
	err := q.QueryRowContext(ctx, `
		SELECT vote_rev, approve, scope, valid_until, note, actor_id, at FROM votes
		WHERE request_id = ? AND seat_no = ? ORDER BY vote_rev DESC LIMIT 1`, reqID, seat).
		Scan(&v.VoteRev, &approve, &scopeJSON, &until, &v.Note, &v.By.ID, &at)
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
	v.ValidUntil, v.At = ptrMS(until), fromMS(at)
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
// seat has not voted, oldest first.
func (s *Store) Inbox(ctx context.Context, actorID string) ([]Request, error) {
	return s.requestsByQuery(ctx, `
		SELECT r.id FROM requests r JOIN seats st ON st.request_id = r.id
		WHERE st.assignee_id = ? AND r.state = 'pending'
		  AND NOT EXISTS (SELECT 1 FROM votes v WHERE v.request_id = r.id AND v.seat_no = st.seat_no)
		ORDER BY CASE r.priority WHEN 'high' THEN 0 WHEN 'normal' THEN 1 ELSE 2 END, r.id`, actorID)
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
		return s.audit(ctx, tx, By{Kind: "client", ID: clientID}, "request.withdraw", "request", id, nil)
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
	return s.audit(ctx, tx, by, "request.close", "request", id, detail)
}

func clientRequestState(ctx context.Context, tx *sql.Tx, clientID, id string) (string, error) {
	var state string
	err := tx.QueryRowContext(ctx, `SELECT state FROM requests WHERE id = ? AND client_id = ?`, id, clientID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return state, err
}
