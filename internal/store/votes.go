package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/result"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/workflow"
)

// VoteInput is one vote or vote change (spec §6.2).
type VoteInput struct {
	RequestID string
	ActorID   string
	Approve   bool
	Scope     scope.Values   // approvals: narrowed scope; missing fields keep the requested value
	Duration  *time.Duration // approvals: how long, from when enough approve; nil means as requested
	Until     *time.Time     // approvals: not past this; nil means as requested
	EndNow    bool           // approvals: until = now (ends an existing approval)
	Note      string
	// ExpectedRev is the seat's current vote_rev (0 if it hasn't voted). A
	// mismatch means someone else changed the seat's vote: ErrVoteConflict.
	ExpectedRev int
	// AuthTime is when the voter last signed in (humans). With MaxAuthAge or
	// the request's fresh_auth set, an older (or missing) sign-in gets
	// ErrStepUp (spec §5.1).
	AuthTime   *time.Time
	MaxAuthAge time.Duration
	// Evidence is the IdP-signed ID token of the step-up sign-in, for
	// verified approvals (spec §9.6).
	Evidence string
}

// ErrStepUp means the voter must sign in again before voting.
var ErrStepUp = errors.New("step-up required")

// ErrEvidence means the approval needs a sign-in made for this vote
// (verified approvals, spec §9.6); only the approval page can do that.
var ErrEvidence = errors.New("verified approval required")

// EvidenceNeeded is returned by Vote for a human approval that needs
// evidence and has none: sign in with Nonce, then vote again with the ID
// token as VoteInput.Evidence.
type EvidenceNeeded struct{ Nonce string }

func (e *EvidenceNeeded) Error() string {
	return "this workflow needs a verified approval: sign in again on the approval page to vote"
}
func (e *EvidenceNeeded) Unwrap() error { return ErrEvidence }

// StepUpAge returns how recent a sign-in must be to vote on r, given the
// server-wide maximum (0 = none). Zero means no limit.
func StepUpAge(r *Request, maxAge time.Duration) time.Duration {
	age := maxAge
	if r.FreshAuth != nil {
		if fa := time.Duration(*r.FreshAuth); age == 0 || fa < age {
			age = fa
		}
	}
	return age
}

// Vote records a seat's vote and recomputes the result, in one transaction.
// The caller must be the seat's assignee or a human in the seat's chain;
// anyone else gets ErrNotFound.
func (s *Store) Vote(ctx context.Context, in VoteInput) (Request, error) {
	if len(in.Note) > MaxNoteLen {
		return Request{}, invalid("note is limited to %d characters", MaxNoteLen)
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := s.now()
		req, err := loadRequest(ctx, tx, in.RequestID, now)
		if err != nil {
			return err
		}
		actor, err := actorKind(ctx, tx, in.ActorID)
		if err != nil {
			return ErrNotFound
		}
		seat := seatFor(&req, in.ActorID)
		if seat == nil {
			return ErrNotFound
		}
		switch req.State {
		case ReqPending, ReqApproved, ReqRejected:
		default:
			return fmt.Errorf("%w: request is %s", ErrClosed, req.State)
		}
		// A rejected request stays open to changed minds, but not to a first
		// approval after the asker stopped waiting: that would start the clock
		// of approvals given long ago.
		if in.Approve && !in.EndNow && req.ApprovedAt == nil && req.ExpiresAt != nil && !req.ExpiresAt.After(now) {
			return fmt.Errorf("%w: the request expired at %s without being approved", ErrClosed, req.ExpiresAt.Format(time.RFC3339))
		}
		cur := seat.Vote
		curRev := 0
		if cur != nil {
			curRev = cur.VoteRev
		}
		if in.ExpectedRev != curRev {
			return fmt.Errorf("%w: seat %d is at vote_rev %d", ErrVoteConflict, seat.Seat, curRev)
		}
		// An agent may change only its own vote, never a human's.
		if cur != nil && actor == "agent" && cur.By.ID != in.ActorID {
			return fmt.Errorf("%w: an agent may change only its own vote", ErrForbidden)
		}
		if actor == "agent" && req.FreshAuth != nil {
			return fmt.Errorf("%w: this request needs a recently signed-in human", ErrForbidden)
		}
		if actor == "human" {
			if age := StepUpAge(&req, in.MaxAuthAge); age > 0 && (in.AuthTime == nil || now.Sub(*in.AuthTime) > age) {
				return fmt.Errorf("%w: sign in again (within %s) to vote on this request", ErrStepUp, age)
			}
		}

		var granted scope.Values
		var limit scope.Limit
		if in.Approve {
			switch {
			case in.EndNow:
				if cur == nil || cur.Choice != "approve" {
					return invalid("end-now applies to an existing approval")
				}
				granted = cur.Scope
				limit.Until = &now
			default:
				if granted, err = req.Scope.Grant(in.Scope); err != nil {
					return err
				}
				if limit, err = req.Duration.Grant(scope.Limit{Duration: in.Duration, Until: in.Until}, now); err != nil {
					return err
				}
				// The clock doesn't restart for a later vote, so a duration
				// may already be used up.
				if at := req.ApprovedAt; at != nil && limit.Duration != nil && !at.Add(*limit.Duration).After(now) {
					return invalid("%s counted from %s, when this request was first approved, is already over: "+
						"give a longer duration (at most what was requested), end the approval, or ask for a new request",
						*limit.Duration, at.UTC().Format(time.RFC3339))
				}
			}
		} else if len(in.Scope) > 0 || in.Duration != nil || in.Until != nil || in.EndNow {
			return invalid("a reject takes no scope, duration or until")
		}

		if in.Approve && !in.EndNow && actor == "human" {
			if err := s.checkEvidence(ctx, tx, &req, seat.Seat, curRev+1, granted, limit, in.Evidence); err != nil {
				return err
			}
		}

		var scopeJSON sql.NullString
		if in.Approve {
			b, _ := json.Marshal(granted)
			scopeJSON = sql.NullString{String: string(b), Valid: true}
		}
		var durMS sql.NullInt64
		if limit.Duration != nil {
			durMS = sql.NullInt64{Int64: limit.Duration.Milliseconds(), Valid: true}
		}
		chain, _ := json.Marshal(seat.chainIDs)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO votes (request_id, seat_no, vote_rev, approve, scope, duration_ms, until, note, actor_id, chain, at,
			  auth_time, evidence)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			req.ID, seat.Seat, curRev+1, in.Approve, scopeJSON, durMS, nullMS(limit.Until), in.Note, in.ActorID, string(chain),
			toMS(now), nullMS(in.AuthTime), sql.NullString{String: in.Evidence, Valid: in.Evidence != ""}); err != nil {
			return err
		}
		choice := "reject"
		if in.Approve {
			choice = "approve"
		}
		detail := map[string]any{"seat": seat.Seat, "choice": choice, "vote_rev": curRev + 1}
		if limit.Duration != nil {
			detail["duration"] = limit.Duration.String()
		}
		if limit.Until != nil {
			detail["until"] = limit.Until.UTC().Format(time.RFC3339)
		}
		if in.EndNow {
			detail["end_now"] = true
		}
		if cur != nil {
			detail["previous"] = cur.Choice
		}
		if in.AuthTime != nil {
			detail["auth_time"] = in.AuthTime.Format(time.RFC3339)
		}
		if err := s.audit(ctx, tx, By{Kind: actor, ID: in.ActorID}, "request.vote", "request", req.ID, detail); err != nil {
			return err
		}
		ev := Event{Kind: EvVote, RequestID: req.ID, Seat: seat.Seat, Actor: in.ActorID, Status: choice,
			Labels: map[string]string{"voter_kind": actor, "narrowed": narrowedLabel(&req, in, granted, limit)}}
		if end := limit.End(now); end != nil {
			ev.Value = end.Sub(now).Seconds()
		}
		if cur != nil {
			ev.PrevActor, ev.PrevStatus = cur.By.ID, cur.Choice
		}
		if err := s.emit(ctx, tx, ev); err != nil {
			return err
		}
		return s.recompute(ctx, tx, req.ID, now)
	})
	if err != nil {
		return Request{}, err
	}
	return s.Request(ctx, in.RequestID)
}

func actorKind(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	var kind, state string
	if err := tx.QueryRowContext(ctx, `SELECT kind, state FROM actors WHERE id = ?`, id).Scan(&kind, &state); err != nil {
		return "", err
	}
	if state != StateActive {
		return "", ErrNotFound
	}
	return kind, nil
}

// seatFor returns the seat the actor may vote: the one it is assigned, or
// one whose chain it is in (a human up the chain).
func seatFor(r *Request, actorID string) *Seat {
	for i := range r.Seats {
		if r.Seats[i].Assignee.ID == actorID {
			return &r.Seats[i]
		}
	}
	for i := range r.Seats {
		for _, c := range r.Seats[i].Chain {
			if c.ID == actorID && c.Kind == "human" {
				return &r.Seats[i]
			}
		}
	}
	return nil
}

// recompute runs the result function on the request's current votes and
// records a new result revision if anything changed (spec §4.6).
func (s *Store) recompute(ctx context.Context, tx *sql.Tx, id string, now time.Time) error {
	req, err := loadRequest(ctx, tx, id, now)
	if err != nil {
		return err
	}
	in := result.Input{
		Seats: len(req.Seats), Quorum: req.Quorum, Veto: req.Veto, MinHuman: req.MinHumanApprovals,
		Schema: req.Scope, Start: req.ApprovedAt, Now: now, Current: result.Result{Status: result.Pending},
	}
	if req.Result != nil {
		in.Current = result.Result{
			Status: result.Status(req.Result.Status), Scope: req.Result.Scope,
			ValidUntil: req.Result.ValidUntil, Reason: req.Result.Reason,
		}
	}
	for _, st := range req.Seats {
		if st.Vote == nil {
			continue
		}
		in.Votes = append(in.Votes, result.Vote{
			Seat: st.Seat, Approve: st.Vote.Choice == "approve", Human: st.Vote.By.Kind == "human",
			Scope: st.Vote.Scope, Limit: st.Vote.limit(),
		})
	}
	out := result.Compute(in)
	if out.Status == result.Pending || sameResult(in.Current, out) {
		return nil
	}
	return s.recordResult(ctx, tx, req, out, now)
}

// recordResult appends a result revision and updates the request.
func (s *Store) recordResult(ctx context.Context, tx *sql.Tx, req Request, out result.Result, now time.Time) error {
	id := req.ID
	rev := req.Revision + 1
	var scopeJSON sql.NullString
	if out.Scope != nil {
		b, _ := json.Marshal(out.Scope)
		scopeJSON = sql.NullString{String: string(b), Valid: true}
	}
	tally, _ := json.Marshal(req.Tally)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO result_revisions (request_id, revision, status, scope, valid_until, reason, tally, at)
		VALUES (?,?,?,?,?,?,?,?)`,
		id, rev, string(out.Status), scopeJSON, nullMS(out.ValidUntil), out.Reason, string(tally), toMS(now)); err != nil {
		return err
	}

	state := req.State
	switch {
	case out.Status == result.Lapsed:
		state = ReqLapsed
	case req.State != ReqClosed:
		state = string(out.Status)
	}
	var validUntil, approvedAt sql.NullInt64
	if out.Status == result.Approved {
		validUntil, approvedAt = nullMS(out.ValidUntil), nullMS(&now)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE requests SET state = ?, revision = ?, result_valid_until = ?, resolved_at = COALESCE(resolved_at, ?),
		  approved_at = COALESCE(approved_at, ?)
		WHERE id = ?`, state, rev, validUntil, toMS(now), approvedAt, id); err != nil {
		return err
	}
	detail := map[string]any{"status": string(out.Status), "reason": out.Reason, "revision": rev,
		"approve": req.Tally.Approve, "reject": req.Tally.Reject}
	if out.ValidUntil != nil {
		detail["valid_until"] = out.ValidUntil.Format(time.RFC3339)
	}
	if err := s.audit(ctx, tx, System, "request.result", "request", id, detail); err != nil {
		return err
	}
	prev := ""
	if req.Result != nil {
		prev = req.Result.Status
	}
	ev := Event{Kind: EvResult, RequestID: id, Status: string(out.Status), PrevStatus: prev, Revision: rev,
		Labels: map[string]string{"reason": out.Reason}}
	switch {
	case prev == "":
		ev.Value = now.Sub(req.CreatedAt).Seconds() // time to result
	case out.Status == result.Lapsed && req.Result.ValidUntil != nil:
		ev.Value = now.Sub(*req.Result.ValidUntil).Seconds() // lapse lag
	}
	if err := s.emit(ctx, tx, ev); err != nil {
		return err
	}
	// revisable: false closes the request together with its first result.
	if !req.Revisable && req.State == ReqPending && out.Status != result.Lapsed {
		return s.closeTx(ctx, tx, System, id, nil, "")
	}
	return nil
}

func sameResult(a, b result.Result) bool {
	if a.Status != b.Status || a.Reason != b.Reason {
		return false
	}
	if (a.ValidUntil == nil) != (b.ValidUntil == nil) || (a.ValidUntil != nil && !a.ValidUntil.Equal(*b.ValidUntil)) {
		return false
	}
	if len(a.Scope) != len(b.Scope) {
		return false
	}
	for k, v := range a.Scope {
		if !bytes.Equal(v, b.Scope[k]) {
			return false
		}
	}
	return true
}

// RunTimers expires pending requests past expires_at and recomputes
// approvals whose validity has run out. It returns the ids it changed.
func (s *Store) RunTimers(ctx context.Context) ([]string, error) {
	now := s.now()
	var changed []string
	err := s.write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT id FROM requests WHERE state = 'pending' AND expires_at IS NOT NULL AND expires_at <= ?`, toMS(now))
		if err != nil {
			return err
		}
		expired, err := scanIDs(rows)
		if err != nil {
			return err
		}
		for _, id := range expired {
			if _, err := tx.ExecContext(ctx, `UPDATE requests SET state = ?, closed_at = ? WHERE id = ?`,
				ReqExpired, toMS(now), id); err != nil {
				return err
			}
			if err := s.audit(ctx, tx, System, "request.expire", "request", id, nil); err != nil {
				return err
			}
			if err := s.emit(ctx, tx, Event{Kind: EvExpired, RequestID: id}); err != nil {
				return err
			}
		}
		changed = append(changed, expired...)

		rows, err = tx.QueryContext(ctx, `
			SELECT id FROM requests WHERE state IN ('approved', 'closed')
			  AND result_valid_until IS NOT NULL AND result_valid_until <= ?`, toMS(now))
		if err != nil {
			return err
		}
		due, err := scanIDs(rows)
		if err != nil {
			return err
		}
		for _, id := range due {
			if err := s.recompute(ctx, tx, id, now); err != nil {
				return err
			}
		}
		changed = append(changed, due...)
		return nil
	})
	return changed, err
}

func scanIDs(rows *sql.Rows) ([]string, error) {
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// IsWidened reports whether err is a scope or duration narrowing failure.
func IsWidened(err error) bool { return errors.Is(err, scope.ErrWidened) }

// narrowedLabel classifies an approval for metrics: scope, duration, both
// or none narrowed relative to the request.
func narrowedLabel(req *Request, in VoteInput, granted scope.Values, limit scope.Limit) string {
	if !in.Approve || in.EndNow {
		return "none"
	}
	sc := false
	reqd := req.Scope.Requested()
	for k, v := range granted {
		if !bytes.Equal(v, reqd[k]) {
			sc = true
		}
	}
	var p scope.DurationPolicy
	if req.Duration != nil {
		p = *req.Duration
	}
	du := (limit.Duration != nil && (p.Requested == 0 || *limit.Duration < time.Duration(p.Requested))) ||
		(limit.Until != nil && (p.Until == nil || limit.Until.Before(*p.Until)))
	switch {
	case sc && du:
		return "both"
	case sc:
		return "scope"
	case du:
		return "duration"
	}
	return "none"
}

// checkEvidence enforces verified approvals: with the request's workflow
// instance requiring OIDC evidence, the vote's ID token must carry the
// nonce bound to exactly this vote. The UI verified the token's signature
// when it took it from the IdP; executors verify it again.
func (s *Store) checkEvidence(ctx context.Context, tx *sql.Tx, req *Request, seat, rev int, granted scope.Values,
	limit scope.Limit, token string) error {
	id, ok, err := requestWorkflow(ctx, tx, req.ID)
	if err != nil || !ok {
		return err
	}
	var limitsJSON, instance string
	if err := tx.QueryRowContext(ctx, `SELECT name, limits FROM workflow_instances WHERE id = ?`, id).
		Scan(&instance, &limitsJSON); err != nil {
		return err
	}
	var limits InstanceLimits
	_ = json.Unmarshal([]byte(limitsJSON), &limits)
	if limits.Evidence != workflow.EvidenceOIDC {
		return nil
	}
	b := workflow.Binding{Instance: instance, RequestID: req.ID, Schema: req.Scope, Seat: seat, VoteRev: rev, Scope: granted}
	if req.RequestedBy != nil {
		var iss, sub sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT name, oidc_iss, oidc_sub FROM actors WHERE id = ?`, req.RequestedBy.ID).
			Scan(&b.Requester, &iss, &sub); err != nil {
			return err
		}
		b.ReqIssuer, b.ReqSubject = iss.String, sub.String
	}
	if limit.Duration != nil {
		b.DurationMS = limit.Duration.Milliseconds()
	}
	if limit.Until != nil {
		b.UntilMS = toMS(*limit.Until)
	}
	nonce := b.Nonce()
	if token == "" {
		return &EvidenceNeeded{Nonce: nonce}
	}
	if got := tokenNonce(token); got == "" || got != nonce {
		return fmt.Errorf("%w: the sign-in was made for a different vote; vote again", ErrEvidence)
	}
	return nil
}

// tokenNonce reads the nonce claim of a JWT without verifying it.
func tokenNonce(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(payload, &c)
	return c.Nonce
}
