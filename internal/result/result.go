// Package result computes a request's result from its seats' current votes
// (spec §4.6). Compute is a pure function; the store calls it inside the
// transaction that records each vote, timer tick or expiry.
package result

import (
	"time"

	"github.com/deweysasser/authority-service/internal/scope"
)

// Status is a request's result status.
type Status string

// Result statuses. Lapsed is terminal; the others may change while the
// request is open.
const (
	Pending  Status = "pending"
	Approved Status = "approved"
	Rejected Status = "rejected"
	Lapsed   Status = "lapsed"
)

// Reasons recorded with a result.
const (
	ReasonQuorum     = "quorum"
	ReasonVeto       = "veto"
	ReasonNoQuorum   = "no-quorum"
	ReasonQuorumLost = "quorum-lost"
	ReasonLapsed     = "lapsed"
)

// Vote is one seat's current vote.
type Vote struct {
	Seat       int
	Approve    bool // false means reject
	Human      bool
	Scope      scope.Values // granted scope (output of Schema.Grant); approvals only
	ValidUntil *time.Time   // nil means open-ended
}

// Result is what the votes add up to.
type Result struct {
	Status     Status
	Scope      scope.Values
	ValidUntil *time.Time
	Reason     string
}

// Input is everything Compute needs.
type Input struct {
	Seats    int
	Quorum   int
	Veto     bool
	MinHuman int
	Votes    []Vote // at most one per seat: the current vote
	Current  Result
	Schema   scope.Schema
	Now      time.Time
}

func (v Vote) liveAt(now time.Time) bool {
	return v.ValidUntil == nil || v.ValidUntil.After(now)
}

// Compute returns the request's result.
//
//  1. Live approvals are approve votes whose validity has not run out.
//  2. With veto, any reject → rejected (veto).
//  3. Live approvals ≥ quorum and live human approvals ≥ min_human →
//     approved, scope = intersection of live approvals, valid_until = the
//     earliest of theirs.
//  4. Current approved but step 3 fails: lapsed if an approval ran out (or
//     was ended), else rejected (quorum-lost).
//  5. Quorum can no longer be reached → rejected (no-quorum).
//  6. Otherwise pending, unless already resolved: a resolved request never
//     returns to pending.
//
// A lapsed result is terminal and returned unchanged.
func Compute(in Input) Result {
	if in.Current.Status == Lapsed {
		return in.Current
	}

	var live []Vote
	humans, expired, rejects := 0, 0, 0
	for _, v := range in.Votes {
		switch {
		case !v.Approve:
			rejects++
		case v.liveAt(in.Now):
			live = append(live, v)
			if v.Human {
				humans++
			}
		default:
			expired++
		}
	}

	if in.Veto && rejects > 0 {
		return Result{Status: Rejected, Reason: ReasonVeto}
	}

	if len(live) >= in.Quorum && humans >= in.MinHuman {
		r := Result{Status: Approved, Reason: ReasonQuorum, Scope: live[0].Scope}
		for _, v := range live[1:] {
			r.Scope = in.Schema.Intersect(r.Scope, v.Scope)
		}
		for _, v := range live {
			if v.ValidUntil != nil && (r.ValidUntil == nil || v.ValidUntil.Before(*r.ValidUntil)) {
				t := *v.ValidUntil
				r.ValidUntil = &t
			}
		}
		return r
	}

	if in.Current.Status == Approved {
		if expired > 0 {
			return Result{Status: Lapsed, Reason: ReasonLapsed}
		}
		return Result{Status: Rejected, Reason: ReasonQuorumLost}
	}

	// Seats that could still approve: unvoted ones. A rejecting seat could
	// change its mind, but the request is judged on current votes.
	unvoted := in.Seats - len(in.Votes)
	if unvoted < 0 {
		unvoted = 0
	}
	if len(live)+unvoted < in.Quorum || humans+unvoted < in.MinHuman {
		return Result{Status: Rejected, Reason: ReasonNoQuorum}
	}

	if in.Current.Status == Rejected {
		return in.Current
	}
	return Result{Status: Pending}
}
