package result

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/scope"
)

var t0 = time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)

func raw(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func schema() scope.Schema {
	return scope.Schema{Fields: []scope.Field{
		{Name: "hosts", Type: scope.TypeSet,
			Items:     []scope.Item{{Key: "db-1"}, {Key: "db-2"}, {Key: "db-3"}},
			Requested: raw([]string{"db-1", "db-2", "db-3"})},
		{Name: "role", Type: scope.TypeLevel, Values: []string{"read", "read-write", "admin"}, Requested: raw("admin")},
	}}
}

func grant(t *testing.T, v scope.Values) scope.Values {
	t.Helper()
	g, err := schema().Grant(v)
	require.NoError(t, err)
	return g
}

func at(d time.Duration) *time.Time { x := t0.Add(d); return &x }

func approve(t *testing.T, seat int, human bool, sc scope.Values, until *time.Time) Vote {
	return Vote{Seat: seat, Approve: true, Human: human, Scope: grant(t, sc), Limit: scope.Limit{Until: until}}
}

func reject(seat int) Vote { return Vote{Seat: seat, Human: true} }

func in(seats, quorum int, veto bool, votes ...Vote) Input {
	return Input{Seats: seats, Quorum: quorum, Veto: veto, Votes: votes, Schema: schema(), Now: t0,
		Current: Result{Status: Pending}}
}

func TestSingleSeat(t *testing.T) {
	r := Compute(in(1, 1, true))
	assert.Equal(t, Pending, r.Status)

	r = Compute(in(1, 1, true, approve(t, 1, true,
		scope.Values{"hosts": raw([]string{"db-2"}), "role": raw("read-write")}, at(time.Hour))))
	assert.Equal(t, Approved, r.Status)
	assert.Equal(t, ReasonQuorum, r.Reason)
	assert.JSONEq(t, `["db-2"]`, string(r.Scope["hosts"]))
	assert.JSONEq(t, `"read-write"`, string(r.Scope["role"]))
	assert.Equal(t, at(time.Hour), r.ValidUntil)

	r = Compute(in(1, 1, true, reject(1)))
	assert.Equal(t, Rejected, r.Status)
	assert.Equal(t, ReasonVeto, r.Reason)
}

func TestQuorumIntersectsScopeAndTakesEarliestEnd(t *testing.T) {
	r := Compute(in(3, 2, true,
		approve(t, 1, true, nil, at(4*time.Hour)),
		approve(t, 2, true, scope.Values{"hosts": raw([]string{"db-1", "db-2"})}, at(2*time.Hour)),
	))
	assert.Equal(t, Approved, r.Status)
	assert.JSONEq(t, `["db-1","db-2"]`, string(r.Scope["hosts"]))
	assert.JSONEq(t, `"admin"`, string(r.Scope["role"]))
	assert.Equal(t, at(2*time.Hour), r.ValidUntil)
}

func TestOpenEndedApprovalsHaveNoValidUntil(t *testing.T) {
	r := Compute(in(2, 2, true, approve(t, 1, true, nil, nil), approve(t, 2, true, nil, nil)))
	assert.Equal(t, Approved, r.Status)
	assert.Nil(t, r.ValidUntil)

	r = Compute(in(2, 2, true, approve(t, 1, true, nil, nil), approve(t, 2, true, nil, at(time.Hour))))
	assert.Equal(t, at(time.Hour), r.ValidUntil, "one limited approval limits the result")
}

func TestVetoAfterApproval(t *testing.T) {
	approved := Compute(in(3, 2, true, approve(t, 1, true, nil, nil), approve(t, 2, true, nil, nil)))
	require.Equal(t, Approved, approved.Status)

	i := in(3, 2, true, approve(t, 1, true, nil, nil), approve(t, 2, true, nil, nil), reject(3))
	i.Current = approved
	r := Compute(i)
	assert.Equal(t, Rejected, r.Status)
	assert.Equal(t, ReasonVeto, r.Reason)
}

func TestNoVetoNoQuorum(t *testing.T) {
	r := Compute(in(3, 2, false, approve(t, 1, true, nil, nil), reject(2)))
	assert.Equal(t, Pending, r.Status, "carol can still make it 2")

	r = Compute(in(3, 2, false, approve(t, 1, true, nil, nil), reject(2), reject(3)))
	assert.Equal(t, Rejected, r.Status)
	assert.Equal(t, ReasonNoQuorum, r.Reason)
}

func TestUnanimityImpossibleAfterReject(t *testing.T) {
	r := Compute(in(3, 3, false, approve(t, 1, true, nil, nil), reject(2)))
	assert.Equal(t, Rejected, r.Status)
	assert.Equal(t, ReasonNoQuorum, r.Reason)
}

func TestMinHumanApprovals(t *testing.T) {
	i := in(3, 2, true, approve(t, 1, false, nil, nil), approve(t, 2, false, nil, nil))
	i.MinHuman = 1
	assert.Equal(t, Pending, Compute(i).Status, "two agents alone are not enough")

	i.Votes = append(i.Votes, approve(t, 3, true, nil, nil))
	assert.Equal(t, Approved, Compute(i).Status)

	i = in(2, 2, true, approve(t, 1, false, nil, nil), approve(t, 2, false, nil, nil))
	i.MinHuman = 1
	r := Compute(i)
	assert.Equal(t, Rejected, r.Status, "no unvoted seat left to supply a human")
	assert.Equal(t, ReasonNoQuorum, r.Reason)
}

func TestLapse(t *testing.T) {
	v := approve(t, 1, true, nil, at(time.Hour))
	approved := Compute(in(1, 1, true, v))
	require.Equal(t, Approved, approved.Status)

	i := in(1, 1, true, v)
	i.Current = approved
	i.Now = t0.Add(time.Hour)
	r := Compute(i)
	assert.Equal(t, Lapsed, r.Status, "valid_until is exclusive: at that instant it has run out")
	assert.Equal(t, ReasonLapsed, r.Reason)

	// Lapsed is terminal: a later approval does not revive it.
	i.Current = r
	i.Votes = []Vote{approve(t, 1, true, nil, at(3*time.Hour))}
	assert.Equal(t, Lapsed, Compute(i).Status)
}

func TestQuorumHeldByRemainingApprovals(t *testing.T) {
	// 3 approve with M=2; the shortest runs out; two remain: still approved,
	// with valid_until moving to the next earliest. (Scope may widen back to
	// what the remaining approvers agreed to; that is still covered by every
	// live approval.)
	votes := []Vote{
		approve(t, 1, true, scope.Values{"hosts": raw([]string{"db-1"})}, at(time.Hour)),
		approve(t, 2, true, nil, at(2*time.Hour)),
		approve(t, 3, true, nil, at(3*time.Hour)),
	}
	first := Compute(in(3, 2, true, votes...))
	require.Equal(t, Approved, first.Status)
	assert.Equal(t, at(time.Hour), first.ValidUntil)

	i := in(3, 2, true, votes...)
	i.Current = first
	i.Now = t0.Add(time.Hour)
	r := Compute(i)
	assert.Equal(t, Approved, r.Status)
	assert.Equal(t, at(2*time.Hour), r.ValidUntil)
	assert.JSONEq(t, `["db-1","db-2","db-3"]`, string(r.Scope["hosts"]))
}

func TestQuorumLostByVoteChangeIsNotLapse(t *testing.T) {
	approved := Compute(in(3, 2, false, approve(t, 1, true, nil, nil), approve(t, 2, true, nil, nil)))
	require.Equal(t, Approved, approved.Status)

	// Bob changes to reject; carol hasn't voted, so quorum is still possible,
	// but the request must not stay approved without two live approvals.
	i := in(3, 2, false, approve(t, 1, true, nil, nil), reject(2))
	i.Current = approved
	r := Compute(i)
	assert.Equal(t, Rejected, r.Status)
	assert.Equal(t, ReasonQuorumLost, r.Reason)

	// Carol then approves: approved again (resolved → resolved is allowed).
	i = in(3, 2, false, approve(t, 1, true, nil, nil), reject(2), approve(t, 3, true, nil, nil))
	i.Current = r
	assert.Equal(t, Approved, Compute(i).Status)
}

func TestEndNowLapses(t *testing.T) {
	approved := Compute(in(1, 1, true, approve(t, 1, true, nil, at(time.Hour))))
	i := in(1, 1, true, approve(t, 1, true, nil, at(0))) // ended: valid_until = now
	i.Current = approved
	r := Compute(i)
	assert.Equal(t, Lapsed, r.Status)
}

func TestResolvedNeverReturnsToPending(t *testing.T) {
	rejected := Result{Status: Rejected, Reason: ReasonNoQuorum}
	i := in(3, 2, false) // no votes at all now: would be pending
	i.Current = rejected
	assert.Equal(t, rejected, Compute(i))
}

// upTo is an approval for a duration.
func upTo(t *testing.T, seat int, d time.Duration) Vote {
	v := approve(t, seat, true, nil, nil)
	v.Limit.Duration = &d
	return v
}

func TestDurationStartsWhenEnoughApprove(t *testing.T) {
	// Alice gave 30 minutes long ago; she still counts when Bob approves,
	// and the shortest duration runs from then.
	i := in(2, 2, true, upTo(t, 1, 30*time.Minute))
	i.Now = t0.Add(5 * time.Hour)
	assert.Equal(t, Pending, Compute(i).Status, "a duration doesn't run down while waiting")

	i.Votes = append(i.Votes, upTo(t, 2, time.Hour))
	r := Compute(i)
	assert.Equal(t, Approved, r.Status)
	assert.Equal(t, at(5*time.Hour+30*time.Minute), r.ValidUntil)

	// Once started, the clock stays where it is.
	i.Start, i.Current = at(5*time.Hour), r
	i.Votes[0] = upTo(t, 1, 20*time.Minute)
	i.Now = t0.Add(5*time.Hour + 10*time.Minute)
	r = Compute(i)
	assert.Equal(t, at(5*time.Hour+20*time.Minute), r.ValidUntil, "a later vote shortens, counted from the same start")

	i.Current, i.Now = r, t0.Add(5*time.Hour+20*time.Minute)
	assert.Equal(t, Lapsed, Compute(i).Status)
}

func TestDurationAndUntilCombine(t *testing.T) {
	v := upTo(t, 1, 2*time.Hour)
	v.Limit.Until = at(time.Hour)
	assert.Equal(t, at(time.Hour), Compute(in(1, 1, true, v)).ValidUntil, "until comes first")
	v.Limit.Until = at(3 * time.Hour)
	assert.Equal(t, at(2*time.Hour), Compute(in(1, 1, true, v)).ValidUntil, "the duration comes first")
}

// An "until" that passes while others are still to approve leaves the seat
// to be asked again; it must not use the seat up and reject the request.
func TestUntilPassingWhilePendingStaysPending(t *testing.T) {
	for _, veto := range []bool{true, false} {
		i := in(2, 2, veto, approve(t, 1, true, nil, at(time.Hour)))
		i.Now = t0.Add(2 * time.Hour)
		assert.Equal(t, Pending, Compute(i).Status)

		i.Votes = append(i.Votes, approve(t, 2, true, nil, nil))
		assert.Equal(t, Pending, Compute(i).Status, "the second approval alone isn't enough")

		i.Votes[0] = approve(t, 1, true, nil, at(3*time.Hour))
		r := Compute(i)
		assert.Equal(t, Approved, r.Status)
		assert.Equal(t, at(3*time.Hour), r.ValidUntil)
	}
}
