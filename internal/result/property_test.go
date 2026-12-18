package result

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// TestInvariants drives random panels through random vote sequences and
// checks the §4.6 invariants after every step:
//   - approved ⇒ at least quorum live approvals, at least min_human of them
//     human, and valid_until is the earliest live one;
//   - durations count from the first approval and never restart; before it,
//     only a passed "until" ends an approval, and that never rejects;
//   - veto and any current reject ⇒ rejected;
//   - once resolved, never pending again; lapsed is terminal.
func TestInvariants(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 5))
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for range 3000 {
		n := 1 + r.IntN(5)
		in := Input{Seats: n, Quorum: 1 + r.IntN(n), Veto: r.IntN(2) == 0, Now: now,
			Current: Result{Status: Pending}}
		in.MinHuman = r.IntN(in.Quorum + 1)
		votes := map[int]Vote{}
		clock := now
		for step := 0; step < 8; step++ {
			// Either a seat votes (or changes its vote), or time passes.
			if r.IntN(4) == 0 {
				clock = clock.Add(time.Duration(r.IntN(3)) * time.Hour)
			} else {
				seat := 1 + r.IntN(n)
				v := Vote{Seat: seat, Approve: r.IntN(3) != 0, Human: r.IntN(3) != 0}
				if v.Approve && r.IntN(2) == 0 {
					until := clock.Add(time.Duration(1+r.IntN(3)) * time.Hour)
					v.Limit.Until = &until
				}
				if v.Approve && r.IntN(2) == 0 {
					d := time.Duration(1+r.IntN(3)) * time.Hour
					v.Limit.Duration = &d
				}
				votes[seat] = v
			}
			in.Now = clock
			in.Votes = in.Votes[:0]
			for _, v := range votes {
				in.Votes = append(in.Votes, v)
			}
			prev := in.Current
			out := Compute(in)

			if prev.Status == Lapsed {
				assert.Equal(t, Lapsed, out.Status, "lapsed is terminal")
			}
			if prev.Status != Pending {
				assert.NotEqual(t, Pending, out.Status, "never back to pending")
			}
			start := clock
			if in.Start != nil {
				start = *in.Start
			}
			live, humans := 0, 0
			var earliest *time.Time
			anyReject := false
			for _, v := range votes {
				if !v.Approve {
					anyReject = true
					continue
				}
				end := v.Limit.Until
				if d := v.Limit.Duration; d != nil {
					if e := start.Add(*d); end == nil || e.Before(*end) {
						end = &e
					}
				}
				if end == nil || end.After(clock) {
					live++
					if v.Human {
						humans++
					}
					if end != nil && (earliest == nil || end.Before(*earliest)) {
						earliest = end
					}
				}
			}
			if out.Status == Approved {
				assert.GreaterOrEqual(t, live, in.Quorum)
				assert.GreaterOrEqual(t, humans, in.MinHuman)
				assert.Equal(t, earliest, out.ValidUntil)
			}
			if in.Veto && anyReject && prev.Status != Lapsed {
				assert.Equal(t, Rejected, out.Status, "veto")
			}
			if prev.Status == Pending && !anyReject && in.MinHuman == 0 {
				assert.NotEqual(t, Rejected, out.Status, "nobody rejected and every other seat can still approve")
			}
			if out.Status == Approved && in.Start == nil {
				started := clock
				in.Start = &started
			}
			in.Current = out
		}
	}
}
