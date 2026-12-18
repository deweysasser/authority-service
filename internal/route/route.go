// Package route computes per-seat routing through delegations (spec §4.3).
// It is pure: the store loads the delegation graph and applies the result.
package route

import (
	"errors"
	"slices"
)

// MaxHops is the most delegation hops a seat's chain may have.
const MaxHops = 4

// Errors from Check.
var (
	ErrCycle   = errors.New("delegation cycle")
	ErrTooDeep = errors.New("delegation chain longer than 4 hops")
)

// Graph holds the live delegations relevant to one request: each maps a
// delegator to its delegate. Request-scoped delegations win over
// standing-request ones.
type Graph struct {
	Request  map[string]string
	Standing map[string]string
}

func (g Graph) next(actor string) (string, bool) {
	if d, ok := g.Request[actor]; ok {
		return d, true
	}
	d, ok := g.Standing[actor]
	return d, ok
}

// Seat is the routing input for one seat.
type Seat struct {
	Owner string
	// Skip holds actors that escalated out of this seat (or were suspended):
	// a hop onto them is not taken.
	Skip map[string]bool
}

// Options are the request-wide routing constraints.
type Options struct {
	// IsHuman reports whether an actor is a human; only humans delegate.
	IsHuman func(string) bool
	// Active reports whether an actor may be routed to.
	Active func(string) bool
	// Requester, if set, may never hold or control a seat (spec §9.3).
	Requester string
	// Voted holds, per seat index, actors that voted on that seat. They
	// count as holding it.
	Voted []map[string]bool
}

// Route computes every seat's chain, owner first and assignee last. Seats
// are routed in order; a hop onto an actor who already holds, controls or
// voted on another seat is not taken (one actor, one seat), and neither is
// a hop that would revisit the chain or exceed MaxHops.
func Route(g Graph, seats []Seat, o Options) [][]string {
	held := map[string]int{} // actor → seat index
	for i, s := range seats {
		held[s.Owner] = i
		if i < len(o.Voted) {
			for a := range o.Voted[i] {
				if _, ok := held[a]; !ok {
					held[a] = i
				}
			}
		}
	}
	out := make([][]string, len(seats))
	for i, s := range seats {
		chain := []string{s.Owner}
		cur := s.Owner
		for len(chain) <= MaxHops {
			if o.IsHuman != nil && !o.IsHuman(cur) {
				break
			}
			nxt, ok := g.next(cur)
			if !ok || slices.Contains(chain, nxt) || s.Skip[nxt] || nxt == o.Requester {
				break
			}
			if o.Active != nil && !o.Active(nxt) {
				break
			}
			if h, ok := held[nxt]; ok && h != i {
				break
			}
			chain = append(chain, nxt)
			cur = nxt
		}
		for _, a := range chain {
			held[a] = i
		}
		out[i] = chain
	}
	return out
}

// Check reports whether adding delegator → delegate to the graph g (as a
// request- or standing-scoped delegation) would create a cycle or a chain
// longer than MaxHops starting from any of roots.
func Check(g Graph, requestScoped bool, delegator, delegate string, roots []string) error {
	ng := Graph{Request: clone(g.Request), Standing: clone(g.Standing)}
	if requestScoped {
		ng.Request[delegator] = delegate
	} else {
		ng.Standing[delegator] = delegate
	}
	// Cycle: following from delegate reaches delegator.
	seen := map[string]bool{delegator: true}
	cur := delegate
	for {
		if seen[cur] {
			return ErrCycle
		}
		seen[cur] = true
		nxt, ok := ng.next(cur)
		if !ok {
			break
		}
		cur = nxt
	}
	for _, r := range roots {
		hops, cur := 0, r
		for {
			nxt, ok := ng.next(cur)
			if !ok {
				break
			}
			hops++
			if hops > MaxHops {
				return ErrTooDeep
			}
			cur = nxt
		}
	}
	return nil
}

func clone(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
