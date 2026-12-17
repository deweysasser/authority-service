package route

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

func humans(names ...string) func(string) bool {
	return func(a string) bool { return slices.Contains(names, a) }
}

func TestRouteBasics(t *testing.T) {
	isH := humans("alice", "bob", "carol", "dave")
	cases := []struct {
		name  string
		g     Graph
		seats []Seat
		o     Options
		want  [][]string
	}{
		{"no delegation", Graph{}, []Seat{{Owner: "alice"}}, Options{IsHuman: isH}, [][]string{{"alice"}}},
		{"to agent", Graph{Standing: map[string]string{"alice": "bot"}}, []Seat{{Owner: "alice"}},
			Options{IsHuman: isH}, [][]string{{"alice", "bot"}}},
		{"request scope wins", Graph{Request: map[string]string{"alice": "dave"}, Standing: map[string]string{"alice": "bot"}},
			[]Seat{{Owner: "alice"}}, Options{IsHuman: isH}, [][]string{{"alice", "dave"}}},
		{"agents don't delegate", Graph{Standing: map[string]string{"alice": "bot", "bot": "bob"}},
			[]Seat{{Owner: "alice"}}, Options{IsHuman: isH}, [][]string{{"alice", "bot"}}},
		{"escalation skip", Graph{Standing: map[string]string{"alice": "bot"}},
			[]Seat{{Owner: "alice", Skip: map[string]bool{"bot": true}}}, Options{IsHuman: isH}, [][]string{{"alice"}}},
		{"one actor one seat", Graph{Standing: map[string]string{"alice": "bob"}},
			[]Seat{{Owner: "alice"}, {Owner: "bob"}}, Options{IsHuman: isH}, [][]string{{"alice"}, {"bob"}}},
		{"two owners same delegate", Graph{Standing: map[string]string{"alice": "bot", "bob": "bot"}},
			[]Seat{{Owner: "alice"}, {Owner: "bob"}}, Options{IsHuman: isH}, [][]string{{"alice", "bot"}, {"bob"}}},
		{"voter holds its seat", Graph{Standing: map[string]string{"bob": "bot"}},
			[]Seat{{Owner: "alice"}, {Owner: "bob"}}, Options{IsHuman: isH, Voted: []map[string]bool{{"bot": true}, nil}},
			[][]string{{"alice"}, {"bob"}}},
		{"requester excluded", Graph{Standing: map[string]string{"alice": "carol"}},
			[]Seat{{Owner: "alice"}}, Options{IsHuman: isH, Requester: "carol"}, [][]string{{"alice"}}},
		{"inactive skipped", Graph{Standing: map[string]string{"alice": "bot"}}, []Seat{{Owner: "alice"}},
			Options{IsHuman: isH, Active: func(a string) bool { return a != "bot" }}, [][]string{{"alice"}}},
		{"chain of humans", Graph{Request: map[string]string{"alice": "bob", "bob": "carol"}, Standing: map[string]string{"carol": "bot"}},
			[]Seat{{Owner: "alice"}}, Options{IsHuman: isH}, [][]string{{"alice", "bob", "carol", "bot"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, Route(c.g, c.seats, c.o))
		})
	}
}

func TestCheck(t *testing.T) {
	g := Graph{Request: map[string]string{"a": "b", "b": "c"}, Standing: map[string]string{}}
	assert.ErrorIs(t, Check(g, true, "c", "a", []string{"a"}), ErrCycle)
	assert.ErrorIs(t, Check(g, true, "c", "c", []string{"a"}), ErrCycle)
	assert.NoError(t, Check(g, true, "c", "d", []string{"a"}))
	g.Request["c"] = "d"
	assert.NoError(t, Check(g, true, "d", "e", []string{"a"}), "4 hops")
	g.Request["d"] = "e"
	assert.ErrorIs(t, Check(g, true, "e", "f", []string{"a"}), ErrTooDeep)
}

// TestRouteInvariants checks, over random graphs, the properties every
// routing must have: chains start at the owner, have at most MaxHops hops,
// never repeat an actor, never include the requester, and no actor appears
// in two seats' chains.
func TestRouteInvariants(t *testing.T) {
	actors := []string{"h0", "h1", "h2", "h3", "h4", "h5", "a0", "a1", "a2"}
	isH := func(a string) bool { return a[0] == 'h' }
	r := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 2000; i++ {
		g := Graph{Request: map[string]string{}, Standing: map[string]string{}}
		for _, a := range actors {
			if isH(a) && r.IntN(2) == 0 {
				g.Standing[a] = actors[r.IntN(len(actors))]
			}
			if isH(a) && r.IntN(4) == 0 {
				g.Request[a] = actors[r.IntN(len(actors))]
			}
		}
		n := 1 + r.IntN(4)
		perm := r.Perm(6)
		seats := make([]Seat, n)
		for j := range seats {
			seats[j] = Seat{Owner: actors[perm[j]], Skip: map[string]bool{actors[r.IntN(len(actors))]: r.IntN(3) == 0}}
		}
		req := ""
		if r.IntN(3) == 0 {
			req = actors[6+r.IntN(3)]
		}
		chains := Route(g, seats, Options{IsHuman: isH, Requester: req})
		seen := map[string]int{}
		for j, c := range chains {
			assert.Equal(t, seats[j].Owner, c[0])
			assert.LessOrEqual(t, len(c)-1, MaxHops)
			for k, a := range c {
				if prev, ok := seen[a]; ok {
					t.Fatalf("actor %s in seats %d and %d: %v", a, prev, j, chains)
				}
				seen[a] = j
				if k > 0 {
					assert.NotEqual(t, req, a)
					assert.True(t, isH(c[k-1]), "only humans delegate")
				}
			}
		}
	}
}
