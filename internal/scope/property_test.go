package scope

import (
	"encoding/json"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var propSchema = Schema{Fields: []Field{
	{Name: "hosts", Type: TypeSet, Items: []Item{{Key: "a"}, {Key: "b"}, {Key: "c"}, {Key: "d"}},
		Requested: mustMarshal([]string{"a", "b", "c", "d"})},
	{Name: "role", Type: TypeLevel, Values: []string{"r", "rw", "admin"}, Requested: mustMarshal("admin")},
	{Name: "n", Type: TypeNumber, Min: ptr(1), Requested: mustMarshal(10)},
	{Name: "f", Type: TypeFlag, Requested: mustMarshal(true)},
}}

func ptr(f float64) *float64 { return &f }

// randomGrant returns a random narrowing of propSchema (always valid).
func randomGrant(r *rand.Rand) Values {
	var hosts []string
	for _, h := range []string{"a", "b", "c", "d"} {
		if r.IntN(2) == 0 {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		hosts = []string{"b"}
	}
	return Values{
		"hosts": mustMarshal(hosts),
		"role":  mustMarshal([]string{"r", "rw", "admin"}[r.IntN(3)]),
		"n":     mustMarshal(1 + r.IntN(10)),
		"f":     mustMarshal(r.IntN(2) == 0),
	}
}

// within reports whether every field of a is at most b's.
func within(t *testing.T, a, b Values) bool {
	t.Helper()
	var ah, bh []string
	require.NoError(t, json.Unmarshal(a["hosts"], &ah))
	require.NoError(t, json.Unmarshal(b["hosts"], &bh))
	for _, h := range ah {
		found := false
		for _, x := range bh {
			found = found || x == h
		}
		if !found {
			return false
		}
	}
	lv := map[string]int{`"r"`: 0, `"rw"`: 1, `"admin"`: 2}
	if lv[string(a["role"])] > lv[string(b["role"])] {
		return false
	}
	var an, bn float64
	_ = json.Unmarshal(a["n"], &an)
	_ = json.Unmarshal(b["n"], &bn)
	if an > bn {
		return false
	}
	return !(string(a["f"]) == "true" && string(b["f"]) == "false")
}

// TestNarrowingProperties: every random narrowing is granted unchanged,
// the intersection of two grants is within both and commutes, and a grant
// is never wider than what it was narrowed from (Grant against a schema
// whose requested is another grant refuses anything outside it).
func TestNarrowingProperties(t *testing.T) {
	require.NoError(t, propSchema.Validate())
	r := rand.New(rand.NewPCG(7, 11))
	for range 3000 {
		a, b := randomGrant(r), randomGrant(r)
		ga, err := propSchema.Grant(a)
		require.NoError(t, err)
		gb, err := propSchema.Grant(b)
		require.NoError(t, err)
		i1, i2 := propSchema.Intersect(ga, gb), propSchema.Intersect(gb, ga)
		assert.Equal(t, i1, i2, "intersection commutes")
		assert.True(t, within(t, i1, ga) && within(t, i1, gb), "intersection within both")

		// Narrowing relative to ga: b is accepted iff it is within ga.
		inner := propSchema
		inner.Fields = append([]Field(nil), propSchema.Fields...)
		for k := range inner.Fields {
			inner.Fields[k].Requested = ga[inner.Fields[k].Name]
		}
		_, err = inner.Grant(gb)
		assert.Equal(t, within(t, gb, ga), err == nil, "Grant accepts exactly the narrowings: %s vs %s", gb, ga)
	}
}
