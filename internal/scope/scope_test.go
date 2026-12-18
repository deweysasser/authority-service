package scope

import (
	"encoding/json"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func raw(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func fp(f float64) *float64 { return &f }

// accessSchema is the elevated-access example from spec §4.5.
func accessSchema() Schema {
	return Schema{Fields: []Field{
		{Name: "hosts", Type: TypeSet, Label: "Hosts",
			Items:     []Item{{Key: "db-1"}, {Key: "db-2"}, {Key: "db-3"}},
			Requested: raw([]string{"db-1", "db-2", "db-3"})},
		{Name: "role", Type: TypeLevel, Label: "Access",
			Values: []string{"read", "read-write", "admin"}, Requested: raw("admin")},
		{Name: "connections", Type: TypeNumber, Min: fp(1), Unit: "conns", Requested: raw(10)},
		{Name: "pty", Type: TypeFlag, Requested: raw(true)},
		{Name: "ticket", Type: TypeText, Requested: raw("OPS-4411")},
	}}
}

func TestValidate_AcceptsSpecExample(t *testing.T) {
	require.NoError(t, accessSchema().Validate())
	require.NoError(t, Schema{}.Validate(), "an empty schema is valid: no scope")
}

func TestValidate_Rejects(t *testing.T) {
	cases := map[string]func(s *Schema){
		"bad name":          func(s *Schema) { s.Fields[0].Name = "Hosts" },
		"duplicate name":    func(s *Schema) { s.Fields[1].Name = "hosts" },
		"unknown type":      func(s *Schema) { s.Fields[0].Type = "map" },
		"set item unknown":  func(s *Schema) { s.Fields[0].Requested = raw([]string{"db-9"}) },
		"set dup item key":  func(s *Schema) { s.Fields[0].Items = append(s.Fields[0].Items, Item{Key: "db-1"}) },
		"set below min":     func(s *Schema) { s.Fields[0].MinItems = 4 },
		"set empty request": func(s *Schema) { s.Fields[0].Requested = raw([]string{}) },
		"level unknown":     func(s *Schema) { s.Fields[1].Requested = raw("root") },
		"level no values":   func(s *Schema) { s.Fields[1].Values = nil },
		"number below min":  func(s *Schema) { s.Fields[2].Requested = raw(0) },
		"number not number": func(s *Schema) { s.Fields[2].Requested = raw("ten") },
		"flag not bool":     func(s *Schema) { s.Fields[3].Requested = raw("yes") },
		"text not string":   func(s *Schema) { s.Fields[4].Requested = raw(5) },
		"missing requested": func(s *Schema) { s.Fields[4].Requested = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := accessSchema()
			mutate(&s)
			assert.Error(t, s.Validate())
		})
	}
}

func TestValidate_Limits(t *testing.T) {
	var s Schema
	for i := 0; i < MaxFields+1; i++ {
		s.Fields = append(s.Fields, Field{Name: "f" + string(rune('a'+i)), Type: TypeFlag, Requested: raw(true)})
	}
	assert.Error(t, s.Validate(), "too many fields")

	items := make([]Item, MaxItems+1)
	keys := make([]string, MaxItems+1)
	for i := range items {
		items[i] = Item{Key: "k" + time.Duration(i).String()}
		keys[i] = items[i].Key
	}
	s = Schema{Fields: []Field{{Name: "s", Type: TypeSet, Items: items, Requested: raw(keys)}}}
	assert.Error(t, s.Validate(), "too many items")
}

func TestGrant_MissingFieldsTakeRequested(t *testing.T) {
	s := accessSchema()
	got, err := s.Grant(Values{"role": raw("read-write")})
	require.NoError(t, err)
	assert.JSONEq(t, `"read-write"`, string(got["role"]))
	assert.JSONEq(t, `["db-1","db-2","db-3"]`, string(got["hosts"]))
	assert.JSONEq(t, `10`, string(got["connections"]))
	assert.JSONEq(t, `true`, string(got["pty"]))
	assert.JSONEq(t, `"OPS-4411"`, string(got["ticket"]))
}

func TestGrant_Narrowing(t *testing.T) {
	s := accessSchema()
	got, err := s.Grant(Values{
		"hosts":       raw([]string{"db-3", "db-2"}),
		"role":        raw("read"),
		"connections": raw(1),
		"pty":         raw(false),
		"ticket":      raw("OPS-4411"),
	})
	require.NoError(t, err)
	assert.JSONEq(t, `["db-2","db-3"]`, string(got["hosts"]), "sets are normalized to item order")
	assert.JSONEq(t, `"read"`, string(got["role"]))
	assert.JSONEq(t, `1`, string(got["connections"]))
	assert.JSONEq(t, `false`, string(got["pty"]))
}

func TestGrant_RejectsWidening(t *testing.T) {
	base := accessSchema()
	// Narrow the request first so there is room to widen.
	base.Fields[0].Requested = raw([]string{"db-1"})
	base.Fields[1].Requested = raw("read-write")
	base.Fields[3].Requested = raw(false)

	cases := map[string]Values{
		"extra set item":     {"hosts": raw([]string{"db-1", "db-2"})},
		"unknown set item":   {"hosts": raw([]string{"db-9"})},
		"duplicate set item": {"hosts": raw([]string{"db-1", "db-1"})},
		"empty set":          {"hosts": raw([]string{})},
		"higher level":       {"role": raw("admin")},
		"unknown level":      {"role": raw("root")},
		"number above":       {"connections": raw(11)},
		"number below min":   {"connections": raw(0)},
		"flag turned on":     {"pty": raw(true)},
		"text changed":       {"ticket": raw("OPS-1")},
		"unknown field":      {"bogus": raw(1)},
		"wrong type":         {"role": raw(3)},
	}
	for name, granted := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := base.Grant(granted)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrWidened), "got %v", err)
		})
	}
}

func TestGrant_SetMinItems(t *testing.T) {
	s := accessSchema()
	s.Fields[0].MinItems = 2
	_, err := s.Grant(Values{"hosts": raw([]string{"db-1"})})
	assert.ErrorIs(t, err, ErrWidened)
	_, err = s.Grant(Values{"hosts": raw([]string{"db-1", "db-3"})})
	assert.NoError(t, err)
}

func TestIntersect(t *testing.T) {
	s := accessSchema()
	a, err := s.Grant(Values{"hosts": raw([]string{"db-1", "db-2"}), "role": raw("read-write"), "connections": raw(5)})
	require.NoError(t, err)
	b, err := s.Grant(Values{"hosts": raw([]string{"db-2", "db-3"}), "role": raw("read"), "pty": raw(false)})
	require.NoError(t, err)

	got := s.Intersect(a, b)
	assert.JSONEq(t, `["db-2"]`, string(got["hosts"]))
	assert.JSONEq(t, `"read"`, string(got["role"]))
	assert.JSONEq(t, `5`, string(got["connections"]))
	assert.JSONEq(t, `false`, string(got["pty"]))
	assert.JSONEq(t, `"OPS-4411"`, string(got["ticket"]))
}

func TestDuration_JSON(t *testing.T) {
	var d Duration
	require.NoError(t, json.Unmarshal([]byte(`"4h"`), &d))
	assert.Equal(t, 4*time.Hour, time.Duration(d))
	b, err := json.Marshal(Duration(90 * time.Minute))
	require.NoError(t, err)
	assert.Equal(t, `"1h30m0s"`, string(b))
	assert.Error(t, json.Unmarshal([]byte(`"soon"`), &d))
}

func TestDurationPolicy(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	dur := func(n int) Limit { d := time.Duration(n) * time.Hour; return Limit{Duration: &d} }
	until := func(n int) Limit { u := now.Add(time.Duration(n) * time.Hour); return Limit{Until: &u} }
	grant := func(p *DurationPolicy, l Limit) Limit {
		t.Helper()
		got, err := p.Grant(l, now)
		require.NoError(t, err)
		return got
	}

	p := &DurationPolicy{Requested: Duration(4 * time.Hour), Required: true}
	require.NoError(t, p.Validate())
	assert.Equal(t, dur(4), grant(p, Limit{}), "nothing given means what was requested")
	assert.Equal(t, dur(1), grant(p, dur(1)))
	assert.Equal(t, Limit{Duration: dur(4).Duration, Until: until(2).Until}, grant(p, until(2)), "an earlier end may be added")
	_, err := p.Grant(dur(5), now)
	assert.ErrorIs(t, err, ErrDurationTooLong)
	_, err = p.Grant(dur(0), now)
	assert.ErrorIs(t, err, ErrWidened, "zero is not a grant duration (end-now is separate)")
	_, err = p.Grant(until(0), now)
	assert.ErrorIs(t, err, ErrWidened, "already passed")

	p = &DurationPolicy{Until: until(6).Until, Required: true}
	require.NoError(t, p.Validate())
	assert.Equal(t, until(6), grant(p, Limit{}))
	assert.Equal(t, until(3), grant(p, until(3)))
	assert.Equal(t, Limit{Duration: dur(1).Duration, Until: until(6).Until}, grant(p, dur(1)))
	_, err = p.Grant(until(7), now)
	assert.ErrorIs(t, err, ErrDurationTooLong, "later than requested")
	_, err = p.Grant(Limit{}, now.Add(6*time.Hour))
	assert.Error(t, err, "the requested end has passed")

	var none *DurationPolicy
	assert.Equal(t, Limit{}, grant(none, Limit{}), "open-ended")
	assert.Equal(t, dur(2), grant(none, dur(2)), "a voter may still limit an open-ended request")
	assert.Equal(t, until(2), grant(none, until(2)))
	_, err = none.Grant(until(31*24), now)
	assert.ErrorIs(t, err, ErrDurationTooLong)

	assert.Error(t, (&DurationPolicy{Required: true}).Validate(), "required needs a limit")
	assert.Error(t, (&DurationPolicy{Requested: Duration(MaxDuration + time.Second)}).Validate())
	assert.Error(t, (&DurationPolicy{Requested: 1}).Validate(), "under a millisecond")
}

func TestCovers(t *testing.T) {
	s := Schema{Fields: []Field{
		{Name: "hosts", Type: TypeSet, Items: []Item{{Key: "a"}, {Key: "b"}, {Key: "c"}}, Requested: json.RawMessage(`["a","b","c"]`)},
		{Name: "acct", Type: TypeLevel, Values: []string{"app", "deploy", "root"}, Requested: json.RawMessage(`"root"`)},
		{Name: "n", Type: TypeNumber, Requested: json.RawMessage(`5`)},
		{Name: "rw", Type: TypeFlag, Requested: json.RawMessage(`true`)},
		{Name: "key", Type: TypeText, Requested: json.RawMessage(`"k"`)},
	}}
	outer := Values{"hosts": json.RawMessage(`["a","b"]`), "acct": json.RawMessage(`"deploy"`), "n": json.RawMessage(`3`),
		"rw": json.RawMessage(`false`), "key": json.RawMessage(`"k"`)}
	assert.True(t, s.Covers(outer, outer))
	in := Values{"hosts": json.RawMessage(`["b"]`), "acct": json.RawMessage(`"app"`), "n": json.RawMessage(`1`),
		"rw": json.RawMessage(`false`), "key": json.RawMessage(`"k"`)}
	assert.True(t, s.Covers(outer, in))
	assert.False(t, s.Covers(in, outer))
	for f, v := range map[string]string{"hosts": `["c"]`, "acct": `"root"`, "n": `4`, "rw": `true`, "key": `"other"`} {
		w := maps.Clone(in)
		w[f] = json.RawMessage(v)
		assert.False(t, s.Covers(outer, w), f)
	}
	w := maps.Clone(in)
	delete(w, "key")
	assert.False(t, s.Covers(outer, w), "missing field")
	w = maps.Clone(in)
	w["extra"] = json.RawMessage(`1`)
	assert.False(t, s.Covers(outer, w), "unknown field")
}
