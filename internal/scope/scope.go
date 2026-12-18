// Package scope implements request scope (spec §4.5): typed fields an asker
// declares with requested values, which approvers may only narrow.
//
// Everything here is a pure function of its arguments. The server calls
// Schema.Validate when a request is created, Schema.Grant on every vote
// (refusing anything that widens the request), and Schema.Intersect to
// combine the scopes of several approvals into one result.
package scope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// Field types.
const (
	TypeSet    = "set"
	TypeLevel  = "level"
	TypeNumber = "number"
	TypeFlag   = "flag"
	TypeText   = "text"
)

// Limits from spec §4.5.
const (
	MaxFields   = 16
	MaxItems    = 64
	MaxLabelLen = 200
	MaxTextLen  = 1000
	MaxDuration = 30 * 24 * time.Hour
)

var (
	// ErrWidened means a granted value is not within the requested one, or is
	// malformed. Callers map it to 422 scope-widened.
	ErrWidened = errors.New("scope widened")
	// ErrDurationTooLong means a granted duration exceeds the requested one.
	ErrDurationTooLong = errors.New("duration exceeds requested")
	// ErrInvalidSchema means the asker's declaration is malformed.
	ErrInvalidSchema = errors.New("invalid scope schema")
)

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// Item is one choice of a set field.
type Item struct {
	Key         string `json:"key"`
	Label       string `json:"label,omitempty"`
	Description string `json:"description,omitempty"`
}

// Field is one typed scope field with its requested value.
type Field struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Label    string   `json:"label,omitempty"`
	Items    []Item   `json:"items,omitempty"`     // set
	MinItems int      `json:"min_items,omitempty"` // set; 0 means 1
	Values   []string `json:"values,omitempty"`    // level, least to most privileged
	Min      *float64 `json:"min,omitempty"`       // number
	Unit     string   `json:"unit,omitempty"`      // number

	Requested json.RawMessage `json:"requested"`
}

// Schema is a request's scope declaration. The zero value means "no scope".
type Schema struct {
	Fields []Field `json:"fields"`
}

// Values maps field name to a JSON value of the field's type.
type Values map[string]json.RawMessage

func schemaErr(f string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidSchema, fmt.Sprintf(f, args...))
}

func widened(field, f string, args ...any) error {
	return fmt.Errorf("%w: %s: %s", ErrWidened, field, fmt.Sprintf(f, args...))
}

// Validate checks the declaration and its requested values.
func (s Schema) Validate() error {
	if len(s.Fields) > MaxFields {
		return schemaErr("at most %d fields", MaxFields)
	}
	seen := map[string]bool{}
	for i := range s.Fields {
		f := &s.Fields[i]
		if !nameRE.MatchString(f.Name) {
			return schemaErr("field name %q must match %s", f.Name, nameRE)
		}
		if seen[f.Name] {
			return schemaErr("duplicate field %q", f.Name)
		}
		seen[f.Name] = true
		if len(f.Label) > MaxLabelLen {
			return schemaErr("%s: label too long", f.Name)
		}
		if len(f.Requested) == 0 {
			return schemaErr("%s: requested value missing", f.Name)
		}
		if err := f.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (f *Field) minItems() int {
	if f.MinItems < 1 {
		return 1
	}
	return f.MinItems
}

func (f *Field) validate() error {
	switch f.Type {
	case TypeSet:
		if len(f.Items) == 0 || len(f.Items) > MaxItems {
			return schemaErr("%s: 1 to %d items", f.Name, MaxItems)
		}
		keys := map[string]bool{}
		for _, it := range f.Items {
			if it.Key == "" || len(it.Key) > MaxLabelLen || len(it.Label) > MaxLabelLen || len(it.Description) > MaxTextLen {
				return schemaErr("%s: bad item", f.Name)
			}
			if keys[it.Key] {
				return schemaErr("%s: duplicate item %q", f.Name, it.Key)
			}
			keys[it.Key] = true
		}
		req, err := f.decodeSet(f.Requested)
		if err != nil {
			return schemaErr("%s: requested: %v", f.Name, err)
		}
		if len(req) < f.minItems() {
			return schemaErr("%s: requested fewer than %d items", f.Name, f.minItems())
		}
	case TypeLevel:
		if len(f.Values) == 0 || len(f.Values) > MaxItems {
			return schemaErr("%s: 1 to %d values", f.Name, MaxItems)
		}
		if _, err := f.decodeLevel(f.Requested); err != nil {
			return schemaErr("%s: requested: %v", f.Name, err)
		}
	case TypeNumber:
		n, err := decodeNumber(f.Requested)
		if err != nil {
			return schemaErr("%s: requested: %v", f.Name, err)
		}
		if f.Min != nil && n < *f.Min {
			return schemaErr("%s: requested below min", f.Name)
		}
	case TypeFlag:
		if _, err := decodeFlag(f.Requested); err != nil {
			return schemaErr("%s: requested: %v", f.Name, err)
		}
	case TypeText:
		t, err := decodeText(f.Requested)
		if err != nil {
			return schemaErr("%s: requested: %v", f.Name, err)
		}
		if len(t) > MaxTextLen {
			return schemaErr("%s: text too long", f.Name)
		}
	default:
		return schemaErr("%s: unknown type %q", f.Name, f.Type)
	}
	return nil
}

// decodeSet returns the keys' indexes in item order, rejecting unknown and
// duplicate keys.
func (f *Field) decodeSet(v json.RawMessage) ([]int, error) {
	var keys []string
	if err := strictUnmarshal(v, &keys); err != nil {
		return nil, err
	}
	idx := make([]int, 0, len(keys))
	for _, k := range keys {
		i := slices.IndexFunc(f.Items, func(it Item) bool { return it.Key == k })
		if i < 0 {
			return nil, fmt.Errorf("unknown item %q", k)
		}
		if slices.Contains(idx, i) {
			return nil, fmt.Errorf("duplicate item %q", k)
		}
		idx = append(idx, i)
	}
	slices.Sort(idx)
	return idx, nil
}

func (f *Field) encodeSet(idx []int) json.RawMessage {
	keys := make([]string, len(idx))
	for i, n := range idx {
		keys[i] = f.Items[n].Key
	}
	return mustMarshal(keys)
}

func (f *Field) decodeLevel(v json.RawMessage) (int, error) {
	var s string
	if err := strictUnmarshal(v, &s); err != nil {
		return 0, err
	}
	i := slices.Index(f.Values, s)
	if i < 0 {
		return 0, fmt.Errorf("unknown level %q", s)
	}
	return i, nil
}

func decodeNumber(v json.RawMessage) (float64, error) {
	var n float64
	err := strictUnmarshal(v, &n)
	return n, err
}

func decodeFlag(v json.RawMessage) (bool, error) {
	var b bool
	err := strictUnmarshal(v, &b)
	return b, err
}

func decodeText(v json.RawMessage) (string, error) {
	var s string
	err := strictUnmarshal(v, &s)
	return s, err
}

// strictUnmarshal refuses null, which json.Unmarshal would accept silently.
func strictUnmarshal(v json.RawMessage, into any) error {
	if len(bytes.TrimSpace(v)) == 0 || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
		return errors.New("missing value")
	}
	return json.Unmarshal(v, into)
}

func mustMarshal(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only called on strings, slices of strings, numbers, bools
	}
	return b
}

// Requested returns the requested values, normalized.
func (s Schema) Requested() Values {
	out := make(Values, len(s.Fields))
	for i := range s.Fields {
		f := &s.Fields[i]
		out[f.Name] = f.normalizedRequested()
	}
	return out
}

func (f *Field) normalizedRequested() json.RawMessage {
	if f.Type == TypeSet {
		idx, err := f.decodeSet(f.Requested)
		if err == nil {
			return f.encodeSet(idx)
		}
	}
	return slices.Clone(f.Requested)
}

// Grant checks that granted narrows the requested values and returns the
// complete, normalized granted scope. Fields missing from granted take their
// requested value. The schema must already be valid.
func (s Schema) Grant(granted Values) (Values, error) {
	for name := range granted {
		if !slices.ContainsFunc(s.Fields, func(f Field) bool { return f.Name == name }) {
			return nil, widened(name, "unknown field")
		}
	}
	out := make(Values, len(s.Fields))
	for i := range s.Fields {
		f := &s.Fields[i]
		v, ok := granted[f.Name]
		if !ok {
			out[f.Name] = f.normalizedRequested()
			continue
		}
		norm, err := f.grant(v)
		if err != nil {
			return nil, err
		}
		out[f.Name] = norm
	}
	return out, nil
}

func (f *Field) grant(v json.RawMessage) (json.RawMessage, error) {
	switch f.Type {
	case TypeSet:
		req, _ := f.decodeSet(f.Requested)
		got, err := f.decodeSet(v)
		if err != nil {
			return nil, widened(f.Name, "%v", err)
		}
		if len(got) < f.minItems() {
			return nil, widened(f.Name, "at least %d item(s) required", f.minItems())
		}
		for _, i := range got {
			if !slices.Contains(req, i) {
				return nil, widened(f.Name, "%q was not requested", f.Items[i].Key)
			}
		}
		return f.encodeSet(got), nil
	case TypeLevel:
		req, _ := f.decodeLevel(f.Requested)
		got, err := f.decodeLevel(v)
		if err != nil {
			return nil, widened(f.Name, "%v", err)
		}
		if got > req {
			return nil, widened(f.Name, "%q is above the requested %q", f.Values[got], f.Values[req])
		}
		return mustMarshal(f.Values[got]), nil
	case TypeNumber:
		req, _ := decodeNumber(f.Requested)
		got, err := decodeNumber(v)
		if err != nil {
			return nil, widened(f.Name, "%v", err)
		}
		if got > req {
			return nil, widened(f.Name, "%v is above the requested %v", got, req)
		}
		if f.Min != nil && got < *f.Min {
			return nil, widened(f.Name, "%v is below the minimum %v", got, *f.Min)
		}
		return mustMarshal(got), nil
	case TypeFlag:
		req, _ := decodeFlag(f.Requested)
		got, err := decodeFlag(v)
		if err != nil {
			return nil, widened(f.Name, "%v", err)
		}
		if got && !req {
			return nil, widened(f.Name, "was not requested")
		}
		return mustMarshal(got), nil
	case TypeText:
		req, _ := decodeText(f.Requested)
		got, err := decodeText(v)
		if err != nil {
			return nil, widened(f.Name, "%v", err)
		}
		if got != req {
			return nil, widened(f.Name, "read-only")
		}
		return mustMarshal(got), nil
	}
	return nil, widened(f.Name, "unknown type")
}

// Intersect combines two granted scopes (outputs of Grant) into the scope
// both cover: set intersection, the lower level, the lower number, flag AND.
// A set intersection may be smaller than min_items; that is still the only
// scope every approver agreed to.
func (s Schema) Intersect(a, b Values) Values {
	out := make(Values, len(s.Fields))
	for i := range s.Fields {
		f := &s.Fields[i]
		av, bv := a[f.Name], b[f.Name]
		switch f.Type {
		case TypeSet:
			ai, _ := f.decodeSet(av)
			bi, _ := f.decodeSet(bv)
			both := []int{}
			for _, n := range ai {
				if slices.Contains(bi, n) {
					both = append(both, n)
				}
			}
			out[f.Name] = f.encodeSet(both)
		case TypeLevel:
			al, _ := f.decodeLevel(av)
			bl, _ := f.decodeLevel(bv)
			out[f.Name] = mustMarshal(f.Values[min(al, bl)])
		case TypeNumber:
			an, _ := decodeNumber(av)
			bn, _ := decodeNumber(bv)
			out[f.Name] = mustMarshal(min(an, bn))
		case TypeFlag:
			af, _ := decodeFlag(av)
			bf, _ := decodeFlag(bv)
			out[f.Name] = mustMarshal(af && bf)
		default:
			out[f.Name] = slices.Clone(av)
		}
	}
	return out
}

// Covers reports whether inner is within outer for every field: a subset,
// a level no higher, a number no larger, a flag only if outer's is set, and
// equal text. Both are complete granted scopes; min_items is not checked.
func (s Schema) Covers(outer, inner Values) bool {
	for i := range s.Fields {
		f := &s.Fields[i]
		ov, iv := outer[f.Name], inner[f.Name]
		if ov == nil || iv == nil {
			return false
		}
		switch f.Type {
		case TypeSet:
			oi, err1 := f.decodeSet(ov)
			ii, err2 := f.decodeSet(iv)
			if err1 != nil || err2 != nil {
				return false
			}
			for _, n := range ii {
				if !slices.Contains(oi, n) {
					return false
				}
			}
		case TypeLevel:
			ol, err1 := f.decodeLevel(ov)
			il, err2 := f.decodeLevel(iv)
			if err1 != nil || err2 != nil || il > ol {
				return false
			}
		case TypeNumber:
			on, err1 := decodeNumber(ov)
			in, err2 := decodeNumber(iv)
			if err1 != nil || err2 != nil || in > on {
				return false
			}
		case TypeFlag:
			of, err1 := decodeFlag(ov)
			inf, err2 := decodeFlag(iv)
			if err1 != nil || err2 != nil || (inf && !of) {
				return false
			}
		default:
			ot, err1 := decodeText(ov)
			it, err2 := decodeText(iv)
			if err1 != nil || err2 != nil || ot != it {
				return false
			}
		}
	}
	for name := range inner {
		if !slices.ContainsFunc(s.Fields, func(f Field) bool { return f.Name == name }) {
			return false
		}
	}
	return true
}

// Duration is a time.Duration that marshals as a Go duration string ("4h").
type Duration time.Duration

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Limit is how long an approval lasts: for up to Duration, counted from when
// enough people have approved, and not past Until. Either may be nil; with
// both nil it is open-ended (spec §4.5).
type Limit struct {
	Duration *time.Duration
	Until    *time.Time
}

// End is when the limit runs out if its clock started at start; nil if it
// never does.
func (l Limit) End(start time.Time) *time.Time {
	var end *time.Time
	if l.Duration != nil {
		t := start.Add(*l.Duration)
		end = &t
	}
	if l.Until != nil && (end == nil || l.Until.Before(*end)) {
		t := *l.Until
		end = &t
	}
	return end
}

// DurationPolicy is how long the asker wants an approval to last: for up to
// Requested, not past Until, or both (spec §4.5). A nil policy means
// approvals are open-ended unless a voter limits them.
type DurationPolicy struct {
	Requested Duration   `json:"requested,omitempty"`
	Until     *time.Time `json:"until,omitempty"`
	Required  bool       `json:"required,omitempty"`
}

// Validate checks the policy.
func (p *DurationPolicy) Validate() error {
	if p == nil {
		return nil
	}
	d := time.Duration(p.Requested)
	if d < 0 || d > MaxDuration || (d > 0 && d < time.Millisecond) {
		return schemaErr("duration: requested must be between 0 and %s", MaxDuration)
	}
	if p.Required && p.Requested == 0 && p.Until == nil {
		return schemaErr("duration: required needs a requested duration or an until")
	}
	return nil
}

// Grant returns the limit a vote at now grants. What the voter leaves out
// is what was requested; what they give may only be shorter or earlier.
// Times are kept to the millisecond.
func (p *DurationPolicy) Grant(l Limit, now time.Time) (Limit, error) {
	var out Limit
	if p != nil {
		if p.Requested > 0 {
			d := time.Duration(p.Requested).Truncate(time.Millisecond)
			out.Duration = &d
		}
		if p.Until != nil {
			t := p.Until.Truncate(time.Millisecond)
			out.Until = &t
		}
	}
	if l.Duration != nil {
		d := l.Duration.Truncate(time.Millisecond)
		if d <= 0 {
			return Limit{}, fmt.Errorf("%w: duration must be positive", ErrWidened)
		}
		if d > MaxDuration || (out.Duration != nil && d > *out.Duration) {
			return Limit{}, ErrDurationTooLong
		}
		out.Duration = &d
	}
	if l.Until != nil {
		t := l.Until.Truncate(time.Millisecond)
		if out.Until != nil && t.After(*out.Until) {
			return Limit{}, fmt.Errorf("%w: until is later than requested", ErrDurationTooLong)
		}
		if t.Sub(now) > MaxDuration {
			return Limit{}, fmt.Errorf("%w: until is more than %s away", ErrDurationTooLong, MaxDuration)
		}
		out.Until = &t
	}
	if out.Until != nil && !out.Until.After(now) {
		return Limit{}, fmt.Errorf("%w: until has already passed", ErrWidened)
	}
	return out, nil
}
