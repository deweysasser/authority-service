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

	"github.com/deweysasser/authority-service/internal/scope"
)

// ErrNotEnoughApprovers means excluding the requester left fewer seats than
// the quorum (spec §9.3).
var ErrNotEnoughApprovers = errors.New("not enough approvers")

// NewRequest is the body of POST /requests and POST /standing/{key}/requests
// (spec §6.1). For a one-off request Scope is a scope.Schema; for a case
// (Standing set) it is the requested scope.Values, and title, question,
// panel and policy come from the standing request.
type NewRequest struct {
	To                Names                 `json:"to,omitempty"`
	Standing          string                `json:"standing,omitempty"`
	Quorum            int                   `json:"quorum,omitempty"`
	Veto              *bool                 `json:"veto,omitempty"`
	MinHumanApprovals int                   `json:"min_human_approvals,omitempty"`
	Title             string                `json:"title,omitempty"`
	Justification     string                `json:"justification"`
	Question          string                `json:"question,omitempty"`
	Scope             json.RawMessage       `json:"scope,omitempty"`
	Duration          *scope.DurationPolicy `json:"duration,omitempty"`
	FreshAuth         *scope.Duration       `json:"fresh_auth,omitempty"`
	Priority          string                `json:"priority,omitempty"`
	ExpiresAt         *time.Time            `json:"expires_at,omitempty"`
	Revisable         *bool                 `json:"revisable,omitempty"`
	Callback          string                `json:"callback,omitempty"`
	Context           json.RawMessage       `json:"context,omitempty"`
	Renews            string                `json:"renews,omitempty"`
	// PublicKey fills a standing request's read-only "public_key" text
	// field (workflow-backed requests, spec §9.4).
	PublicKey string `json:"public_key,omitempty"`
}

// SchemaScope encodes a schema as NewRequest.Scope for a one-off request.
func SchemaScope(s scope.Schema) json.RawMessage { b, _ := json.Marshal(s); return b }

// ValuesScope encodes requested values as NewRequest.Scope for a case.
func ValuesScope(v scope.Values) json.RawMessage { b, _ := json.Marshal(v); return b }

// PublicKeyField is the scope field a requester's public key fills.
const PublicKeyField = "public_key"

// DefaultExpiry is how long a request that needs more than one approver
// stays pending when its asker doesn't say: the first approval shouldn't
// wait forever for the others.
const DefaultExpiry = 24 * time.Hour

// MaxCallbackLen bounds a callback URL.
const MaxCallbackLen = 2048

// asker identifies who files a request.
type asker struct {
	clientID  string // client askers
	requester string // human or agent filing a case for themselves
	by        By
}

// plan is a validated request ready to insert.
type plan struct {
	clientID, standingID, requester string
	owners                          []string // seat owner ids, in order
	title, question                 string
	schema                          scope.Schema
	duration                        *scope.DurationPolicy
	quorum, minHuman                int
	veto, revisable                 bool
	freshAuth                       *time.Duration
}

func (nr *NewRequest) validateCommon(now time.Time) error {
	if len(nr.Justification) > MaxJustificationLen {
		return invalid(`"justification" is limited to %d characters`, MaxJustificationLen)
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
	if nr.Duration != nil && nr.Duration.Until != nil {
		u := nr.Duration.Until.Truncate(time.Millisecond).UTC()
		if !u.After(now) {
			return invalid(`"duration": until must be in the future`)
		}
		if u.Sub(now) > scope.MaxDuration {
			return invalid(`"duration": until must be within %s`, scope.MaxDuration)
		}
		pol := *nr.Duration // the caller's copy stays as it was
		pol.Until = &u
		nr.Duration = &pol
	}
	if nr.FreshAuth != nil && *nr.FreshAuth <= 0 {
		return invalid(`"fresh_auth" must be positive`)
	}
	if len(nr.Callback) > MaxCallbackLen || (nr.Callback != "" && !strings.HasPrefix(nr.Callback, "https://")) {
		return invalid(`"callback" must be an https URL`)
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

// oneOffPlan validates a one-off request's own fields.
func (nr *NewRequest) oneOffPlan() (plan, error) {
	p := plan{title: strings.TrimSpace(nr.Title), question: nr.Question, duration: nr.Duration,
		quorum: nr.Quorum, minHuman: nr.MinHumanApprovals, veto: true, revisable: true}
	if n := len(nr.To); n == 0 || n > MaxSeats {
		return p, invalid(`"to" needs 1 to %d humans`, MaxSeats)
	}
	seen := map[string]bool{}
	for _, n := range nr.To {
		if seen[n] {
			return p, invalid("%q appears twice in \"to\"", n)
		}
		seen[n] = true
	}
	if p.quorum == 0 {
		if len(nr.To) > 1 {
			return p, invalid(`"quorum" is required when "to" has more than one human`)
		}
		p.quorum = 1
	}
	if p.quorum < 1 || p.quorum > len(nr.To) {
		return p, invalid(`"quorum" must be between 1 and %d`, len(nr.To))
	}
	if p.minHuman < 0 || p.minHuman > p.quorum {
		return p, invalid(`"min_human_approvals" must be between 0 and quorum`)
	}
	if p.title == "" || len(p.title) > MaxTitleLen {
		return p, invalid(`"title" must be 1 to %d characters`, MaxTitleLen)
	}
	if len(nr.Question) > MaxQuestionLen {
		return p, invalid(`"question" is limited to %d characters`, MaxQuestionLen)
	}
	if len(nr.Scope) > 0 && string(nr.Scope) != "null" {
		dec := json.NewDecoder(strings.NewReader(string(nr.Scope)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p.schema); err != nil {
			return p, invalid(`"scope" must be {"fields": [...]}: %v`, err)
		}
	}
	if err := p.schema.Validate(); err != nil {
		return p, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := nr.Duration.Validate(); err != nil {
		return p, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if nr.Veto != nil {
		p.veto = *nr.Veto
	}
	if nr.Revisable != nil {
		p.revisable = *nr.Revisable
	}
	if nr.FreshAuth != nil {
		d := time.Duration(*nr.FreshAuth)
		p.freshAuth = &d
	}
	return p, nil
}

// casePlan builds a case of st: requested values must fit the standing
// request's schema and the duration its maximum.
func (nr *NewRequest) casePlan(st StandingRequest) (plan, error) {
	p := plan{standingID: st.ID, clientID: st.Client.ID, title: st.Title, question: st.Question,
		quorum: st.Quorum, minHuman: st.MinHumanApprovals, veto: st.Veto, revisable: true,
		schema: st.Scope}
	if nr.Revisable != nil {
		p.revisable = *nr.Revisable
	}
	for _, m := range st.Panel {
		p.owners = append(p.owners, m.ID)
	}
	var vals scope.Values
	if len(nr.Scope) > 0 && string(nr.Scope) != "null" {
		if err := json.Unmarshal(nr.Scope, &vals); err != nil {
			return p, invalid(`"scope" of a case must be an object of requested values`)
		}
	}
	// A requester's public key fills the read-only public_key field.
	fields := slices.Clone(st.Scope.Fields)
	for i := range fields {
		if fields[i].Name == PublicKeyField {
			if nr.PublicKey == "" {
				return p, invalid("this standing request needs a public_key")
			}
			fields[i].Requested, _ = json.Marshal(nr.PublicKey)
			delete(vals, PublicKeyField)
		}
	}
	p.schema = scope.Schema{Fields: fields}
	requested, err := p.schema.Grant(vals)
	if err != nil {
		return p, fmt.Errorf("%w: requested scope exceeds the standing request: %w", ErrInvalid, err)
	}
	for i := range p.schema.Fields {
		p.schema.Fields[i].Requested = requested[p.schema.Fields[i].Name]
	}
	if st.Duration != nil {
		pol := *st.Duration
		if nr.Duration != nil && nr.Duration.Requested > 0 {
			if nr.Duration.Requested > st.Duration.Requested {
				return p, fmt.Errorf("%w: duration %s exceeds the standing maximum %s", ErrInvalid,
					time.Duration(nr.Duration.Requested), time.Duration(st.Duration.Requested))
			}
			pol.Requested = nr.Duration.Requested
		}
		if nr.Duration != nil {
			pol.Until = nr.Duration.Until
		}
		p.duration = &pol
	} else if nr.Duration != nil {
		if err := nr.Duration.Validate(); err != nil {
			return p, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		p.duration = nr.Duration
	}
	p.freshAuth = st.FreshAuth
	if nr.FreshAuth != nil {
		d := time.Duration(*nr.FreshAuth)
		if p.freshAuth == nil || d < *p.freshAuth {
			p.freshAuth = &d // a case may tighten, never loosen
		}
	}
	return p, nil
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

// CreateRequest creates a request (one-off or case) from a client. With a
// non-empty idemKey, a repeat returns the original and replayed = true.
func (s *Store) CreateRequest(ctx context.Context, clientID string, nr NewRequest, idemKey string) (Request, bool, error) {
	return s.create(ctx, asker{clientID: clientID, by: By{Kind: "client", ID: clientID}}, nr, idemKey)
}

// FileCase creates a case of standing request key for requester (a human or
// agent filing for themselves, spec §9.3).
func (s *Store) FileCase(ctx context.Context, requester Principal, key string, nr NewRequest, idemKey string) (Request, bool, error) {
	nr.Standing = key
	return s.create(ctx, asker{requester: requester.ID, by: requester.By()}, nr, idemKey)
}

func (s *Store) create(ctx context.Context, a asker, nr NewRequest, idemKey string) (Request, bool, error) {
	now := s.now()
	if err := nr.validateCommon(now); err != nil {
		return Request{}, false, err
	}
	var id string
	replayed := false
	err := s.write(ctx, func(tx *sql.Tx) error {
		if nr.Callback != "" {
			if a.clientID == "" {
				return invalid(`"callback" is for client requests; requesters wait on the request instead`)
			}
			if err := s.callbackAllowed(ctx, tx, a.clientID, nr.Callback); err != nil {
				return err
			}
		}
		var p plan
		if nr.Standing != "" {
			st, err := standingByKey(ctx, tx, nr.Standing)
			if err != nil || st.Archived {
				return ErrNotFound
			}
			if a.clientID != "" && st.Client.ID != a.clientID {
				return ErrNotFound
			}
			if a.requester != "" {
				ok, err := s.mayRequest(ctx, tx, st, a.requester)
				if err != nil {
					return err
				}
				if !ok {
					return ErrNotFound
				}
			}
			if p, err = nr.casePlan(st); err != nil {
				return err
			}
			if nr.ExpiresAt == nil && st.DefaultExpiry != nil {
				t := now.Add(time.Duration(*st.DefaultExpiry))
				nr.ExpiresAt = &t
			}
		} else {
			if a.requester != "" {
				return invalid("requesters file cases of standing requests")
			}
			var err error
			if p, err = nr.oneOffPlan(); err != nil {
				return err
			}
			p.clientID = a.clientID
		}
		p.requester = a.requester
		if nr.ExpiresAt == nil && p.quorum > 1 {
			t := now.Add(DefaultExpiry)
			nr.ExpiresAt = &t
		}
		// Nobody can approve past the requested end, so don't wait past it.
		if p.duration != nil && p.duration.Until != nil && (nr.ExpiresAt == nil || nr.ExpiresAt.After(*p.duration.Until)) {
			nr.ExpiresAt = p.duration.Until
		}

		// Idempotency, keyed by client (and requester, for cases).
		idem := sql.NullString{}
		if idemKey != "" {
			idem = sql.NullString{String: a.requester + "/" + idemKey, Valid: true}
			err := tx.QueryRowContext(ctx, `SELECT id FROM requests WHERE client_id = ? AND idempotency_key = ?`,
				p.clientID, idem.String).Scan(&id)
			if err == nil {
				replayed = true
				return nil
			}
		}

		var owner string
		if err := tx.QueryRowContext(ctx, `SELECT owner_id FROM clients WHERE id = ? AND revoked_at IS NULL`, p.clientID).
			Scan(&owner); err != nil {
			return ErrNotFound
		}
		if p.standingID == "" {
			for _, name := range nr.To {
				var hid string
				if err := tx.QueryRowContext(ctx, `SELECT id FROM actors WHERE name = ? AND kind = 'human'`, name).
					Scan(&hid); err != nil {
					return fmt.Errorf("%w: cannot ask %q", ErrNotAccepted, name)
				}
				p.owners = append(p.owners, hid)
			}
		}
		// Every seat owner must be an active human who owns or accepted the client (D5).
		for _, hid := range p.owners {
			var ok int
			err := tx.QueryRowContext(ctx, `
				SELECT 1 FROM actors a WHERE a.id = ? AND a.kind = 'human' AND a.state = 'active'
				  AND (a.id = ? OR EXISTS (SELECT 1 FROM client_acceptance ca WHERE ca.human_id = a.id AND ca.client_id = ?))`,
				hid, owner, p.clientID).Scan(&ok)
			if err != nil {
				name, _ := actorName(ctx, tx, hid)
				return fmt.Errorf("%w: cannot ask %q", ErrNotAccepted, name)
			}
		}
		// No self-approval: the requester never holds a seat.
		if p.requester != "" {
			p.owners = slices.DeleteFunc(p.owners, func(o string) bool { return o == p.requester })
			if len(p.owners) < p.quorum || len(p.owners) < p.minHuman {
				return fmt.Errorf("%w: %d seats remain for a quorum of %d", ErrNotEnoughApprovers, len(p.owners), p.quorum)
			}
		}
		if nr.Renews != "" {
			var ok int
			if err := tx.QueryRowContext(ctx, `SELECT 1 FROM requests WHERE id = ? AND client_id = ?`,
				nr.Renews, p.clientID).Scan(&ok); err != nil {
				return invalid(`"renews" must name an earlier request of this client`)
			}
		}

		scopeJSON, _ := json.Marshal(p.schema)
		var durJSON, ctxJSON, cb, renews, standing, requester sql.NullString
		if p.duration != nil {
			b, _ := json.Marshal(p.duration)
			durJSON = sql.NullString{String: string(b), Valid: true}
		}
		if len(nr.Context) > 0 {
			ctxJSON = sql.NullString{String: string(nr.Context), Valid: true}
		}
		cb = sql.NullString{String: nr.Callback, Valid: nr.Callback != ""}
		renews = sql.NullString{String: nr.Renews, Valid: nr.Renews != ""}
		standing = sql.NullString{String: p.standingID, Valid: p.standingID != ""}
		requester = sql.NullString{String: p.requester, Valid: p.requester != ""}
		var fresh sql.NullInt64
		if p.freshAuth != nil {
			fresh = sql.NullInt64{Int64: p.freshAuth.Milliseconds(), Valid: true}
		}
		id = newID()
		var err error
		for range 5 {
			_, err = tx.ExecContext(ctx, `
				INSERT INTO requests (id, client_id, code, title, justification, question, scope, duration,
				  quorum, veto, min_human_approvals, priority, context, idempotency_key, revisable, state,
				  created_at, expires_at, standing_id, requested_by, fresh_auth_ms, callback, renews)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				id, p.clientID, newCode(), p.title, nr.Justification, p.question, string(scopeJSON), durJSON,
				p.quorum, p.veto, p.minHuman, nr.Priority, ctxJSON, idem, p.revisable, ReqPending,
				toMS(now), nullMS(nr.ExpiresAt), standing, requester, fresh, cb, renews)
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
		for i, hid := range p.owners {
			chain, _ := json.Marshal([]string{hid})
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO seats (request_id, seat_no, owner_id, assignee_id, chain) VALUES (?,?,?,?,?)`,
				id, i+1, hid, hid, string(chain)); err != nil {
				return err
			}
		}
		if _, err := s.reroute(ctx, tx, id, true); err != nil {
			return err
		}
		detail := map[string]any{"seats": len(p.owners), "quorum": p.quorum, "veto": p.veto}
		if p.standingID != "" {
			detail["standing"] = p.standingID
		}
		if p.requester != "" {
			detail["requested_by"] = p.requester
		}
		if err := s.audit(ctx, tx, a.by, "request.create", "request", id, detail); err != nil {
			return err
		}
		kind := "oneoff"
		if p.standingID != "" {
			kind = "case"
		}
		return s.emit(ctx, tx, Event{Kind: EvCreated, RequestID: id, Labels: map[string]string{"kind": kind}})
	})
	if err != nil {
		return Request{}, false, err
	}
	r, err := s.Request(ctx, id)
	return r, replayed, err
}

func actorName(ctx context.Context, q querier, id string) (string, error) {
	var n string
	err := q.QueryRowContext(ctx, `SELECT name FROM actors WHERE id = ?`, id).Scan(&n)
	return n, err
}
