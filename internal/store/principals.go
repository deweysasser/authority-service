package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/deweysasser/approval-service/internal/auth"
)

// Actor states.
const (
	StatePending   = "pending"
	StateActive    = "active"
	StateSuspended = "suspended"
	StateRejected  = "rejected"
)

// Actor is a human or agent that can hold a seat.
type Actor struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"` // human | agent
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
	State string `json:"state"`
}

// Client is an asker.
type Client struct {
	ID      string `json:"id"`
	OwnerID string `json:"owner_id"`
	Name    string `json:"name"`
	Revoked bool   `json:"revoked"`
}

// Principal is an authenticated caller.
type Principal struct {
	Kind  auth.Kind
	ID    string // actor id, client id or executor id
	Name  string
	State string // actors and executors: pending | active
	// AuthTime is when a human last proved their identity: the OIDC sign-in
	// behind a session or token, or when an admin issued the token.
	AuthTime *time.Time
}

// Active reports whether the principal may do more than GET /me.
func (p Principal) Active() bool { return p.State == "" || p.State == StateActive }

// By returns the audit identity of p.
func (p Principal) By() By { return By{Kind: string(p.Kind), ID: p.ID} }

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)

// CreateHuman creates an active human. (Until OIDC lands, humans are created
// by the admin command; spec §5.2 makes OIDC sign-in the normal path.)
func (s *Store) CreateHuman(ctx context.Context, by By, name, email string) (Actor, error) {
	return s.createActor(ctx, by, "human", name, email, "")
}

// CreateAgent creates an active agent operated by the named human.
func (s *Store) CreateAgent(ctx context.Context, by By, name, operatorName string) (Actor, error) {
	op, err := s.ActorByName(ctx, operatorName)
	if err != nil || op.Kind != "human" {
		return Actor{}, invalid("operator %q is not a human", operatorName)
	}
	return s.createActor(ctx, by, "agent", name, "", op.ID)
}

func (s *Store) createActor(ctx context.Context, by By, kind, name, email, operator string) (Actor, error) {
	if !nameRE.MatchString(name) {
		return Actor{}, invalid("name %q must match %s", name, nameRE)
	}
	a := Actor{ID: newID(), Kind: kind, Name: name, Email: email, State: StateActive}
	err := s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO actors (id, kind, name, email, state, operator_id, created_at) VALUES (?,?,?,?,?,NULLIF(?, ''),?)`,
			a.ID, kind, name, email, a.State, operator, toMS(s.now()))
		if isUnique(err) {
			return fmt.Errorf("%w: name %q is taken", ErrConflict, name)
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, by, "actor.create", kind, a.ID, map[string]any{"name": name})
	})
	return a, err
}

// ActorByName returns the actor with that name.
func (s *Store) ActorByName(ctx context.Context, name string) (Actor, error) {
	return scanActor(s.r.QueryRowContext(ctx,
		`SELECT id, kind, name, email, state FROM actors WHERE name = ?`, name))
}

// ActorByID returns the actor with that id.
func (s *Store) ActorByID(ctx context.Context, id string) (Actor, error) {
	return scanActor(s.r.QueryRowContext(ctx,
		`SELECT id, kind, name, email, state FROM actors WHERE id = ?`, id))
}

func scanActor(row *sql.Row) (Actor, error) {
	var a Actor
	err := row.Scan(&a.ID, &a.Kind, &a.Name, &a.Email, &a.State)
	if errors.Is(err, sql.ErrNoRows) {
		return Actor{}, ErrNotFound
	}
	return a, err
}

// CreateClient creates a client owned by the named human and returns its
// token (shown once).
func (s *Store) CreateClient(ctx context.Context, by By, ownerName, name string) (Client, string, error) {
	if !nameRE.MatchString(name) {
		return Client{}, "", invalid("name %q must match %s", name, nameRE)
	}
	owner, err := s.ActorByName(ctx, ownerName)
	if err != nil || owner.Kind != "human" {
		return Client{}, "", invalid("owner %q is not a human", ownerName)
	}
	tok, err := auth.NewToken(auth.KindClient)
	if err != nil {
		return Client{}, "", err
	}
	c := Client{ID: newID(), OwnerID: owner.ID, Name: name}
	err = s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO clients (id, owner_id, name, created_at) VALUES (?,?,?,?)`,
			c.ID, c.OwnerID, name, toMS(s.now()))
		if isUnique(err) {
			return fmt.Errorf("%w: client %q exists", ErrConflict, name)
		}
		if err != nil {
			return err
		}
		if err := s.insertToken(ctx, tx, auth.KindClient, c.ID, tok); err != nil {
			return err
		}
		return s.audit(ctx, tx, by, "client.create", "client", c.ID, map[string]any{"name": name, "owner": owner.ID})
	})
	return c, tok, err
}

// ClientByName returns the client with that name.
func (s *Store) ClientByName(ctx context.Context, name string) (Client, error) {
	var c Client
	var revoked sql.NullInt64
	err := s.r.QueryRowContext(ctx, `SELECT id, owner_id, name, revoked_at FROM clients WHERE name = ?`, name).
		Scan(&c.ID, &c.OwnerID, &c.Name, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	c.Revoked = revoked.Valid
	return c, err
}

// AcceptClient lets the client ask the human (spec D5).
func (s *Store) AcceptClient(ctx context.Context, by By, humanName, clientName string) error {
	h, err := s.ActorByName(ctx, humanName)
	if err != nil || h.Kind != "human" {
		return invalid("%q is not a human", humanName)
	}
	c, err := s.ClientByName(ctx, clientName)
	if err != nil {
		return invalid("no client %q", clientName)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO client_acceptance (human_id, client_id, created_at) VALUES (?,?,?)`,
			h.ID, c.ID, toMS(s.now())); err != nil {
			return err
		}
		return s.audit(ctx, tx, by, "client.accept", "client", c.ID, map[string]any{"human": h.ID})
	})
}

// IssueToken mints a token for a human or agent (by name) and returns it.
func (s *Store) IssueToken(ctx context.Context, by By, actorName string) (string, error) {
	a, err := s.ActorByName(ctx, actorName)
	if err != nil {
		return "", invalid("no actor %q", actorName)
	}
	kind := auth.KindHuman
	if a.Kind == "agent" {
		kind = auth.KindAgent
	}
	tok, err := auth.NewToken(kind)
	if err != nil {
		return "", err
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		if err := s.insertToken(ctx, tx, kind, a.ID, tok); err != nil {
			return err
		}
		return s.audit(ctx, tx, by, "token.create", a.Kind, a.ID, nil)
	})
	return tok, err
}

func (s *Store) insertToken(ctx context.Context, tx *sql.Tx, kind auth.Kind, principal, tok string) error {
	return s.insertTokenAt(ctx, tx, kind, principal, tok, s.now(), nil)
}

// insertTokenAt stores a token with the auth_time it carries and an
// optional expiry.
func (s *Store) insertTokenAt(ctx context.Context, tx *sql.Tx, kind auth.Kind, principal, tok string, authTime time.Time, expires *time.Time) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO tokens (id, principal_kind, principal_id, sha256, created_at, auth_time, expires_at) VALUES (?,?,?,?,?,?,?)`,
		newID(), string(kind), principal, auth.HashToken(tok), toMS(s.now()), toMS(authTime), nullMS(expires))
	return err
}

// Authenticate resolves a bearer token to an active principal. Every
// failure is ErrNotFound.
func (s *Store) Authenticate(ctx context.Context, token string) (Principal, error) {
	kind, hash, err := auth.ParseToken(token)
	if err != nil {
		return Principal{}, ErrNotFound
	}
	var p Principal
	var pid string
	var authTime sql.NullInt64
	err = s.r.QueryRowContext(ctx,
		`SELECT principal_id, auth_time FROM tokens WHERE sha256 = ? AND principal_kind = ? AND revoked_at IS NULL
		   AND (expires_at IS NULL OR expires_at > ?)`, hash, string(kind), toMS(s.now())).Scan(&pid, &authTime)
	if err != nil {
		return Principal{}, ErrNotFound
	}
	p.Kind, p.ID, p.AuthTime = kind, pid, ptrMS(authTime)
	switch kind {
	case auth.KindClient:
		var revoked sql.NullInt64
		if err := s.r.QueryRowContext(ctx, `SELECT name, revoked_at FROM clients WHERE id = ?`, pid).
			Scan(&p.Name, &revoked); err != nil || revoked.Valid {
			return Principal{}, ErrNotFound
		}
	case auth.KindHuman, auth.KindAgent:
		a, err := s.ActorByID(ctx, pid)
		if err != nil || (a.State != StateActive && a.State != StatePending) {
			return Principal{}, ErrNotFound
		}
		p.Name, p.State = a.Name, a.State
	case auth.KindExecutor:
		if s.executorAuth == nil {
			return Principal{}, ErrNotFound
		}
		name, state, err := s.executorAuth(ctx, pid)
		if err != nil || (state != StateActive && state != StatePending) {
			return Principal{}, ErrNotFound
		}
		p.Name, p.State = name, state
	default:
		return Principal{}, ErrNotFound
	}
	return p, nil
}
