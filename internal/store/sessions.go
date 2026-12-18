package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/auth"
)

// Limits for authentication state.
const (
	FlowTTL     = 10 * time.Minute
	CLICodeTTL  = 2 * time.Minute
	CLITokenTTL = 30 * 24 * time.Hour
)

// SignIn is the identity from a validated OIDC ID token.
type SignIn struct {
	Issuer, Subject   string
	Email             string
	EmailVerified     bool
	Name              string
	PreferredUsername string
	Claims            json.RawMessage // the ID token's claims, for requester and auto-approve matching
	AuthTime          time.Time
	// AutoApprove makes a new human active at once (--oidc-auto-approve).
	AutoApprove bool
	// Bootstrap marks the --bootstrap-admin identity: it becomes an active
	// admin if no admin exists yet.
	Bootstrap bool
}

// Session is a signed-in browser session.
type Session struct {
	HumanID   string
	Name      string
	State     string
	AuthTime  time.Time
	CSRF      string
	ExpiresAt time.Time
}

// Principal returns the session's principal.
func (s Session) Principal() Principal {
	at := s.AuthTime
	return Principal{Kind: auth.KindHuman, ID: s.HumanID, Name: s.Name, State: s.State, AuthTime: &at}
}

var nameJunk = regexp.MustCompile(`[^a-z0-9._-]+`)

// deriveName makes an actor name from OIDC claims: preferred_username, the
// email's local part, or "user", made to match nameRE.
func deriveName(si SignIn) string {
	base := si.PreferredUsername
	if base == "" {
		base, _, _ = strings.Cut(si.Email, "@")
	}
	base = nameJunk.ReplaceAllString(strings.ToLower(base), "-")
	base = strings.Trim(base, "-._")
	if base == "" || base[0] < 'a' || base[0] > 'z' {
		base = "user-" + base
	}
	if len(base) > 56 {
		base = base[:56]
	}
	return base
}

// SignInHuman finds or creates the human for an OIDC identity, refreshes
// its display claims, and returns it. A new human is pending unless
// AutoApprove or Bootstrap.
func (s *Store) SignInHuman(ctx context.Context, si SignIn) (Actor, error) {
	if si.Issuer == "" || si.Subject == "" {
		return Actor{}, invalid("identity needs issuer and subject")
	}
	var id string
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := toMS(s.now())
		claims := sql.NullString{String: string(si.Claims), Valid: len(si.Claims) > 0}
		var state string
		err := tx.QueryRowContext(ctx, `SELECT id, state FROM actors WHERE oidc_iss = ? AND oidc_sub = ?`,
			si.Issuer, si.Subject).Scan(&id, &state)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			id = newID()
			state = StatePending
			if si.AutoApprove || si.Bootstrap {
				state = StateActive
			}
			base := deriveName(si)
			name := base
			for i := 2; ; i++ {
				var n int
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM actors WHERE name = ?`, name).Scan(&n); err != nil {
					return err
				}
				if n == 0 {
					break
				}
				name = fmt.Sprintf("%s-%d", base, i)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO actors (id, kind, name, email, email_verified, state, created_at,
				oidc_iss, oidc_sub, display_name, claims, last_login_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
				id, "human", name, si.Email, si.EmailVerified, state, now, si.Issuer, si.Subject, si.Name, claims, now); err != nil {
				return err
			}
			if err := s.audit(ctx, tx, System, "actor.register", "human", id,
				map[string]any{"name": name, "state": state}); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			if _, err := tx.ExecContext(ctx, `UPDATE actors SET email = ?, email_verified = ?, display_name = ?, claims = ?,
				last_login_at = ? WHERE id = ?`, si.Email, si.EmailVerified, si.Name, claims, now, id); err != nil {
				return err
			}
		}
		if si.Bootstrap {
			var admins int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM roles WHERE role = 'admin'`).Scan(&admins); err != nil {
				return err
			}
			if admins == 0 {
				if state == StatePending {
					if _, err := tx.ExecContext(ctx, `UPDATE actors SET state = 'active', approved_by = 'system', approved_at = ?
						WHERE id = ?`, now, id); err != nil {
						return err
					}
				}
				if err := s.grantRoleTx(ctx, tx, System, id, RoleAdmin); err != nil {
					return err
				}
			}
		}
		return s.audit(ctx, tx, By{Kind: "human", ID: id}, "auth.login", "human", id,
			map[string]any{"auth_time": si.AuthTime.UTC().Format(time.RFC3339)})
	})
	if err != nil {
		return Actor{}, err
	}
	return s.ActorByID(ctx, id)
}

// CreateSession starts a session for a human, returning the cookie token.
func (s *Store) CreateSession(ctx context.Context, humanID string, authTime time.Time, ttl time.Duration) (string, Session, error) {
	tok := auth.RandomString(32)
	sess := Session{HumanID: humanID, AuthTime: authTime, CSRF: auth.RandomString(24), ExpiresAt: s.now().Add(ttl)}
	err := s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO sessions (id_hash, human_id, created_at, auth_time, expires_at, csrf)
			VALUES (?,?,?,?,?,?)`, auth.HashToken(tok), humanID, toMS(s.now()), toMS(authTime), toMS(sess.ExpiresAt), sess.CSRF)
		return err
	})
	return tok, sess, err
}

// SessionByToken returns a live session. Every failure is ErrNotFound.
func (s *Store) SessionByToken(ctx context.Context, tok string) (Session, error) {
	if tok == "" {
		return Session{}, ErrNotFound
	}
	var sess Session
	var at, exp int64
	err := s.r.QueryRowContext(ctx, `SELECT s.human_id, a.name, a.state, s.auth_time, s.csrf, s.expires_at
		FROM sessions s JOIN actors a ON a.id = s.human_id WHERE s.id_hash = ? AND s.expires_at > ?`,
		auth.HashToken(tok), toMS(s.now())).Scan(&sess.HumanID, &sess.Name, &sess.State, &at, &sess.CSRF, &exp)
	if err != nil {
		return Session{}, ErrNotFound
	}
	if sess.State != StateActive && sess.State != StatePending {
		return Session{}, ErrNotFound
	}
	sess.AuthTime, sess.ExpiresAt = fromMS(at), fromMS(exp)
	return sess, nil
}

// DeleteSession ends a session (sign-out).
func (s *Store) DeleteSession(ctx context.Context, tok string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var hid string
		if err := tx.QueryRowContext(ctx, `SELECT human_id FROM sessions WHERE id_hash = ?`, auth.HashToken(tok)).
			Scan(&hid); err != nil {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, auth.HashToken(tok)); err != nil {
			return err
		}
		return s.audit(ctx, tx, By{Kind: "human", ID: hid}, "auth.logout", "human", hid, nil)
	})
}

// Flow is an in-flight OIDC authorization request.
type Flow struct {
	Nonce, Verifier, ReturnTo string
	Payload                   json.RawMessage
}

// SaveFlow stores a flow under its state parameter.
func (s *Store) SaveFlow(ctx context.Context, state string, f Flow) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO oidc_flows (state_hash, nonce, verifier, return_to, payload, created_at)
			VALUES (?,?,?,?,?,?)`, auth.HashToken(state), f.Nonce, f.Verifier, f.ReturnTo,
			sql.NullString{String: string(f.Payload), Valid: len(f.Payload) > 0}, toMS(s.now()))
		return err
	})
}

// TakeFlow returns and deletes the flow for state (single use, FlowTTL).
func (s *Store) TakeFlow(ctx context.Context, state string) (Flow, error) {
	var f Flow
	var expired bool
	err := s.write(ctx, func(tx *sql.Tx) error {
		var payload sql.NullString
		var created int64
		err := tx.QueryRowContext(ctx, `SELECT nonce, verifier, return_to, payload, created_at FROM oidc_flows WHERE state_hash = ?`,
			auth.HashToken(state)).Scan(&f.Nonce, &f.Verifier, &f.ReturnTo, &payload, &created)
		if err != nil {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_flows WHERE state_hash = ?`, auth.HashToken(state)); err != nil {
			return err
		}
		// Commit the delete even when expired: a flow is single use.
		expired = s.now().Sub(fromMS(created)) > FlowTTL
		if payload.Valid {
			f.Payload = json.RawMessage(payload.String)
		}
		return nil
	})
	if err != nil {
		return Flow{}, err
	}
	if expired {
		return Flow{}, ErrNotFound
	}
	return f, nil
}

// CreateCLILogin issues a one-time code for `approval login`.
func (s *Store) CreateCLILogin(ctx context.Context, humanID, challenge string, authTime time.Time) (string, error) {
	if len(challenge) < 43 || len(challenge) > 128 {
		return "", invalid("bad PKCE challenge")
	}
	code := auth.RandomString(24)
	err := s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO cli_logins (code_hash, human_id, challenge, auth_time, expires_at)
			VALUES (?,?,?,?,?)`, auth.HashToken(code), humanID, challenge, toMS(authTime), toMS(s.now().Add(CLICodeTTL)))
		return err
	})
	return code, err
}

// ExchangeCLILogin redeems a code with its PKCE verifier for an aph_ token
// that carries the sign-in's auth_time and expires in CLITokenTTL.
func (s *Store) ExchangeCLILogin(ctx context.Context, code, verifier string) (string, error) {
	tok, err := auth.NewToken(auth.KindHuman)
	if err != nil {
		return "", err
	}
	var burned bool
	err = s.write(ctx, func(tx *sql.Tx) error {
		var hid, challenge string
		var at, exp int64
		err := tx.QueryRowContext(ctx, `SELECT human_id, challenge, auth_time, expires_at FROM cli_logins WHERE code_hash = ?`,
			auth.HashToken(code)).Scan(&hid, &challenge, &at, &exp)
		if err != nil {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM cli_logins WHERE code_hash = ?`, auth.HashToken(code)); err != nil {
			return err
		}
		// A wrong verifier burns the code too: commit the delete.
		if exp <= toMS(s.now()) || !auth.Equal(auth.S256(verifier), challenge) {
			burned = true
			return nil
		}
		expires := s.now().Add(CLITokenTTL)
		if err := s.insertTokenAt(ctx, tx, auth.KindHuman, hid, tok, fromMS(at), &expires); err != nil {
			return err
		}
		return s.audit(ctx, tx, By{Kind: "human", ID: hid}, "token.create", "human", hid, map[string]any{"purpose": "cli"})
	})
	if err != nil {
		return "", err
	}
	if burned {
		return "", ErrNotFound
	}
	return tok, nil
}

// PurgeAuth deletes expired sessions, flows and CLI codes.
func (s *Store) PurgeAuth(ctx context.Context) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		now := toMS(s.now())
		for _, q := range []struct {
			sql string
			arg int64
		}{
			{`DELETE FROM sessions WHERE expires_at <= ?`, now},
			{`DELETE FROM oidc_flows WHERE created_at <= ?`, now - FlowTTL.Milliseconds()},
			{`DELETE FROM cli_logins WHERE expires_at <= ?`, now},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.arg); err != nil {
				return err
			}
		}
		return nil
	})
}
