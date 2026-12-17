package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/deweysasser/authority-service/internal/auth"
)

// MaxCallbackPrefixes bounds a client's callback allowlist.
const MaxCallbackPrefixes = 20

// ErrCallbackNotAllowed means a callback URL isn't on the client's
// owner-maintained allowlist (spec §5.4).
var ErrCallbackNotAllowed = errors.New("callback URL is not on the client's allowlist")

// CallbackMatches reports whether raw is under one of the allowed
// prefixes: same host and port (case-insensitive host), https, and a path
// under the prefix's path at a segment boundary.
func CallbackMatches(allow []string, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || hasDotSegment(u.Path) {
		return false
	}
	for _, a := range allow {
		p, err := url.Parse(a)
		if err != nil || p.Scheme != "https" {
			continue
		}
		if !strings.EqualFold(p.Host, u.Host) {
			continue
		}
		pp := p.EscapedPath()
		up := u.EscapedPath()
		if pp == "" || pp == "/" || up == pp || strings.HasPrefix(up, strings.TrimSuffix(pp, "/")+"/") {
			return true
		}
	}
	return false
}

// hasDotSegment reports a "." or ".." path segment (u.Path is decoded, so
// %2e%2e counts): a receiver may resolve it outside the allowed prefix.
func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func validPrefix(a string) error {
	p, err := url.Parse(a)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.RawQuery != "" || p.Fragment != "" ||
		len(a) > MaxCallbackLen {
		return invalid("callback prefixes must be https URLs without credentials, query or fragment: %q", a)
	}
	return nil
}

func (s *Store) clientCallbacks(ctx context.Context, q querier, clientID string) ([]string, []byte, error) {
	var allowJSON string
	var sealed []byte
	if err := q.QueryRowContext(ctx, `SELECT callback_allow, callback_secret_enc FROM clients WHERE id = ?`, clientID).
		Scan(&allowJSON, &sealed); err != nil {
		return nil, nil, err
	}
	var allow []string
	_ = json.Unmarshal([]byte(allowJSON), &allow)
	return allow, sealed, nil
}

func (s *Store) callbackAllowed(ctx context.Context, q querier, clientID, raw string) error {
	allow, sealed, err := s.clientCallbacks(ctx, q, clientID)
	if err != nil {
		return err
	}
	if len(sealed) == 0 || !CallbackMatches(allow, raw) {
		return ErrCallbackNotAllowed
	}
	return nil
}

// CallbackConfig is a client's callback settings as its owner sees them.
type CallbackConfig struct {
	Allow []string `json:"allow"`
	// Secret is set only when it was just created or rotated.
	Secret string `json:"secret,omitempty"`
}

// SetCallbacks replaces a client's callback allowlist, creating its HMAC
// secret on first use or when rotate is set (shown once). Only the
// client's owner may do it.
func (s *Store) SetCallbacks(ctx context.Context, p Principal, clientName string, allow []string, rotate bool) (CallbackConfig, error) {
	if len(allow) > MaxCallbackPrefixes {
		return CallbackConfig{}, invalid("at most %d callback prefixes", MaxCallbackPrefixes)
	}
	for _, a := range allow {
		if err := validPrefix(a); err != nil {
			return CallbackConfig{}, err
		}
	}
	if allow == nil {
		allow = []string{}
	}
	var out CallbackConfig
	err := s.write(ctx, func(tx *sql.Tx) error {
		var id, owner string
		if err := tx.QueryRowContext(ctx, `SELECT id, owner_id FROM clients WHERE name = ? AND revoked_at IS NULL`, clientName).
			Scan(&id, &owner); err != nil || (owner != p.ID && p.Kind != "admin-cli") {
			return ErrNotFound
		}
		_, sealed, err := s.clientCallbacks(ctx, tx, id)
		if err != nil {
			return err
		}
		if len(sealed) == 0 || rotate {
			out.Secret = "cbsec_" + auth.RandomString(32)
			if sealed, err = s.sealer.Seal(PurposeCallback+":"+id, []byte(out.Secret)); err != nil {
				return err
			}
		}
		b, _ := json.Marshal(allow)
		if _, err := tx.ExecContext(ctx, `UPDATE clients SET callback_allow = ?, callback_secret_enc = ? WHERE id = ?`,
			string(b), sealed, id); err != nil {
			return err
		}
		out.Allow = allow
		return s.audit(ctx, tx, p.By(), "client.update_callbacks", "client", id,
			map[string]any{"prefixes": len(allow), "rotated": out.Secret != ""})
	})
	return out, err
}

// Callbacks returns a client's allowlist (owner only).
func (s *Store) Callbacks(ctx context.Context, p Principal, clientName string) (CallbackConfig, error) {
	var id, owner string
	if err := s.r.QueryRowContext(ctx, `SELECT id, owner_id FROM clients WHERE name = ?`, clientName).Scan(&id, &owner); err != nil ||
		(owner != p.ID && p.Kind != "admin-cli") {
		return CallbackConfig{}, ErrNotFound
	}
	allow, _, err := s.clientCallbacks(ctx, s.r, id)
	return CallbackConfig{Allow: allow}, err
}

// CallbackTarget is what the dispatcher needs to deliver a callback.
type CallbackTarget struct {
	URL    string
	Secret string
}

// CallbackFor resolves a request's callback, re-checking the allowlist (it
// may have changed since the request was made).
func (s *Store) CallbackFor(ctx context.Context, requestID string) (CallbackTarget, error) {
	var raw, clientID string
	if err := s.r.QueryRowContext(ctx, `SELECT COALESCE(callback, ''), client_id FROM requests WHERE id = ?`, requestID).
		Scan(&raw, &clientID); err != nil {
		return CallbackTarget{}, err
	}
	if raw == "" {
		return CallbackTarget{}, ErrNotFound
	}
	allow, sealed, err := s.clientCallbacks(ctx, s.r, clientID)
	if err != nil {
		return CallbackTarget{}, err
	}
	if len(sealed) == 0 || !CallbackMatches(allow, raw) {
		return CallbackTarget{}, ErrCallbackNotAllowed
	}
	sec, err := s.sealer.Open(PurposeCallback+":"+clientID, sealed)
	if err != nil {
		return CallbackTarget{}, err
	}
	return CallbackTarget{URL: raw, Secret: string(sec)}, nil
}
