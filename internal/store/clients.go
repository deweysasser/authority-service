package store

import (
	"context"
	"database/sql"
	"time"
)

// MaxClientsPerOwner bounds the clients one human may own.
const MaxClientsPerOwner = 50

// ClientInfo is a client as its owner or an accepting human sees it.
type ClientInfo struct {
	Client
	Owner     Ref       `json:"owner"`
	CreatedAt time.Time `json:"created_at"`
	Allow     []string  `json:"callback_allow,omitempty"`
	Accepted  bool      `json:"accepted"` // by the viewer
}

func (s *Store) clientInfos(ctx context.Context, q string, viewer string, args ...any) ([]ClientInfo, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT c.id, c.owner_id, c.name, c.revoked_at IS NOT NULL, o.name, c.created_at,
		EXISTS (SELECT 1 FROM client_acceptance a WHERE a.client_id = c.id AND a.human_id = ?)
		FROM clients c JOIN actors o ON o.id = c.owner_id `+q, append([]any{viewer}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientInfo
	for rows.Next() {
		var ci ClientInfo
		var created int64
		if err := rows.Scan(&ci.ID, &ci.OwnerID, &ci.Name, &ci.Revoked, &ci.Owner.Name, &created, &ci.Accepted); err != nil {
			return nil, err
		}
		ci.Owner.ID, ci.CreatedAt = ci.OwnerID, fromMS(created)
		out = append(out, ci)
	}
	return out, rows.Err()
}

// ClientsOwnedBy lists a human's clients with their callback allowlists.
func (s *Store) ClientsOwnedBy(ctx context.Context, humanID string) ([]ClientInfo, error) {
	cs, err := s.clientInfos(ctx, `WHERE c.owner_id = ? ORDER BY c.name`, humanID, humanID)
	if err != nil {
		return nil, err
	}
	for i := range cs {
		cs[i].Allow, _, _ = s.clientCallbacks(ctx, s.r, cs[i].ID)
	}
	return cs, nil
}

// AcceptedClients lists the clients a human accepts requests from.
func (s *Store) AcceptedClients(ctx context.Context, humanID string) ([]ClientInfo, error) {
	return s.clientInfos(ctx, `WHERE EXISTS (SELECT 1 FROM client_acceptance a WHERE a.client_id = c.id AND a.human_id = ?)
		ORDER BY c.name`, humanID, humanID)
}

// CreateOwnClient creates a client owned by the human p (web UI).
func (s *Store) CreateOwnClient(ctx context.Context, p Principal, name string) (Client, string, error) {
	var n int
	if err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM clients WHERE owner_id = ?`, p.ID).Scan(&n); err != nil {
		return Client{}, "", err
	}
	if n >= MaxClientsPerOwner {
		return Client{}, "", invalid("at most %d clients", MaxClientsPerOwner)
	}
	return s.CreateClient(ctx, p.By(), p.Name, name)
}

// AcceptClientAs makes p accept requests from a client.
func (s *Store) AcceptClientAs(ctx context.Context, p Principal, clientName string) error {
	return s.AcceptClient(ctx, p.By(), p.Name, clientName)
}

// UnacceptClient stops p accepting a client's requests. Pending seats are
// not changed; new requests can't name p.
func (s *Store) UnacceptClient(ctx context.Context, p Principal, clientName string) error {
	c, err := s.ClientByName(ctx, clientName)
	if err != nil {
		return ErrNotFound
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM client_acceptance WHERE human_id = ? AND client_id = ?`, p.ID, c.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return s.audit(ctx, tx, p.By(), "client.unaccept", "client", c.ID, map[string]any{"human": p.ID})
	})
}

// RevokeClient revokes a client and its tokens (owner only).
func (s *Store) RevokeClient(ctx context.Context, p Principal, clientName string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var id, owner string
		if err := tx.QueryRowContext(ctx, `SELECT id, owner_id FROM clients WHERE name = ? AND revoked_at IS NULL`, clientName).
			Scan(&id, &owner); err != nil || owner != p.ID {
			return ErrNotFound
		}
		now := toMS(s.now())
		if _, err := tx.ExecContext(ctx, `UPDATE clients SET revoked_at = ? WHERE id = ?`, now, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tokens SET revoked_at = ? WHERE principal_kind = 'client' AND principal_id = ?
			AND revoked_at IS NULL`, now, id); err != nil {
			return err
		}
		return s.audit(ctx, tx, p.By(), "client.revoke", "client", id, nil)
	})
}
