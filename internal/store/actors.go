package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/deweysasser/authority-service/internal/auth"
)

// Roles (spec §5.3).
const (
	RoleAdmin      = "admin"
	RoleActorAdmin = "actor_admin"
	RoleViewAll    = "view_all"
)

// Roles lists the valid role names.
var Roles = []string{RoleAdmin, RoleActorAdmin, RoleViewAll}

// MaxPendingAgents caps self-registered agents awaiting approval.
const MaxPendingAgents = 100

// ActorDetail is an actor with its administrative fields.
type ActorDetail struct {
	Actor
	Description string     `json:"description,omitempty"`
	Operator    *Ref       `json:"operator,omitempty"`
	Roles       []string   `json:"roles,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	ApprovedAt  *time.Time `json:"approved_at,omitempty"`
}

// RegisterAgent creates a pending agent and its token (spec §5.2). The
// token reaches only GET /me until an admin approves the agent.
func (s *Store) RegisterAgent(ctx context.Context, name, description, operatorName string) (Actor, string, error) {
	if !nameRE.MatchString(name) {
		return Actor{}, "", invalid("name %q must match %s", name, nameRE)
	}
	if len(description) > MaxNoteLen {
		return Actor{}, "", invalid("description too long")
	}
	tok, err := auth.NewToken(auth.KindAgent)
	if err != nil {
		return Actor{}, "", err
	}
	a := Actor{ID: newID(), Kind: "agent", Name: name, State: StatePending}
	err = s.write(ctx, func(tx *sql.Tx) error {
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM actors WHERE kind = 'agent' AND state = 'pending'`).
			Scan(&pending); err != nil {
			return err
		}
		if pending >= MaxPendingAgents {
			return fmt.Errorf("%w: too many agents await approval", ErrConflict)
		}
		var op string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM actors WHERE name = ? AND kind = 'human' AND state = 'active'`,
			operatorName).Scan(&op); err != nil {
			return invalid("operator %q is not an active human", operatorName)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO actors (id, kind, name, state, operator_id, description, created_at)
			VALUES (?,?,?,?,?,?,?)`, a.ID, "agent", name, StatePending, op, description, toMS(s.now()))
		if isUnique(err) {
			return fmt.Errorf("%w: name %q is taken", ErrConflict, name)
		}
		if err != nil {
			return err
		}
		if err := s.insertToken(ctx, tx, auth.KindAgent, a.ID, tok); err != nil {
			return err
		}
		return s.audit(ctx, tx, By{Kind: "agent", ID: a.ID}, "actor.register", "agent", a.ID,
			map[string]any{"name": name, "operator": op})
	})
	return a, tok, err
}

// SetActorState applies an admin lifecycle verb: approve, reject, suspend
// or resume (spec §5.2). Suspending or rejecting re-routes the actor's
// pending seats; resuming routes them back.
func (s *Store) SetActorState(ctx context.Context, by By, id, verb string) (Actor, error) {
	err := s.write(ctx, func(tx *sql.Tx) error {
		var state string
		if err := tx.QueryRowContext(ctx, `SELECT state FROM actors WHERE id = ?`, id).Scan(&state); err != nil {
			return ErrNotFound
		}
		var to string
		switch {
		case verb == "approve" && state == StatePending:
			to = StateActive
		case verb == "reject" && state == StatePending:
			to = StateRejected
		case verb == "suspend" && state == StateActive:
			to = StateSuspended
		case verb == "resume" && state == StateSuspended:
			to = StateActive
		default:
			return fmt.Errorf("%w: cannot %s an actor that is %s", ErrConflict, verb, state)
		}
		q := `UPDATE actors SET state = ? WHERE id = ?`
		args := []any{to, id}
		if verb == "approve" {
			q = `UPDATE actors SET state = ?, approved_by = ?, approved_at = ? WHERE id = ?`
			args = []any{to, by.ID, toMS(s.now()), id}
		}
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return err
		}
		if err := s.rerouteActor(ctx, tx, id); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, by, "actor."+verb, "actor", id, map[string]any{"from": state, "to": to}); err != nil {
			return err
		}
		return s.emit(ctx, tx, Event{Kind: EvActorChange, Actor: id, Status: to, PrevStatus: state})
	})
	if err != nil {
		return Actor{}, err
	}
	return s.ActorByID(ctx, id)
}

// ListActors lists actors, optionally in one state, by name. Pass the last
// name as after to page.
func (s *Store) ListActors(ctx context.Context, state, after string, limit int) ([]ActorDetail, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT a.id, a.kind, a.name, a.email, a.state, a.description, a.operator_id, o.name, a.created_at, a.approved_at
		FROM actors a LEFT JOIN actors o ON o.id = a.operator_id WHERE a.name > ?`
	args := []any{after}
	if state != "" {
		q += ` AND a.state = ?`
		args = append(args, state)
	}
	q += ` ORDER BY a.name LIMIT ?`
	args = append(args, limit)
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ActorDetail
	for rows.Next() {
		var d ActorDetail
		var opID, opName sql.NullString
		var created int64
		var approved sql.NullInt64
		if err := rows.Scan(&d.ID, &d.Kind, &d.Name, &d.Email, &d.State, &d.Description, &opID, &opName,
			&created, &approved); err != nil {
			return nil, err
		}
		if opID.Valid {
			d.Operator = &Ref{ID: opID.String, Name: opName.String, Kind: "human"}
		}
		d.CreatedAt, d.ApprovedAt = fromMS(created), ptrMS(approved)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Roles, err = s.RolesOf(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GrantRole gives an actor a role.
func (s *Store) GrantRole(ctx context.Context, by By, actorID, role string) error {
	if !slices.Contains(Roles, role) {
		return invalid("role must be one of %v", Roles)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		return s.grantRoleTx(ctx, tx, by, actorID, role)
	})
}

func (s *Store) grantRoleTx(ctx context.Context, tx *sql.Tx, by By, actorID, role string) error {
	var kind string
	if err := tx.QueryRowContext(ctx, `SELECT kind FROM actors WHERE id = ?`, actorID).Scan(&kind); err != nil {
		return ErrNotFound
	}
	if kind != "human" {
		return invalid("only humans hold roles")
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO roles (actor_id, role, created_at) VALUES (?,?,?)`,
		actorID, role, toMS(s.now())); err != nil {
		return err
	}
	return s.audit(ctx, tx, by, "role.grant", "actor", actorID, map[string]any{"role": role})
}

// RevokeRole removes a role.
func (s *Store) RevokeRole(ctx context.Context, by By, actorID, role string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM roles WHERE actor_id = ? AND role = ?`, actorID, role); err != nil {
			return err
		}
		return s.audit(ctx, tx, by, "role.revoke", "actor", actorID, map[string]any{"role": role})
	})
}

// RolesOf lists an actor's roles.
func (s *Store) RolesOf(ctx context.Context, actorID string) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT role FROM roles WHERE actor_id = ? ORDER BY role`, actorID)
	if err != nil {
		return nil, err
	}
	return scanIDs(rows)
}

// HasRole reports whether the actor holds role (admin implies every role).
func (s *Store) HasRole(ctx context.Context, actorID, role string) bool {
	var n int
	_ = s.r.QueryRowContext(ctx, `SELECT count(*) FROM roles WHERE actor_id = ? AND (role = ? OR role = 'admin')`,
		actorID, role).Scan(&n)
	return n > 0
}

// PruneActors deletes pending actors older than ttl that never got
// approved, with their tokens.
func (s *Store) PruneActors(ctx context.Context, ttl time.Duration) (int, error) {
	n := 0
	err := s.write(ctx, func(tx *sql.Tx) error {
		cutoff := toMS(s.now().Add(-ttl))
		rows, err := tx.QueryContext(ctx, `SELECT id FROM actors WHERE state = 'pending' AND created_at < ?
			AND NOT EXISTS (SELECT 1 FROM seats WHERE owner_id = actors.id OR assignee_id = actors.id)
			AND NOT EXISTS (SELECT 1 FROM clients WHERE owner_id = actors.id)`, cutoff)
		if err != nil {
			return err
		}
		ids, err := scanIDs(rows)
		if err != nil {
			return err
		}
		for _, id := range ids {
			for _, q := range []string{`DELETE FROM tokens WHERE principal_id = ?`, `DELETE FROM sessions WHERE human_id = ?`,
				`DELETE FROM actors WHERE id = ?`} {
				if _, err := tx.ExecContext(ctx, q, id); err != nil {
					return err
				}
			}
			if err := s.audit(ctx, tx, System, "actor.prune", "actor", id, nil); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}
