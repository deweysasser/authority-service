// Package store owns all SQLite access (spec §4.7).
//
// A Store holds two pools on one database file: a single-connection writer
// whose transactions begin IMMEDIATE, and a read-only pool. Every write goes
// through the writer, so writes are serialized: votes on one request can't
// interleave, and every change commits together with its audit row.
//
// Timestamps are stored as Unix milliseconds UTC. The clock is injected
// through Config so tests are deterministic.
package store

import (
	"github.com/deweysasser/authority-service/internal/seal"

	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite" // database/sql driver "sqlite"
)

// Errors returned by Store methods. Callers test with errors.Is.
var (
	// ErrNotFound means the row does not exist or is not visible to the
	// caller. The two are deliberately indistinguishable (spec §5.4).
	ErrNotFound = errors.New("not found")
	// ErrInvalid means an argument failed validation.
	ErrInvalid = errors.New("invalid")
	// ErrConflict means a uniqueness or state conflict (duplicate name).
	ErrConflict = errors.New("conflict")
	// ErrVoteConflict means expected_vote_rev did not match the seat's
	// current vote.
	ErrVoteConflict = errors.New("vote conflict")
	// ErrClosed means the request no longer accepts the change.
	ErrClosed = errors.New("closed")
	// ErrNotAccepted means a target human hasn't accepted the client, or
	// doesn't exist (indistinguishable on purpose).
	ErrNotAccepted = errors.New("client not accepted")
	// ErrForbidden means the caller may see the request but not do this.
	ErrForbidden = errors.New("forbidden")
)

func invalid(f string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(f, args...))
}

// Config configures a Store.
type Config struct {
	Path string           // SQLite database file. Required.
	Now  func() time.Time // Clock. Defaults to time.Now.
}

// Store is the SQLite-backed state of the server. Safe for concurrent use.
type Store struct {
	w, r *sql.DB
	now  func() time.Time

	sealer      *seal.Sealer
	hooks       []TxHook
	grantPolicy GrantPolicy
	listeners   []func([]Event)

	statsProviders []StatsProvider

	evMu   sync.Mutex
	events map[*sql.Tx][]Event
	// pending holds events emitted by hooks while a tx's emit is running.
	pending map[*sql.Tx][]Event
}

const dbFileMode = 0o600

// Open opens (creating if needed) the database and applies migrations.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	if cfg.Path == "" {
		return nil, invalid("empty database path")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	// SQLite creates -wal and -shm with the database's mode, so creating it
	// private keeps all three private: they hold token hashes.
	if f, err := os.OpenFile(cfg.Path, os.O_RDWR|os.O_CREATE|os.O_EXCL, dbFileMode); err == nil {
		_ = f.Close()
	} else if !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("create database: %w", err)
	}

	common := "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	w, err := sql.Open("sqlite", "file:"+cfg.Path+"?"+common+"&_pragma=journal_mode(WAL)&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("open writer: %w", err)
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	s := &Store{w: w, now: cfg.Now, events: map[*sql.Tx][]Event{}, pending: map[*sql.Tx][]Event{}}
	s.hooks = append(s.hooks, s.planGrants, s.planNotifications)
	s.statsProviders = append(s.statsProviders, s.grantGauges)
	if err := s.migrate(ctx); err != nil {
		_ = w.Close()
		return nil, err
	}
	r, err := sql.Open("sqlite", "file:"+cfg.Path+"?"+common+"&_pragma=query_only(1)")
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("open reader: %w", err)
	}
	r.SetMaxOpenConns(8)
	s.r = r
	return s, nil
}

// Close closes both pools.
func (s *Store) Close() error { return errors.Join(s.r.Close(), s.w.Close()) }

// Now is the store's clock.
func (s *Store) Now() time.Time { return s.now() }

// write runs fn in one IMMEDIATE transaction on the writer.
func (s *Store) write(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	err = fn(tx)
	s.evMu.Lock()
	evs := s.events[tx]
	delete(s.events, tx)
	s.evMu.Unlock()
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	if len(evs) > 0 {
		for _, l := range s.listeners {
			l(evs)
		}
	}
	return nil
}

// querier is *sql.DB or *sql.Tx.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func newID() string { return uuid.Must(uuid.NewV7()).String() }

func toMS(t time.Time) int64 { return t.UnixMilli() }

func fromMS(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

func nullMS(t *time.Time) sql.NullInt64 {
	if t == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: toMS(*t), Valid: true}
}

func ptrMS(n sql.NullInt64) *time.Time {
	if !n.Valid {
		return nil
	}
	t := fromMS(n.Int64)
	return &t
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

//go:embed migrations/*.sql
var migrationFS embed.FS

// migrate applies every migration newer than PRAGMA user_version, each in
// its own transaction with the version bump.
func (s *Store) migrate(ctx context.Context) error {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	type mig struct {
		v    int
		name string
	}
	var ms []mig
	for _, e := range entries {
		prefix, _, _ := strings.Cut(e.Name(), "_")
		v, err := strconv.Atoi(prefix)
		if err != nil {
			return fmt.Errorf("migration %q: %w", e.Name(), err)
		}
		ms = append(ms, mig{v, e.Name()})
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].v < ms[j].v })
	for i, m := range ms {
		if m.v != i+1 {
			return fmt.Errorf("migration %q: expected version %d", m.name, i+1)
		}
		body, err := migrationFS.ReadFile("migrations/" + m.name)
		if err != nil {
			return err
		}
		err = s.write(ctx, func(tx *sql.Tx) error {
			var cur int
			if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&cur); err != nil {
				return err
			}
			if cur >= m.v {
				return nil
			}
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return fmt.Errorf("migration %s: %w", m.name, err)
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", m.v))
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// By identifies who made a change, for the audit log.
type By struct {
	Kind string // human, agent, client, system, admin-cli
	ID   string
}

// System and AdminCLI are the actors for server-initiated and offline changes.
var (
	System   = By{Kind: "system", ID: "system"}
	AdminCLI = By{Kind: "admin-cli", ID: "admin-cli"}
)

// audit records one entry in the caller's transaction. detail must never
// contain secrets or requester content (notes, justification, scope values).
func (s *Store) audit(ctx context.Context, tx *sql.Tx, by By, action, targetKind, targetID string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO audit (at, actor_kind, actor_id, action, target_kind, target_id, detail) VALUES (?,?,?,?,?,?,?)`,
		toMS(s.now()), by.Kind, by.ID, action, targetKind, targetID, string(b))
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

// AuditEntry is one audit row.
type AuditEntry struct {
	ID         int64          `json:"id"`
	At         time.Time      `json:"at"`
	ActorKind  string         `json:"actor_kind"`
	ActorID    string         `json:"actor_id"`
	Action     string         `json:"action"`
	TargetKind string         `json:"target_kind"`
	TargetID   string         `json:"target_id"`
	Detail     map[string]any `json:"detail"`
}

// Audit returns audit entries whose action starts with prefix, oldest first.
func (s *Store) Audit(ctx context.Context, prefix string) ([]AuditEntry, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT at, actor_kind, actor_id, action, target_kind, target_id, detail FROM audit
		 WHERE action LIKE ? ESCAPE '\' ORDER BY id`, strings.ReplaceAll(prefix, "%", `\%`)+"%")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at int64
		var detail string
		if err := rows.Scan(&at, &e.ActorKind, &e.ActorID, &e.Action, &e.TargetKind, &e.TargetID, &detail); err != nil {
			return nil, err
		}
		e.At = fromMS(at)
		if err := json.Unmarshal([]byte(detail), &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditPage returns up to limit audit entries with id below before (0 =
// newest), newest first, optionally filtered by action prefix and target.
// The returned cursor is the last entry's id (0 when there are no more).
func (s *Store) AuditPage(ctx context.Context, prefix, targetID string, before int64, limit int) ([]AuditEntry, int64, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, at, actor_kind, actor_id, action, target_kind, target_id, detail FROM audit
		WHERE action LIKE ? ESCAPE '\'`
	args := []any{strings.ReplaceAll(prefix, "%", `\%`) + "%"}
	if targetID != "" {
		q += ` AND target_id = ?`
		args = append(args, targetID)
	}
	if before > 0 {
		q += ` AND id < ?`
		args = append(args, before)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []AuditEntry
	var last int64
	for rows.Next() {
		var e AuditEntry
		var at int64
		var detail string
		if err := rows.Scan(&e.ID, &at, &e.ActorKind, &e.ActorID, &e.Action, &e.TargetKind, &e.TargetID, &detail); err != nil {
			return nil, 0, err
		}
		e.At = fromMS(at)
		if err := json.Unmarshal([]byte(detail), &e.Detail); err != nil {
			return nil, 0, err
		}
		last = e.ID
		out = append(out, e)
	}
	if len(out) < limit {
		last = 0
	}
	return out, last, rows.Err()
}

// Ping checks the database is writable.
func (s *Store) Ping(ctx context.Context) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `PRAGMA user_version`)
		return err
	})
}

// closeRows closes rows and reports an error that ended iteration early,
// so a partial result is never taken for the whole.
func closeRows(rows *sql.Rows) error {
	err := rows.Err()
	_ = rows.Close()
	return err
}
