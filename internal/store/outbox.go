package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// OutboxItem is a claimed notification or callback.
type OutboxItem struct {
	ID        int64
	EventID   string
	Event     string
	Target    string // channel, callback, verify
	RequestID string
	ActorID   string
	Priority  string
	Urgent    bool
	Body      json.RawMessage
	Attempts  int
	CreatedAt time.Time
	// Channel targets:
	Channel *ChannelTarget
}

// ChannelTarget is a channel with what sending needs.
type ChannelTarget struct {
	Channel
	ActorID string
	Secret  string // webhooks
}

// OutboxLease is how long a claimed row stays invisible to other claims.
const OutboxLease = 2 * time.Minute

// ClaimOutbox returns up to limit due rows, leasing them.
func (s *Store) ClaimOutbox(ctx context.Context, limit int) ([]OutboxItem, error) {
	var out []OutboxItem
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := s.now()
		rows, err := tx.QueryContext(ctx, `SELECT o.id, o.event_id, o.event, o.target, COALESCE(o.request_id, ''),
			COALESCE(o.actor_id, ''), o.priority, o.urgent, o.body, o.attempts, o.created_at, COALESCE(o.channel_id, '')
			FROM outbox o WHERE o.done_at IS NULL AND o.failed_at IS NULL AND o.next_at <= ? ORDER BY o.next_at LIMIT ?`,
			toMS(now), limit)
		if err != nil {
			return err
		}
		var chanIDs []string
		for rows.Next() {
			var it OutboxItem
			var body string
			var created int64
			var ch string
			if err := rows.Scan(&it.ID, &it.EventID, &it.Event, &it.Target, &it.RequestID, &it.ActorID, &it.Priority,
				&it.Urgent, &body, &it.Attempts, &created, &ch); err != nil {
				rows.Close()
				return err
			}
			it.Body, it.CreatedAt = json.RawMessage(body), fromMS(created)
			out = append(out, it)
			chanIDs = append(chanIDs, ch)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		kept := out[:0]
		for i := range out {
			if _, err := tx.ExecContext(ctx, `UPDATE outbox SET next_at = ? WHERE id = ?`, toMS(now.Add(OutboxLease)), out[i].ID); err != nil {
				return err
			}
			if chanIDs[i] != "" {
				ct, err := s.channelTarget(ctx, tx, chanIDs[i])
				if errors.Is(err, errUnseal) {
					// One channel's unreadable secret (a rotated key, say)
					// fails that row, not the whole batch.
					if _, err := tx.ExecContext(ctx, `UPDATE outbox SET failed_at = ?, last_error = ? WHERE id = ?`,
						toMS(now), "channel secret unreadable", out[i].ID); err != nil {
						return err
					}
					continue
				}
				if err != nil {
					return err
				}
				out[i].Channel = ct
			}
			kept = append(kept, out[i])
		}
		out = kept
		return nil
	})
	return out, err
}

func (s *Store) channelTarget(ctx context.Context, tx *sql.Tx, id string) (*ChannelTarget, error) {
	var actor string
	var sealed []byte
	if err := tx.QueryRowContext(ctx, `SELECT actor_id, secret_enc FROM channels WHERE id = ?`, id).Scan(&actor, &sealed); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	c, err := s.channel(ctx, tx, actor, id)
	if err != nil {
		return nil, err
	}
	ct := &ChannelTarget{Channel: c, ActorID: actor}
	if len(sealed) > 0 {
		sec, err := s.sealer.Open(PurposeWebhook+":"+id, sealed)
		if err != nil {
			return nil, fmt.Errorf("webhook secret: %w: %w", errUnseal, err)
		}
		ct.Secret = string(sec)
	}
	return ct, nil
}

// errUnseal: a stored secret can't be opened with the current key.
var errUnseal = errors.New("secret unreadable")

// CompleteOutbox marks a row delivered.
func (s *Store) CompleteOutbox(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE outbox SET done_at = ?, attempts = attempts + 1, last_error = NULL WHERE id = ?`,
			toMS(s.now()), id)
		return err
	})
}

// RetryOutbox records a failed attempt and when to try again.
func (s *Store) RetryOutbox(ctx context.Context, id int64, cause string, at time.Time) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE outbox SET attempts = attempts + 1, next_at = ?, last_error = ? WHERE id = ?`,
			toMS(at), truncate(cause, 500), id)
		return err
	})
}

// DeferOutbox postpones a row without counting an attempt (quiet hours).
func (s *Store) DeferOutbox(ctx context.Context, id int64, at time.Time) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE outbox SET next_at = ? WHERE id = ?`, toMS(at), id)
		return err
	})
}

// FailOutbox gives up on a row.
func (s *Store) FailOutbox(ctx context.Context, id int64, cause string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE outbox SET attempts = attempts + 1, failed_at = ?, last_error = ? WHERE id = ?`,
			toMS(s.now()), truncate(cause, 500), id)
		return err
	})
}

// PruneOutbox deletes finished rows older than age.
func (s *Store) PruneOutbox(ctx context.Context, age time.Duration) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		cut := toMS(s.now().Add(-age))
		_, err := tx.ExecContext(ctx, `DELETE FROM outbox WHERE (done_at IS NOT NULL AND done_at < ?) OR (failed_at IS NOT NULL AND failed_at < ?)`, cut, cut)
		return err
	})
}

// OutboxStat is the outbox's health: rows waiting, rows given up on, and
// how long the most overdue waiting row has been due (0 if none). Overdue
// counts from when a row became due, not when it was written, so rows in
// backoff or deferred to after quiet hours don't look stuck.
type OutboxStat struct {
	Pending, Failed int
	Overdue         time.Duration
}

// OutboxStats reads the outbox's health (metrics, /readyz).
func (s *Store) OutboxStats(ctx context.Context) (OutboxStat, error) {
	return outboxStats(ctx, s.r, s.now())
}

// OutboxStatsQ is OutboxStats on a given querier (the stats snapshot).
func OutboxStatsQ(ctx context.Context, q Querier, now time.Time) (OutboxStat, error) {
	return outboxStats(ctx, q, now)
}

func outboxStats(ctx context.Context, q Querier, now time.Time) (OutboxStat, error) {
	var st OutboxStat
	var due sql.NullInt64
	n := toMS(now)
	err := q.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN done_at IS NULL AND failed_at IS NULL THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN failed_at IS NOT NULL THEN 1 ELSE 0 END), 0),
		min(CASE WHEN done_at IS NULL AND failed_at IS NULL AND next_at <= ? THEN next_at END)
		FROM outbox`, n).Scan(&st.Pending, &st.Failed, &due)
	if due.Valid {
		st.Overdue = time.Duration(n-due.Int64) * time.Millisecond
	}
	return st, err
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Reminder timing (spec §7.1).
const (
	RemindAfter  = time.Hour
	RemindEvery  = 24 * time.Hour
	RemindBefore = 15 * time.Minute // before expires_at, and lapsing before valid_until
)

// RunReminders emits reminder and lapsing events that are due. Each fires
// once per (request, seat, kind).
func (s *Store) RunReminders(ctx context.Context) (int, error) {
	n := 0
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := s.now()
		type due struct {
			req     string
			seat    int
			actor   string
			kind    string
			note    string
			lapsing bool
		}
		var list []due
		// Seats without a vote, and those whose approval had an "until" that
		// passed before enough others approved.
		rows, err := tx.QueryContext(ctx, `SELECT r.id, r.created_at, r.expires_at, s.seat_no, s.assignee_id,
			    v.vote_rev, v.at, v.until
			FROM requests r JOIN seats s ON s.request_id = r.id
			LEFT JOIN votes v ON v.request_id = r.id AND v.seat_no = s.seat_no
			  AND v.vote_rev = (SELECT max(w.vote_rev) FROM votes w WHERE w.request_id = r.id AND w.seat_no = s.seat_no)
			WHERE r.state = 'pending' AND (v.vote_rev IS NULL OR v.until <= ?)`, toMS(now))
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, actor string
			var created int64
			var exp, voteRev, votedAt, until sql.NullInt64
			var seat int
			if err := rows.Scan(&id, &created, &exp, &seat, &actor, &voteRev, &votedAt, &until); err != nil {
				rows.Close()
				return err
			}
			c := fromMS(created)
			if exp.Valid {
				e := fromMS(exp.Int64)
				if now.Before(e) && !now.Before(e.Add(-RemindBefore)) {
					list = append(list, due{req: id, seat: seat, actor: actor, kind: "expiring", note: "expires soon"})
					continue
				}
			}
			if voteRev.Valid {
				// Ask again as soon as the approval runs out, unless the
				// voter ended it themselves.
				since := now.Sub(fromMS(until.Int64))
				if until.Int64 > votedAt.Int64 || since >= RemindAfter {
					list = append(list, due{req: id, seat: seat, actor: actor, note: "your approval ended before enough others approved",
						kind: fmt.Sprintf("revote-%d-%d", voteRev.Int64, int(since/RemindEvery))})
				}
				continue
			}
			if since := now.Sub(c); since >= RemindAfter {
				k := int((since - RemindAfter) / RemindEvery)
				list = append(list, due{req: id, seat: seat, actor: actor, kind: fmt.Sprintf("remind-%d", k)})
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		rows, err = tx.QueryContext(ctx, `SELECT id, result_valid_until FROM requests
			WHERE state IN ('approved', 'closed')
			  AND result_valid_until IS NOT NULL AND result_valid_until > ? AND result_valid_until <= ?`,
			toMS(now), toMS(now.Add(RemindBefore)))
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			var vu int64
			if err := rows.Scan(&id, &vu); err != nil {
				rows.Close()
				return err
			}
			list = append(list, due{req: id, kind: fmt.Sprintf("lapsing-%d", vu), lapsing: true})
		}
		if err := closeRows(rows); err != nil {
			return err
		}
		for _, d := range list {
			res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO reminders (request_id, seat, kind, at) VALUES (?,?,?,?)`,
				d.req, d.seat, d.kind, toMS(now))
			if err != nil {
				return err
			}
			if k, _ := res.RowsAffected(); k == 0 {
				continue
			}
			ev := Event{Kind: EvReminder, RequestID: d.req, Seat: d.seat, Actor: d.actor, Note: d.note}
			if d.lapsing {
				ev = Event{Kind: EvLapsing, RequestID: d.req}
			}
			if err := s.emit(ctx, tx, ev); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}
