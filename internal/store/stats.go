package store

import (
	"context"
)

// Stats is a point-in-time snapshot for gauges and the admin dashboard.
type Stats struct {
	PendingByPriority map[string]int            `json:"pending_by_priority"`
	Actors            map[string]map[string]int `json:"actors"` // kind → state → n
	OldestPendingSec  float64                   `json:"oldest_pending_seconds"`
	Open              int                       `json:"open"`
	Resolved24h       map[string]int            `json:"resolved_24h"` // result status → n
	Extra             map[string]float64        `json:"extra,omitempty"`
}

// StatsProvider adds gauges from other subsystems (outbox, grants).
type StatsProvider func(ctx context.Context, q Querier, st *Stats) error

// AddStats registers a provider. Call before serving.
func (s *Store) AddStats(p StatsProvider) { s.statsProviders = append(s.statsProviders, p) }

// Stats returns the current snapshot.
func (s *Store) Stats(ctx context.Context) (Stats, error) {
	st := Stats{PendingByPriority: map[string]int{"low": 0, "normal": 0, "high": 0},
		Actors: map[string]map[string]int{}, Resolved24h: map[string]int{}, Extra: map[string]float64{}}
	rows, err := s.r.QueryContext(ctx, `SELECT priority, count(*), min(created_at) FROM requests WHERE state = 'pending' GROUP BY priority`)
	if err != nil {
		return st, err
	}
	now := toMS(s.now())
	for rows.Next() {
		var p string
		var n int
		var oldest int64
		if err := rows.Scan(&p, &n, &oldest); err != nil {
			_ = rows.Close()
			return st, err
		}
		st.PendingByPriority[p] = n
		if age := float64(now-oldest) / 1000; age > st.OldestPendingSec {
			st.OldestPendingSec = age
		}
	}
	if err := closeRows(rows); err != nil {
		return st, err
	}
	rows, err = s.r.QueryContext(ctx, `SELECT kind, state, count(*) FROM actors GROUP BY kind, state`)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var k, state string
		var n int
		if err := rows.Scan(&k, &state, &n); err != nil {
			_ = rows.Close()
			return st, err
		}
		if st.Actors[k] == nil {
			st.Actors[k] = map[string]int{}
		}
		st.Actors[k][state] = n
	}
	if err := closeRows(rows); err != nil {
		return st, err
	}
	if err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM requests WHERE state IN ('approved', 'rejected')`).
		Scan(&st.Open); err != nil {
		return st, err
	}
	rows, err = s.r.QueryContext(ctx, `SELECT status, count(*) FROM result_revisions WHERE at > ? GROUP BY status`,
		now-24*3600*1000)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			_ = rows.Close()
			return st, err
		}
		st.Resolved24h[k] = n
	}
	if err := closeRows(rows); err != nil {
		return st, err
	}
	for _, p := range s.statsProviders {
		if err := p(ctx, s.r, &st); err != nil {
			return st, err
		}
	}
	return st, nil
}
