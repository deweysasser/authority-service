// Package obs holds the Prometheus metrics (spec §12). Counters and
// histograms are fed by store events and by the notify and workflow
// layers; gauges are read from a store snapshot at scrape time.
package obs

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/VictoriaMetrics/metrics"

	"github.com/deweysasser/authority-service/internal/store"
)

// Metrics is the server's metric set.
type Metrics struct {
	set *metrics.Set
	st  *store.Store
}

// New returns metrics reading gauges from st (which may be nil in tests).
func New(st *store.Store) *Metrics { return &Metrics{set: metrics.NewSet(), st: st} }

func name(base string, labels ...string) string {
	if len(labels) == 0 {
		return base
	}
	var b strings.Builder
	b.WriteString(base)
	b.WriteByte('{')
	for i := 0; i+1 < len(labels); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s=%q", labels[i], labels[i+1])
	}
	b.WriteByte('}')
	return b.String()
}

// Inc increments a counter, with labels as alternating names and values.
func (m *Metrics) Inc(base string, labels ...string) {
	if m == nil {
		return
	}
	m.set.GetOrCreateCounter(name(base, labels...)).Inc()
}

// Observe records a histogram sample.
func (m *Metrics) Observe(base string, v float64, labels ...string) {
	if m == nil {
		return
	}
	m.set.GetOrCreateHistogram(name(base, labels...)).Update(v)
}

// OnEvents is a store listener.
func (m *Metrics) OnEvents(evs []store.Event) {
	for _, e := range evs {
		switch e.Kind {
		case store.EvCreated:
			m.Inc("approval_requests_created_total", "kind", e.Labels["kind"])
		case store.EvVote:
			m.Inc("approval_votes_total", "choice", e.Status, "voter_kind", e.Labels["voter_kind"],
				"narrowed", e.Labels["narrowed"])
			if e.Value > 0 {
				m.Observe("approval_granted_duration_seconds", e.Value)
			}
		case store.EvGrantTask:
			m.Inc("approval_grant_tasks_total", "instance", e.Labels["instance"], "kind", e.Labels["kind"],
				"result", e.Labels["result"])
			m.Observe("approval_grant_task_latency_seconds", e.Value, "kind", e.Labels["kind"])
		case store.EvResult:
			m.Inc("approval_results_total", "status", e.Status, "reason", e.Labels["reason"])
			switch {
			case e.PrevStatus == "" && e.Value > 0:
				m.Observe("approval_time_to_result_seconds", e.Value)
			case e.Status == "lapsed" && e.Value >= 0:
				m.Observe("approval_lapse_lag_seconds", e.Value)
			}
		}
	}
}

// Handler serves /metrics: counters, then gauges from the store.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		m.set.WritePrometheus(w)
		if m.st != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			if st, err := m.st.Stats(ctx); err == nil {
				writeGauges(w, st)
			}
		}
		metrics.WriteProcessMetrics(w)
	})
}

func writeGauges(w io.Writer, st store.Stats) {
	for _, p := range sortedKeys(st.PendingByPriority) {
		metrics.WriteGaugeUint64(w, name("approval_requests_pending", "priority", p), uint64(st.PendingByPriority[p]))
	}
	metrics.WriteGaugeFloat64(w, "approval_requests_oldest_pending_seconds", st.OldestPendingSec)
	metrics.WriteGaugeUint64(w, "approval_requests_open", uint64(st.Open))
	for _, k := range sortedKeys(st.Actors) {
		for _, s := range sortedKeys(st.Actors[k]) {
			metrics.WriteGaugeUint64(w, name("approval_actors", "kind", k, "state", s), uint64(st.Actors[k][s]))
		}
	}
	for _, k := range sortedKeys(st.Extra) {
		metrics.WriteGaugeFloat64(w, k, st.Extra[k])
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Name formats a metric name with labels, for Stats.Extra keys.
func Name(base string, labels ...string) string { return name(base, labels...) }
