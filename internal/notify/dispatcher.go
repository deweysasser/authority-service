// Package notify delivers the outbox (spec §7.2): channel notifications
// (email, Signal, webhook), channel verification, and asker callbacks. It
// retries with exponential backoff for up to 24 hours, at least once.
package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/deweysasser/authority-service/internal/netguard"
	"github.com/deweysasser/authority-service/internal/obs"
	"github.com/deweysasser/authority-service/internal/store"
)

// Config configures the dispatcher.
type Config struct {
	Store     *store.Store
	PublicURL string
	Guard     netguard.Config
	Email     *Email  // nil: email disabled
	Signal    *Signal // nil: Signal disabled
	// Doc returns the request document a callback carries.
	Doc     func(ctx context.Context, requestID string) (any, error)
	Metrics *obs.Metrics
	Logger  zerolog.Logger
	// MaxAge is how long a row is retried (default 24h).
	MaxAge time.Duration
	// Interval is the polling interval when nothing wakes it (default 5s).
	Interval time.Duration
	// Now is the clock (default the store's).
	Now func() time.Time
}

// Dispatcher delivers outbox rows.
type Dispatcher struct {
	cfg   Config
	st    *store.Store
	hc    *http.Client
	wake  chan struct{}
	mu    sync.Mutex
	lastR time.Time
}

// New builds a dispatcher and subscribes it to store commits.
func New(cfg Config) *Dispatcher {
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 24 * time.Hour
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = cfg.Store.Now
	}
	d := &Dispatcher{cfg: cfg, st: cfg.Store, hc: cfg.Guard.Client(), wake: make(chan struct{}, 1)}
	cfg.Store.AddListener(func([]store.Event) { d.Wake() })
	cfg.Store.AddStats(func(ctx context.Context, q store.Querier, s *store.Stats) error {
		var pending, failed int
		if err := q.QueryRowContext(ctx, `SELECT
			COALESCE(SUM(CASE WHEN done_at IS NULL AND failed_at IS NULL THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN failed_at IS NOT NULL THEN 1 ELSE 0 END), 0) FROM outbox`).Scan(&pending, &failed); err != nil {
			return err
		}
		s.Extra["approval_outbox_pending"] = float64(pending)
		s.Extra["approval_outbox_backlog"] = float64(pending)
		s.Extra["approval_outbox_failed"] = float64(failed)
		var oldest sql.NullInt64
		now := cfg.Now().UnixMilli()
		if err := q.QueryRowContext(ctx, `SELECT min(created_at) FROM outbox
			WHERE done_at IS NULL AND failed_at IS NULL AND next_at <= ?`, now).Scan(&oldest); err != nil {
			return err
		}
		s.Extra["approval_outbox_oldest_seconds"] = 0
		if oldest.Valid {
			s.Extra["approval_outbox_oldest_seconds"] = float64(now-oldest.Int64) / 1000
		}
		return nil
	})
	return d
}

// Wake makes the dispatcher look at the outbox now.
func (d *Dispatcher) Wake() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Run delivers until ctx ends, and runs reminders once a minute.
func (d *Dispatcher) Run(ctx context.Context) {
	t := time.NewTicker(d.cfg.Interval)
	defer t.Stop()
	for {
		d.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.wake:
		}
	}
}

// Tick runs reminders if due and delivers what is due; it returns how many
// rows it handled.
func (d *Dispatcher) Tick(ctx context.Context) int {
	now := d.cfg.Now()
	d.mu.Lock()
	remind := now.Sub(d.lastR) >= time.Minute
	if remind {
		d.lastR = now
	}
	d.mu.Unlock()
	if remind {
		if _, err := d.st.RunReminders(ctx); err != nil {
			d.cfg.Logger.Error().Err(err).Msg("reminders")
		}
	}
	total := 0
	for ctx.Err() == nil {
		items, err := d.st.ClaimOutbox(ctx, 20)
		if err != nil {
			d.cfg.Logger.Error().Err(err).Msg("outbox claim")
			return total
		}
		if len(items) == 0 {
			return total
		}
		var wg sync.WaitGroup
		for _, it := range items {
			wg.Add(1)
			go func() {
				defer wg.Done()
				d.handle(ctx, it)
			}()
		}
		wg.Wait()
		total += len(items)
	}
	return total
}

// errPermanent marks failures that retrying can't fix.
type errPermanent struct{ error }

func permanent(err error) error { return errPermanent{err} }

func (d *Dispatcher) handle(ctx context.Context, it store.OutboxItem) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	log := d.cfg.Logger.With().Int64("outbox_id", it.ID).Str("notification", it.Event).Str("target", it.Target).Logger()
	kind := it.Target
	if it.Channel != nil {
		kind = it.Channel.Kind
	}
	err := redact(d.deliver(ctx, it, log))
	now := d.cfg.Now()
	// Record the outcome even if delivery used up the timeout or we are
	// shutting down: a sent message left unmarked is sent again.
	bctx, bcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer bcancel()
	book := func(what string, err error) {
		if err != nil {
			log.Error().Err(err).Msg("outbox " + what)
		}
	}
	var defer_ deferUntil
	switch {
	case errors.As(err, &defer_):
		book("defer", d.st.DeferOutbox(bctx, it.ID, defer_.at))
		return
	case errors.Is(err, errDropped):
		book("complete", d.st.CompleteOutbox(bctx, it.ID))
		return
	case err == nil:
		book("complete", d.st.CompleteOutbox(bctx, it.ID))
		d.count(it, kind, "ok")
		if it.Target == "callback" {
			log.Info().Str("event", "callback.sent").Msg("callback.sent")
		} else {
			log.Info().Str("event", "notify.sent").Str("channel", kind).Msg("notify.sent")
		}
		return
	}
	var perm errPermanent
	if errors.As(err, &perm) || now.Sub(it.CreatedAt) >= d.cfg.MaxAge {
		book("fail", d.st.FailOutbox(bctx, it.ID, err.Error()))
		d.count(it, kind, "failed")
		log.Warn().Err(err).Str("channel", kind).Int("attempts", it.Attempts+1).Str("event", "notify.failed").Msg("notify.failed")
		return
	}
	book("retry", d.st.RetryOutbox(bctx, it.ID, err.Error(), now.Add(backoff(it.Attempts))))
	d.count(it, kind, "retry")
	log.Warn().Err(err).Str("channel", kind).Int("attempts", it.Attempts+1).Str("event", "notify.retry").Msg("notify.retry")
}

func (d *Dispatcher) count(it store.OutboxItem, kind, result string) {
	if it.Target == "callback" {
		d.cfg.Metrics.Inc("approval_callbacks_total", "result", result)
		return
	}
	d.cfg.Metrics.Inc("approval_notifications_total", "channel", kind, "result", result)
}

// backoff is 30s doubling per attempt, capped at an hour, with jitter.
func backoff(attempts int) time.Duration {
	d := 30 * time.Second
	for i := 0; i < attempts && d < time.Hour; i++ {
		d *= 2
	}
	d = min(d, time.Hour)
	return d + time.Duration(rand.Int64N(int64(d/5)+1)) // #nosec G404 -- jitter
}

var errDropped = errors.New("dropped")

type deferUntil struct{ at time.Time }

func (deferUntil) Error() string { return "deferred" }

func (d *Dispatcher) deliver(ctx context.Context, it store.OutboxItem, log zerolog.Logger) error {
	switch it.Target {
	case "callback":
		return d.callback(ctx, it)
	case "verify":
		return d.verify(ctx, it)
	}
	ch := it.Channel
	if ch == nil || !ch.Enabled || !ch.Verified {
		return errDropped // deleted, disabled or unverified since
	}
	if !it.Urgent && it.Priority != "high" {
		if quiet, end := inQuiet(ch.Quiet, d.cfg.Now()); quiet {
			return deferUntil{end}
		}
	}
	var n store.Notice
	if err := json.Unmarshal(it.Body, &n); err != nil {
		return permanent(err)
	}
	m := render(n, d.cfg.PublicURL, ch.IncludeSummary)
	switch ch.Kind {
	case store.ChanEmail:
		if d.cfg.Email == nil {
			return permanent(errors.New("email is not configured (--smtp-url)"))
		}
		return d.cfg.Email.Send(ctx, ch.Address, ch.ID, it.EventID, m)
	case store.ChanSignal:
		if d.cfg.Signal == nil {
			return permanent(errors.New("signal is not configured (--signal-rpc)"))
		}
		return d.cfg.Signal.Send(ctx, ch.Address, it.EventID, m)
	case store.ChanWebhook:
		if !ch.IncludeSummary {
			n.Summary = ""
		}
		body, _ := json.Marshal(map[string]any{"type": "notification", "event_id": it.EventID, "event": n.Event,
			"url": m.URL, "text": m.Text, "notice": n})
		return d.post(ctx, ch.Address, ch.Secret, it.EventID, body)
	}
	return permanent(errors.New("unknown channel kind"))
}

func (d *Dispatcher) post(ctx context.Context, url, secret, eventID string, body []byte) error {
	h := Sign(secret, body, d.cfg.Now())
	h["X-Approval-Event-Id"] = eventID
	err := d.cfg.Guard.Post(ctx, d.hc, url, body, h)
	if errors.Is(err, netguard.ErrBlocked) {
		return permanent(err)
	}
	return err
}

func (d *Dispatcher) callback(ctx context.Context, it store.OutboxItem) error {
	tgt, err := d.st.CallbackFor(ctx, it.RequestID)
	if err != nil {
		return permanent(err)
	}
	var cb store.CallbackBody
	if err := json.Unmarshal(it.Body, &cb); err != nil {
		return permanent(err)
	}
	var doc any
	if d.cfg.Doc != nil {
		if doc, err = d.cfg.Doc(ctx, it.RequestID); err != nil {
			return err
		}
	}
	body, _ := json.Marshal(map[string]any{"event_id": it.EventID, "event": cb.Event, "revision": cb.Revision, "request": doc})
	return d.post(ctx, tgt.URL, tgt.Secret, it.EventID, body)
}

func (d *Dispatcher) verify(ctx context.Context, it store.OutboxItem) error {
	ch := it.Channel
	if ch == nil || ch.Verified {
		return errDropped
	}
	var n store.Notice
	if err := json.Unmarshal(it.Body, &n); err != nil {
		return permanent(err)
	}
	m := verifyMessage(ch.Kind, n.Code, d.cfg.PublicURL, ch.ID)
	switch ch.Kind {
	case store.ChanEmail:
		if d.cfg.Email == nil {
			return permanent(errors.New("email is not configured (--smtp-url)"))
		}
		return d.cfg.Email.Send(ctx, ch.Address, "", it.EventID, m)
	case store.ChanSignal:
		if d.cfg.Signal == nil {
			return permanent(errors.New("signal is not configured (--signal-rpc)"))
		}
		return d.cfg.Signal.Send(ctx, ch.Address, it.EventID, m)
	case store.ChanWebhook:
		body, _ := json.Marshal(map[string]any{"type": "verify", "event_id": it.EventID, "challenge": n.Code})
		h := Sign(ch.Secret, body, d.cfg.Now())
		h["X-Approval-Event-Id"] = it.EventID
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ch.Address, bytes.NewReader(body))
		if err != nil {
			return permanent(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, status, err := d.cfg.Guard.Do(d.hc, req)
		if errors.Is(err, netguard.ErrBlocked) {
			return permanent(err)
		}
		if err != nil {
			return err
		}
		var echo struct {
			Challenge string `json:"challenge"`
		}
		if status/100 != 2 || json.Unmarshal(resp, &echo) != nil || echo.Challenge != n.Code {
			return errors.New("webhook did not echo the challenge")
		}
		return d.st.MarkWebhookVerified(ctx, ch.ID)
	}
	return permanent(errors.New("unknown channel kind " + strings.ToLower(ch.Kind)))
}
