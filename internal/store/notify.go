package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/seal"
)

// Seal purposes.
const (
	PurposeWebhook  = "webhook-secret"
	PurposeCallback = "callback-secret"
)

// SetSealer installs the key for secrets at rest (--secret-key-file).
func (s *Store) SetSealer(k *seal.Sealer) { s.sealer = k }

// Sealer returns the configured sealer (nil without a key).
func (s *Store) Sealer() *seal.Sealer { return s.sealer }

// Channel kinds with rows (web and poll need none).
const (
	ChanEmail   = "email"
	ChanSignal  = "signal"
	ChanWebhook = "webhook"
)

// Notification events (spec §7.1).
const (
	NAssigned           = "assigned"
	NDelegated          = "delegated"
	NEscalated          = "escalated"
	NReminder           = "reminder"
	NResolvedWithoutYou = "resolved_without_you"
	NOverridden         = "overridden"
	NLapsing            = "lapsing"
	NLapsed             = "lapsed"
	NWithdrawn          = "withdrawn"
	NExpired            = "expired"
	NClosed             = "closed"
	NGrantActive        = "grant_active"
	NGrantFailed        = "grant_failed"
	NRevokeFailed       = "revoke_failed"
	NResultFYI          = "result_fyi"
	NTest               = "test"
	NVerify             = "verify"
)

// Channel is a notification endpoint.
type Channel struct {
	ID             string     `json:"id"`
	Kind           string     `json:"kind"`
	Address        string     `json:"address"`
	Verified       bool       `json:"verified"`
	VerifiedAt     *time.Time `json:"verified_at,omitempty"`
	Enabled        bool       `json:"enabled"`
	MinPriority    string     `json:"min_priority"`
	IncludeSummary bool       `json:"include_summary"`
	Quiet          *Quiet     `json:"quiet,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// Quiet is a daily window (local time in TZ) when non-high notifications
// wait.
type Quiet struct {
	Start string `json:"start"` // "22:00"
	End   string `json:"end"`   // "07:00"
	TZ    string `json:"tz"`
}

// ChannelInput creates or updates a channel.
type ChannelInput struct {
	Kind           string `json:"kind"`
	Address        string `json:"address"`
	MinPriority    string `json:"min_priority,omitempty"`
	IncludeSummary *bool  `json:"include_summary,omitempty"`
	Quiet          *Quiet `json:"quiet,omitempty"`
	Enabled        *bool  `json:"enabled,omitempty"`
}

var e164 = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

func parseClock(s string) (int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, invalid("quiet hours must be HH:MM")
	}
	return t.Hour()*60 + t.Minute(), nil
}

func (q *Quiet) minutes() (start, end sql.NullInt64, tz string, err error) {
	tz = "UTC"
	if q == nil || (q.Start == "" && q.End == "") {
		return start, end, tz, nil
	}
	a, err := parseClock(q.Start)
	if err != nil {
		return start, end, tz, err
	}
	b, err := parseClock(q.End)
	if err != nil {
		return start, end, tz, err
	}
	if q.TZ != "" {
		if _, err := time.LoadLocation(q.TZ); err != nil {
			return start, end, tz, invalid("unknown time zone %q", q.TZ)
		}
		tz = q.TZ
	}
	return sql.NullInt64{Int64: int64(a), Valid: true}, sql.NullInt64{Int64: int64(b), Valid: true}, tz, nil
}

func priorityRank(p string) int {
	switch p {
	case "high":
		return 2
	case "low":
		return 0
	}
	return 1
}

// MaxChannels bounds an actor's channels.
const MaxChannels = 10

// CreateChannel adds a channel for an actor and starts its verification.
// A webhook's secret is returned once.
func (s *Store) CreateChannel(ctx context.Context, actorID string, in ChannelInput) (Channel, string, error) {
	in.Address = strings.TrimSpace(in.Address)
	switch in.Kind {
	case ChanEmail:
		a, err := mail.ParseAddress(in.Address)
		if err != nil || a.Address != in.Address {
			return Channel{}, "", invalid("not an email address")
		}
	case ChanSignal:
		if !e164.MatchString(in.Address) {
			return Channel{}, "", invalid("signal needs an E.164 number like +15551234567")
		}
	case ChanWebhook:
		u, err := url.Parse(in.Address)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(in.Address) > MaxCallbackLen {
			return Channel{}, "", invalid("webhook needs an https URL")
		}
		if s.sealer == nil {
			return Channel{}, "", invalid("webhooks need a server secret key (--secret-key-file)")
		}
	default:
		return Channel{}, "", invalid("kind must be email, signal or webhook")
	}
	if in.MinPriority == "" {
		in.MinPriority = "low"
	}
	if priorityRank(in.MinPriority) == 1 && in.MinPriority != "normal" {
		return Channel{}, "", invalid("min_priority must be low, normal or high")
	}
	qs, qe, tz, err := in.Quiet.minutes()
	if err != nil {
		return Channel{}, "", err
	}
	summary := in.IncludeSummary == nil || *in.IncludeSummary
	id := newID()
	var secret string
	var sealed []byte
	if in.Kind == ChanWebhook {
		secret = "whsec_" + auth.RandomString(32)
		if sealed, err = s.sealer.Seal(PurposeWebhook+":"+id, []byte(secret)); err != nil {
			return Channel{}, "", err
		}
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM channels WHERE actor_id = ?`, actorID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxChannels {
			return invalid("at most %d channels", MaxChannels)
		}
		var recent int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit WHERE action = 'channel.create' AND actor_id = ? AND at > ?`,
			actorID, toMS(s.now().Add(-24*time.Hour))).Scan(&recent); err != nil {
			return err
		}
		if recent >= MaxChannelsPerDay {
			return invalid("too many channels added today; try again tomorrow")
		}
		var email string
		var emailVerified bool
		if err := tx.QueryRowContext(ctx, `SELECT email, email_verified FROM actors WHERE id = ?`, actorID).
			Scan(&email, &emailVerified); err != nil {
			return err
		}
		now := toMS(s.now())
		var verified sql.NullInt64
		if in.Kind == ChanEmail && emailVerified && strings.EqualFold(email, in.Address) {
			verified = sql.NullInt64{Int64: now, Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO channels (id, actor_id, kind, address, secret_enc, verified_at,
			min_priority, include_summary, quiet_start, quiet_end, tz, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, actorID, in.Kind, in.Address, sealed, verified, in.MinPriority, summary, qs, qe, tz, now); err != nil {
			if isUnique(err) {
				return fmt.Errorf("%w: that channel already exists", ErrConflict)
			}
			return err
		}
		if err := s.audit(ctx, tx, s.byActor(ctx, tx, actorID), "channel.create", "channel", id,
			map[string]any{"kind": in.Kind}); err != nil {
			return err
		}
		if !verified.Valid {
			return s.startVerification(ctx, tx, id, in.Kind)
		}
		return nil
	})
	if err != nil {
		return Channel{}, "", err
	}
	c, err := s.channel(ctx, s.r, actorID, id)
	return c, secret, err
}

// Verification codes: a link token for email (24h), six digits for Signal
// (15 minutes), a challenge for webhooks (checked by the dispatcher).
func (s *Store) startVerification(ctx context.Context, tx *sql.Tx, id, kind string) error {
	var code string
	ttl := 24 * time.Hour
	switch kind {
	case ChanSignal:
		n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
		if err != nil {
			return err
		}
		code, ttl = fmt.Sprintf("%06d", n.Int64()), 15*time.Minute
	default:
		code = auth.RandomString(24)
	}
	now := s.now()
	if _, err := tx.ExecContext(ctx, `UPDATE channels SET verify_hash = ?, verify_expires = ?, verify_sends = verify_sends + 1,
		verify_sent_at = ? WHERE id = ?`, auth.HashToken(code), toMS(now.Add(ttl)), toMS(now), id); err != nil {
		return err
	}
	body, _ := json.Marshal(Notice{Event: NVerify, ChannelID: id, Code: code})
	return s.enqueue(ctx, tx, outboxRow{event: NVerify, target: "verify", channelID: id, priority: "high", urgent: true, body: body})
}

// Verification limits: wrong guesses per channel (ever), codes sent per
// channel and the wait between them, and channels created per actor per
// day. Together they cap guesses far below a six-digit code's space.
const (
	MaxVerifyTries    = 10
	MaxVerifySends    = 5
	VerifyResendAfter = time.Minute
	MaxChannelsPerDay = 10
)

// ResendVerification starts verification again (a new code).
func (s *Store) ResendVerification(ctx context.Context, actorID, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		c, err := s.channel(ctx, tx, actorID, id)
		if err != nil {
			return err
		}
		if c.Verified {
			return invalid("already verified")
		}
		var sends, tries int
		var sentAt sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT verify_sends, verify_tries, verify_sent_at FROM channels WHERE id = ?`, id).
			Scan(&sends, &tries, &sentAt); err != nil {
			return err
		}
		if sends >= MaxVerifySends || tries >= MaxVerifyTries {
			return invalid("too many verification attempts; delete the channel and add it again later")
		}
		if sentAt.Valid && s.now().Sub(fromMS(sentAt.Int64)) < VerifyResendAfter {
			return invalid("wait a minute before asking for another code")
		}
		return s.startVerification(ctx, tx, id, c.Kind)
	})
}

// VerifyChannel checks a verification code from the channel's owner.
func (s *Store) VerifyChannel(ctx context.Context, actorID, id, code string) error {
	var bad bool
	err := s.write(ctx, func(tx *sql.Tx) error {
		var hash sql.NullString
		var exp sql.NullInt64
		var tries int
		var verified sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT verify_hash, verify_expires, verify_tries, verified_at FROM channels
			WHERE id = ? AND actor_id = ?`, id, actorID).Scan(&hash, &exp, &tries, &verified)
		if err != nil {
			return ErrNotFound
		}
		if verified.Valid {
			return nil
		}
		if !hash.Valid || tries >= MaxVerifyTries || exp.Int64 <= toMS(s.now()) ||
			!auth.Equal(auth.HashToken(strings.TrimSpace(code)), hash.String) {
			bad = true
			_, err := tx.ExecContext(ctx, `UPDATE channels SET verify_tries = verify_tries + 1 WHERE id = ?`, id)
			return err
		}
		return s.markVerified(ctx, tx, id)
	})
	if err != nil {
		return err
	}
	if bad {
		return invalid("wrong or expired code; request a new one")
	}
	return nil
}

func (s *Store) markVerified(ctx context.Context, tx *sql.Tx, id string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE channels SET verified_at = ?, verify_hash = NULL, verify_expires = NULL
		WHERE id = ?`, toMS(s.now()), id); err != nil {
		return err
	}
	return s.audit(ctx, tx, System, "channel.verify", "channel", id, nil)
}

// MarkWebhookVerified records a webhook's echoed challenge.
func (s *Store) MarkWebhookVerified(ctx context.Context, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error { return s.markVerified(ctx, tx, id) })
}

// UpdateChannel changes a channel's settings.
func (s *Store) UpdateChannel(ctx context.Context, actorID, id string, in ChannelInput) (Channel, error) {
	err := s.write(ctx, func(tx *sql.Tx) error {
		c, err := s.channel(ctx, tx, actorID, id)
		if err != nil {
			return err
		}
		if (in.Kind != "" && in.Kind != c.Kind) || (in.Address != "" && in.Address != c.Address) {
			// A new address needs verifying (and, for webhooks, the SSRF
			// guard): add a channel instead.
			return invalid("a channel's kind and address can't change; add a new channel")
		}
		if in.MinPriority != "" {
			if in.MinPriority != "low" && in.MinPriority != "normal" && in.MinPriority != "high" {
				return invalid("min_priority must be low, normal or high")
			}
			c.MinPriority = in.MinPriority
		}
		if in.IncludeSummary != nil {
			c.IncludeSummary = *in.IncludeSummary
		}
		if in.Enabled != nil {
			c.Enabled = *in.Enabled
		}
		q := c.Quiet
		if in.Quiet != nil {
			q = in.Quiet
		}
		qs, qe, tz, err := q.minutes()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE channels SET min_priority = ?, include_summary = ?, enabled = ?,
			quiet_start = ?, quiet_end = ?, tz = ? WHERE id = ?`, c.MinPriority, c.IncludeSummary, c.Enabled, qs, qe, tz, id); err != nil {
			return err
		}
		return s.audit(ctx, tx, s.byActor(ctx, tx, actorID), "channel.update", "channel", id, nil)
	})
	if err != nil {
		return Channel{}, err
	}
	return s.channel(ctx, s.r, actorID, id)
}

// DisableChannel turns a channel off (List-Unsubscribe).
func (s *Store) DisableChannel(ctx context.Context, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE channels SET enabled = 0 WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return s.audit(ctx, tx, System, "channel.unsubscribe", "channel", id, nil)
	})
}

// DeleteChannel removes a channel and its undelivered notifications.
func (s *Store) DeleteChannel(ctx context.Context, actorID, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := s.channel(ctx, tx, actorID, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM outbox WHERE channel_id = ? AND done_at IS NULL`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE outbox SET channel_id = NULL WHERE channel_id = ?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM channels WHERE id = ?`, id); err != nil {
			return err
		}
		return s.audit(ctx, tx, s.byActor(ctx, tx, actorID), "channel.delete", "channel", id, nil)
	})
}

// TestChannel queues a test notification.
func (s *Store) TestChannel(ctx context.Context, actorID, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		c, err := s.channel(ctx, tx, actorID, id)
		if err != nil {
			return err
		}
		if !c.Verified {
			return invalid("verify the channel first")
		}
		body, _ := json.Marshal(Notice{Event: NTest, Title: "Test notification"})
		return s.enqueue(ctx, tx, outboxRow{event: NTest, target: "channel", channelID: id, actorID: actorID,
			priority: "high", urgent: true, body: body})
	})
}

const channelCols = `id, kind, address, verified_at, enabled, min_priority, include_summary, quiet_start, quiet_end, tz, created_at`

func scanChannel(sc interface{ Scan(...any) error }) (Channel, error) {
	var c Channel
	var verified, qs, qe sql.NullInt64
	var tz string
	var created int64
	if err := sc.Scan(&c.ID, &c.Kind, &c.Address, &verified, &c.Enabled, &c.MinPriority, &c.IncludeSummary,
		&qs, &qe, &tz, &created); err != nil {
		return c, err
	}
	if verified.Valid {
		t := fromMS(verified.Int64)
		c.Verified, c.VerifiedAt = true, &t
	}
	if qs.Valid && qe.Valid {
		c.Quiet = &Quiet{Start: fmt.Sprintf("%02d:%02d", qs.Int64/60, qs.Int64%60),
			End: fmt.Sprintf("%02d:%02d", qe.Int64/60, qe.Int64%60), TZ: tz}
	}
	c.CreatedAt = fromMS(created)
	return c, nil
}

func (s *Store) channel(ctx context.Context, q querier, actorID, id string) (Channel, error) {
	c, err := scanChannel(q.QueryRowContext(ctx, `SELECT `+channelCols+` FROM channels WHERE id = ? AND actor_id = ?`, id, actorID))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// Channels lists an actor's channels.
func (s *Store) Channels(ctx context.Context, actorID string) ([]Channel, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+channelCols+` FROM channels WHERE actor_id = ? ORDER BY created_at`, actorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Channel
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetResultFYI sets whether seat owners hear about delegates' votes.
func (s *Store) SetResultFYI(ctx context.Context, actorID, mode string) error {
	if mode != "off" && mode != "every" {
		return invalid(`result_fyi must be "off" or "every"`)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE actors SET result_fyi = ? WHERE id = ?`, mode, actorID)
		return err
	})
}

// Notice is the content of a notification: a summary and a link, never
// scope details or context (spec §7.2).
type Notice struct {
	Event      string     `json:"event"`
	RequestID  string     `json:"request_id,omitempty"`
	Code       string     `json:"code,omitempty"` // request code, or a verification code
	ChannelID  string     `json:"channel_id,omitempty"`
	Title      string     `json:"title,omitempty"`
	Client     string     `json:"client,omitempty"`
	Priority   string     `json:"priority,omitempty"`
	Needed     string     `json:"needed,omitempty"` // "2 of 3"
	Duration   string     `json:"duration,omitempty"`
	Until      *time.Time `json:"until,omitempty"` // requested: not past this
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	ValidUntil *time.Time `json:"valid_until,omitempty"`
	Status     string     `json:"status,omitempty"`
	Summary    string     `json:"summary,omitempty"` // first 280 characters of the justification
	By         string     `json:"by,omitempty"`      // who delegated, escalated, voted
	Note       string     `json:"note,omitempty"`
	Standing   string     `json:"standing,omitempty"`
}

// CallbackBody is what an asker's callback receives (spec §4.4).
type CallbackBody struct {
	Event    string `json:"event"`
	Revision int    `json:"revision"`
}

type outboxRow struct {
	event, target, channelID, requestID, actorID, priority string
	urgent                                                 bool
	body                                                   []byte
}

func (s *Store) enqueue(ctx context.Context, tx *sql.Tx, r outboxRow) error {
	if r.priority == "" {
		r.priority = "normal"
	}
	now := toMS(s.now())
	s.evMu.Lock()
	s.events[tx] = append(s.events[tx], Event{Kind: EvOutbox})
	s.evMu.Unlock()
	_, err := tx.ExecContext(ctx, `INSERT INTO outbox (event_id, event, target, channel_id, request_id, actor_id, priority,
		urgent, body, next_at, created_at) VALUES (?,?,?,NULLIF(?, ''),NULLIF(?, ''),NULLIF(?, ''),?,?,?,?,?)`,
		newID(), r.event, r.target, r.channelID, r.requestID, r.actorID, r.priority, r.urgent, string(r.body), now, now)
	return err
}

func summarize(s string) string {
	if utf8.RuneCountInString(s) <= 280 {
		return s
	}
	r := []rune(s)
	return string(r[:279]) + "…"
}

func noticeFor(r *Request, event string) Notice {
	n := Notice{Event: event, RequestID: r.ID, Code: r.Code, Title: r.Title, Client: r.Client.Name,
		Priority: r.Priority, Needed: fmt.Sprintf("%d of %d", r.Quorum, len(r.Seats)), ExpiresAt: r.ExpiresAt,
		Summary: summarize(r.Justification)}
	if r.Duration != nil {
		n.Until = r.Duration.Until
		if r.Duration.Requested > 0 {
			n.Duration = time.Duration(r.Duration.Requested).String()
		}
	}
	if r.Result != nil {
		n.Status, n.ValidUntil = r.Result.Status, r.Result.ValidUntil
	}
	return n
}

// notifyActor queues n for every verified, enabled channel of an active
// actor whose min_priority it meets (urgent ones ignore min_priority).
func (s *Store) notifyActor(ctx context.Context, tx *sql.Tx, actorID string, n Notice, priority string, urgent bool) error {
	if actorID == "" {
		return nil
	}
	var state string
	if err := tx.QueryRowContext(ctx, `SELECT state FROM actors WHERE id = ?`, actorID).Scan(&state); err != nil || state != StateActive {
		return nil //nolint:nilerr // unknown or inactive actors get nothing
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, min_priority FROM channels WHERE actor_id = ? AND enabled = 1
		AND verified_at IS NOT NULL`, actorID)
	if err != nil {
		return err
	}
	type ch struct{ id, min string }
	var chans []ch
	for rows.Next() {
		var c ch
		if err := rows.Scan(&c.id, &c.min); err != nil {
			rows.Close()
			return err
		}
		chans = append(chans, c)
	}
	if err := closeRows(rows); err != nil {
		return err
	}
	body, _ := json.Marshal(n)
	for _, c := range chans {
		if !urgent && priorityRank(priority) < priorityRank(c.min) {
			continue
		}
		if err := s.enqueue(ctx, tx, outboxRow{event: n.Event, target: "channel", channelID: c.id, requestID: n.RequestID,
			actorID: actorID, priority: priority, urgent: urgent, body: body}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) actorName(ctx context.Context, q querier, id string) string {
	var n string
	_ = q.QueryRowContext(ctx, `SELECT name FROM actors WHERE id = ?`, id).Scan(&n)
	return n
}

// planNotifications is the transactional hook that turns events into
// outbox rows (spec §7.1).
func (s *Store) planNotifications(ctx context.Context, tx *sql.Tx, ev Event) error {
	if ev.Kind == EvDelegated && ev.RequestID == "" {
		var key string
		_ = tx.QueryRowContext(ctx, `SELECT key FROM standing_requests WHERE id = ?`, ev.Standing).Scan(&key)
		n := Notice{Event: NDelegated, Standing: key, By: s.actorName(ctx, tx, ev.PrevActor), Title: "Standing request " + key}
		return s.notifyActor(ctx, tx, ev.Actor, n, "normal", false)
	}
	if ev.RequestID == "" {
		return nil
	}
	switch ev.Kind {
	case EvAssigned, EvDelegated, EvEscalated, EvReminder, EvLapsing, EvResult, EvVote, EvWithdrawn, EvExpired, EvClosed:
	case EvGrant:
		return s.planGrantNotices(ctx, tx, ev)
	default:
		return nil
	}
	r, err := loadRequest(ctx, tx, ev.RequestID, s.now())
	if err != nil {
		return err
	}
	prio := r.Priority
	to := func(actor, event string, edit func(*Notice)) error {
		n := noticeFor(&r, event)
		if edit != nil {
			edit(&n)
		}
		return s.notifyActor(ctx, tx, actor, n, prio, false)
	}
	callback := func(event string) error {
		if r.callback == "" {
			return nil
		}
		body, _ := json.Marshal(CallbackBody{Event: event, Revision: r.Revision})
		return s.enqueue(ctx, tx, outboxRow{event: event, target: "callback", requestID: r.ID, priority: "high", body: body})
	}
	seen := map[string]bool{}
	clear := func(event string) error { // tell assignees and voters so the item clears
		for _, st := range r.Seats {
			for _, a := range []string{st.Assignee.ID, voterOf(st)} {
				if a == "" || seen[a] {
					continue
				}
				seen[a] = true
				if err := to(a, event, nil); err != nil {
					return err
				}
			}
		}
		return nil
	}

	switch ev.Kind {
	case EvAssigned:
		return to(ev.Actor, NAssigned, nil)
	case EvDelegated:
		return to(ev.Actor, NDelegated, func(n *Notice) { n.By, n.Note = s.actorName(ctx, tx, ev.PrevActor), ev.Note })
	case EvEscalated:
		return to(ev.PrevActor, NEscalated, func(n *Notice) { n.By, n.Note = s.actorName(ctx, tx, ev.Actor), ev.Note })
	case EvReminder:
		return to(ev.Actor, NReminder, func(n *Notice) { n.Note = ev.Note })
	case EvLapsing:
		for _, st := range r.Seats {
			if st.Vote != nil && st.Vote.Choice == "approve" && !seen[st.Vote.By.ID] {
				seen[st.Vote.By.ID] = true
				if err := to(st.Vote.By.ID, NLapsing, nil); err != nil {
					return err
				}
			}
		}
	case EvVote:
		for _, st := range r.Seats {
			if st.Seat != ev.Seat {
				continue
			}
			if st.Owner.ID != ev.Actor {
				var fyi string
				_ = tx.QueryRowContext(ctx, `SELECT result_fyi FROM actors WHERE id = ?`, st.Owner.ID).Scan(&fyi)
				if fyi == "every" {
					if err := to(st.Owner.ID, NResultFYI, func(n *Notice) {
						n.By, n.Status = s.actorName(ctx, tx, ev.Actor), ev.Status
					}); err != nil {
						return err
					}
				}
			}
		}
		if ev.PrevActor != "" && ev.PrevActor != ev.Actor {
			var kind string
			var op sql.NullString
			_ = tx.QueryRowContext(ctx, `SELECT kind, operator_id FROM actors WHERE id = ?`, ev.PrevActor).Scan(&kind, &op)
			var voterKind string
			_ = tx.QueryRowContext(ctx, `SELECT kind FROM actors WHERE id = ?`, ev.Actor).Scan(&voterKind)
			if kind == "agent" && voterKind == "human" && op.Valid {
				return to(op.String, NOverridden, func(n *Notice) {
					n.By, n.Status = s.actorName(ctx, tx, ev.Actor), ev.Status
					n.Note = "overrode " + s.actorName(ctx, tx, ev.PrevActor)
				})
			}
		}
	case EvResult:
		event := "revised"
		switch {
		case ev.Status == ReqLapsed:
			event = NLapsed
		case ev.PrevStatus == "" || ev.PrevStatus == ReqPending:
			event = "resolved"
		}
		if err := callback(event); err != nil {
			return err
		}
		if event == "resolved" {
			for _, st := range r.Seats {
				if (st.Vote == nil || st.Vote.Expired) && !seen[st.Assignee.ID] {
					seen[st.Assignee.ID] = true
					if err := to(st.Assignee.ID, NResolvedWithoutYou, nil); err != nil {
						return err
					}
				}
			}
		}
		if event == NLapsed {
			for _, st := range r.Seats {
				if v := voterOf(st); v != "" && !seen[v] {
					seen[v] = true
					if err := to(v, NLapsed, nil); err != nil {
						return err
					}
				}
			}
		}
	case EvWithdrawn:
		return clear(NWithdrawn)
	case EvExpired:
		if err := callback(NExpired); err != nil {
			return err
		}
		return clear(NExpired)
	case EvClosed:
		if err := callback(NClosed); err != nil {
			return err
		}
		for _, st := range r.Seats {
			if v := voterOf(st); v != "" && !seen[v] {
				seen[v] = true
				if err := to(v, NClosed, func(n *Notice) { n.Note = ev.Note }); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func voterOf(st Seat) string {
	if st.Vote == nil {
		return ""
	}
	return st.Vote.By.ID
}

func (s *Store) byActor(ctx context.Context, q querier, id string) By {
	var kind string
	if err := q.QueryRowContext(ctx, `SELECT kind FROM actors WHERE id = ?`, id).Scan(&kind); err != nil {
		kind = "human"
	}
	return By{Kind: kind, ID: id}
}

// planGrantNotices tells people about grants (spec §9.7): grant_active to
// the requester; grant_failed to the requester, approvers and the standing
// request's owner; revoke_failed, urgently, to the owner and admins.
func (s *Store) planGrantNotices(ctx context.Context, tx *sql.Tx, ev Event) error {
	var event string
	switch ev.Status {
	case "active":
		if ev.PrevStatus != "provisioning" {
			return nil // updates aren't news
		}
		event = NGrantActive
	case "failed":
		event = NGrantFailed
	case "revoke_failed":
		event = NRevokeFailed
	default:
		return nil
	}
	r, err := loadRequest(ctx, tx, ev.RequestID, s.now())
	if err != nil {
		return err
	}
	var owner string
	_ = tx.QueryRowContext(ctx, `SELECT s.owner_id FROM requests r JOIN standing_requests s ON s.id = r.standing_id
		WHERE r.id = ?`, r.ID).Scan(&owner)
	var errText string
	_ = tx.QueryRowContext(ctx, `SELECT last_error FROM grants WHERE request_id = ?`, r.ID).Scan(&errText)
	seen := map[string]bool{}
	send := func(actor string, urgent bool) error {
		if actor == "" || seen[actor] {
			return nil
		}
		seen[actor] = true
		n := noticeFor(&r, event)
		if event != NGrantActive {
			n.Note = truncate(errText, 300)
		}
		prio := r.Priority
		if urgent {
			prio = "high"
		}
		return s.notifyActor(ctx, tx, actor, n, prio, urgent)
	}
	requester := ""
	if r.RequestedBy != nil {
		requester = r.RequestedBy.ID
	}
	switch event {
	case NGrantActive:
		return send(requester, false)
	case NGrantFailed:
		if err := send(requester, false); err != nil {
			return err
		}
		for _, st := range r.Seats {
			if err := send(voterOf(st), false); err != nil {
				return err
			}
		}
		return send(owner, false)
	}
	if err := send(owner, true); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT actor_id FROM roles WHERE role = ?`, RoleAdmin)
	if err != nil {
		return err
	}
	admins, err := scanIDs(rows)
	if err != nil {
		return err
	}
	for _, a := range admins {
		if err := send(a, true); err != nil {
			return err
		}
	}
	return nil
}
