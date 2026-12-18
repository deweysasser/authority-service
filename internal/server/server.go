// Package server is the HTTP API (spec §6): a thin layer over the store
// with bearer-token authentication, problem+json errors and long-polling.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/netguard"
	"github.com/deweysasser/authority-service/internal/obs"
	"github.com/deweysasser/authority-service/internal/store"
)

// MaxWait caps long-poll waits.
const MaxWait = 60 * time.Second

const maxBody = 64 << 10

// Rate limits (spec §5.2, §10, §14).
const (
	registerInterval = time.Minute // agent/executor registration per source IP
	registerBurst    = 5
	voteInterval     = time.Second // agents: 60 votes/min
	voteBurst        = 60
	createInterval   = time.Second // per client
	createBurst      = 120
)

// Config configures a Server.
type Config struct {
	Store     *store.Store
	PublicURL string // base for request URLs, e.g. https://approvals.example
	Logger    zerolog.Logger
	Metrics   *obs.Metrics
	// TimerInterval is how often expiry and lapse run. Default 1s.
	TimerInterval time.Duration
	// MaxAuthAge is --vote-max-auth-age: the oldest sign-in a human may vote
	// under. Zero disables the server-wide limit (requests may still set
	// fresh_auth).
	MaxAuthAge time.Duration
	// PendingActorTTL prunes unapproved actors (default 14 days).
	PendingActorTTL time.Duration
	// AutoCloseAfter closes resolved requests this long after their last
	// revision (default 30 days).
	AutoCloseAfter time.Duration
	// ResolvedRetention deletes finished requests' bodies after this long
	// (default 1 year; spec §13).
	ResolvedRetention time.Duration
	// TrustProxy uses X-Forwarded-For for rate-limit keys.
	TrustProxy bool // exactly one reverse proxy appends X-Forwarded-For
	// Guard checks webhook URLs (the dispatcher enforces it at connect).
	Guard   netguard.Config
	Version string
	// Ready reports extra readiness problems (OIDC discovery, outbox).
	Ready func(ctx context.Context) error
}

// Server serves the API.
type Server struct {
	cfg      Config
	st       *store.Store
	hub      *hub
	register *limiter
	votes    *limiter
	creates  *limiter
	extra    []func(*http.ServeMux) // more routes (UI, executor API)

	grantView GrantView
}

// New returns a Server and subscribes it to the store's events.
func New(cfg Config) *Server {
	if cfg.TimerInterval <= 0 {
		cfg.TimerInterval = time.Second
	}
	if cfg.PendingActorTTL <= 0 {
		cfg.PendingActorTTL = 14 * 24 * time.Hour
	}
	if cfg.ResolvedRetention <= 0 {
		cfg.ResolvedRetention = 365 * 24 * time.Hour
	}
	if cfg.AutoCloseAfter <= 0 {
		cfg.AutoCloseAfter = 30 * 24 * time.Hour
	}
	if cfg.Metrics == nil {
		cfg.Metrics = obs.New(cfg.Store)
	}
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	s := &Server{cfg: cfg, st: cfg.Store, hub: newHub(),
		register: newLimiter(registerInterval, registerBurst, cfg.Store.Now),
		votes:    newLimiter(voteInterval, voteBurst, cfg.Store.Now),
		creates:  newLimiter(createInterval, createBurst, cfg.Store.Now)}
	s.grantView = s.grantDoc
	cfg.Store.AddListener(s.onEvents)
	cfg.Store.AddListener(s.logEvents)
	cfg.Store.AddListener(cfg.Metrics.OnEvents)
	return s
}

// Store returns the server's store.
func (s *Server) Store() *store.Store { return s.st }

// Logger returns the server's logger.
func (s *Server) Logger() zerolog.Logger { return s.cfg.Logger }

// Metrics returns the server's metrics.
func (s *Server) Metrics() *obs.Metrics { return s.cfg.Metrics }

// PublicURL returns the configured base URL.
func (s *Server) PublicURL() string { return s.cfg.PublicURL }

// MaxAuthAge returns the server-wide step-up age.
func (s *Server) MaxAuthAge() time.Duration { return s.cfg.MaxAuthAge }

// Guard is the egress guard configuration.
func (s *Server) Guard() netguard.Config { return s.cfg.Guard }

// RequestURL is the approval page of a request.
func (s *Server) RequestURL(id string) string { return s.cfg.PublicURL + "/r/" + id }

// Mount adds routes to the handler (UI, executor API). Call before Handler.
func (s *Server) Mount(f func(*http.ServeMux)) { s.extra = append(s.extra, f) }

// onEvents wakes long-poll waiters after each commit.
func (s *Server) onEvents(evs []store.Event) {
	var keys []string
	for _, e := range evs {
		if e.RequestID != "" {
			keys = append(keys, "req:"+e.RequestID)
		}
		if e.Kind == store.EvAssigned || e.Kind == store.EvEscalated {
			keys = append(keys, "actor:"+e.Actor, "actor:"+e.PrevActor)
		}
		if e.Kind == store.EvResult || e.Kind == store.EvWithdrawn || e.Kind == store.EvExpired {
			keys = append(keys, "inbox:"+e.RequestID)
		}
		if e.Kind == store.EvGrant {
			keys = append(keys, "grants")
		}
	}
	s.hub.notify(keys...)
}

// logEvents writes the spec §12 audit-style log lines. Only ids, kinds and
// statuses: never notes, justification, scope values or addresses.
func (s *Server) logEvents(evs []store.Event) {
	for _, e := range evs {
		var name string
		switch e.Kind {
		case store.EvCreated:
			name = "request.created"
		case store.EvAssigned:
			name = "request.routed"
		case store.EvVote:
			name = "request.vote"
		case store.EvResult:
			name = "request.result"
			if e.Status == "lapsed" {
				name = "request.lapsed"
			}
		case store.EvWithdrawn, store.EvExpired, store.EvClosed:
			name = "request." + string(e.Kind)
		case store.EvEscalated:
			name = "request.escalated"
		case store.EvDelegated:
			name = "delegation.changed"
		case store.EvGrant:
			name = "grant.state"
			if e.Status == "revoke_failed" {
				name = "grant.revoke_failed"
			}
		case store.EvRevokeAlarm:
			name = "grant.revoke_failed"
		case store.EvActorChange:
			name = "actor.state"
		default:
			continue
		}
		l := s.cfg.Logger.Info()
		if name == "grant.revoke_failed" {
			l = s.cfg.Logger.Error()
		}
		l = l.Str("event", name)
		if e.RequestID != "" {
			l = l.Str("request_id", e.RequestID)
		}
		if e.Seat > 0 {
			l = l.Int("seat", e.Seat)
		}
		if e.Actor != "" {
			l = l.Str("actor_id", e.Actor)
		}
		if e.PrevActor != "" {
			l = l.Str("prev_actor_id", e.PrevActor)
		}
		if e.Status != "" {
			l = l.Str("status", e.Status)
		}
		if e.PrevStatus != "" {
			l = l.Str("prev_status", e.PrevStatus)
		}
		if e.Revision > 0 {
			l = l.Int("revision", e.Revision)
		}
		if e.Standing != "" {
			l = l.Str("standing", e.Standing)
		}
		l.Msg(name)
	}
}

// Wake notifies long-poll waiters on keys (used by other packages).
func (s *Server) Wake(keys ...string) { s.hub.notify(keys...) }

// Subscribe registers for wakeups on keys.
func (s *Server) Subscribe(keys ...string) (<-chan struct{}, func()) { return s.hub.subscribe(keys...) }

type ctxKey struct{}

// PrincipalFrom returns the authenticated principal of an API request.
func PrincipalFrom(r *http.Request) store.Principal {
	p, _ := r.Context().Value(ctxKey{}).(store.Principal)
	return p
}

func principal(r *http.Request) store.Principal { return PrincipalFrom(r) }

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", s.readyz)

	client := s.kinds(auth.KindClient)
	voter := s.kinds(auth.KindHuman, auth.KindAgent)
	hum := s.kinds(auth.KindHuman)
	anyone := s.kinds(auth.KindClient, auth.KindHuman, auth.KindAgent)

	mux.Handle("POST /requests", client(s.createRequest))
	mux.Handle("GET /requests", client(s.listRequests))
	mux.Handle("GET /request/{id}", anyone(s.getRequest))
	mux.Handle("POST /request/{id}/withdraw", client(s.withdraw))
	mux.Handle("POST /request/{id}/close", client(s.closeRequest))
	mux.Handle("POST /request/{id}/vote", voter(s.vote))
	mux.Handle("POST /request/{id}/delegate", hum(s.delegate))
	mux.Handle("POST /request/{id}/escalate", voter(s.escalate))

	mux.Handle("GET /me", s.authed(s.me, true, auth.KindClient, auth.KindHuman, auth.KindAgent, auth.KindExecutor))
	mux.Handle("GET /me/inbox", voter(s.inbox))
	mux.Handle("GET /me/history", voter(s.history))

	mux.Handle("GET /standing", anyone(s.listStanding))
	mux.Handle("POST /standing", hum(s.createStanding))
	mux.Handle("GET /standing/{key}", anyone(s.getStanding))
	mux.Handle("PUT /standing/{key}", hum(s.updateStanding))
	mux.Handle("POST /standing/{key}/archive", hum(s.archiveStanding))
	mux.Handle("POST /standing/{key}/requests", voter(s.fileCase))

	mux.Handle("GET /delegations", voter(s.listDelegations))
	mux.Handle("POST /delegations", hum(s.createDelegation))
	mux.Handle("POST /delegations/{id}/revoke", hum(s.revokeDelegation))

	mux.HandleFunc("POST /agents", s.registerAgent)

	mux.Handle("GET /me/channels", voter(s.listChannels))
	mux.Handle("POST /me/channels", voter(s.createChannel))
	mux.Handle("PATCH /me/channels/{id}", voter(s.updateChannel))
	mux.Handle("DELETE /me/channels/{id}", voter(s.deleteChannel))
	mux.Handle("POST /me/channels/{id}/verify", voter(s.verifyChannel))
	mux.Handle("POST /me/channels/{id}/resend", voter(s.resendChannel))
	mux.Handle("POST /me/channels/{id}/test", voter(s.testChannel))
	mux.Handle("PUT /me/settings", hum(s.putSettings))
	mux.Handle("GET /clients/{name}/callbacks", hum(s.getCallbacks))
	mux.Handle("PUT /clients/{name}/callbacks", hum(s.putCallbacks))
	mux.HandleFunc("POST /unsubscribe/{id}", s.unsubscribe)

	mux.Handle("GET /admin/actors", hum(s.adminActors))
	mux.Handle("POST /admin/actor/{id}/{verb}", hum(s.adminActorVerb))
	mux.Handle("GET /admin/audit", hum(s.adminAudit))
	mux.Handle("GET /admin/stats", hum(s.adminStats))
	mux.Handle("GET /admin/version", hum(s.adminVersion))

	s.mountExecutorAPI(mux)
	for _, f := range s.extra {
		f(mux)
	}
	return s.logRequests(mux)
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.st.Ping(ctx); err != nil {
		writeProblem(w, http.StatusServiceUnavailable, "not-ready", "database: "+err.Error())
		return
	}
	if s.cfg.Ready != nil {
		if err := s.cfg.Ready(ctx); err != nil {
			writeProblem(w, http.StatusServiceUnavailable, "not-ready", err.Error())
			return
		}
	}
	_, _ = io.WriteString(w, "ready\n")
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		r = r.WithContext(s.cfg.Logger.WithContext(r.Context()))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if w.Header().Get("Cache-Control") == "" {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(sw, r)
		ev := s.cfg.Logger.Debug()
		if sw.status == http.StatusUnauthorized || sw.status == http.StatusForbidden {
			ev = s.cfg.Logger.Info().Str("event", "auth.denied")
		}
		ev.Str("method", r.Method).Str("path", r.URL.Path).Int("status", sw.status).
			Dur("dur", time.Since(start)).Msg("http")
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }

// Flush supports streaming handlers.
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap exposes the underlying writer to http.ResponseController.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) kinds(kinds ...auth.Kind) func(http.HandlerFunc) http.Handler {
	return func(h http.HandlerFunc) http.Handler { return s.authed(h, false, kinds...) }
}

// Authed wraps h with bearer-token authentication for the given kinds;
// pending principals are refused unless allowPending.
func (s *Server) Authed(h http.HandlerFunc, allowPending bool, kinds ...auth.Kind) http.Handler {
	return s.authed(h, allowPending, kinds...)
}

func (s *Server) authed(h http.HandlerFunc, allowPending bool, kinds ...auth.Kind) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="approval"`)
			writeProblem(w, http.StatusUnauthorized, "unauthorized", "")
			return
		}
		p, err := s.st.Authenticate(r.Context(), strings.TrimSpace(tok))
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="approval", error="invalid_token"`)
			writeProblem(w, http.StatusUnauthorized, "unauthorized", "")
			return
		}
		if !slices.Contains(kinds, p.Kind) {
			writeProblem(w, http.StatusForbidden, "forbidden", fmt.Sprintf("not available to %s tokens", p.Kind))
			return
		}
		if !p.Active() && !allowPending {
			writeProblem(w, http.StatusForbidden, "pending-approval", "an admin has not approved this account yet")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}

// ClientIP returns the rate-limit key for r. With TrustProxy (exactly one
// reverse proxy in front), it is the rightmost X-Forwarded-For entry: the
// one the proxy appended. Entries to its left are client-supplied.
func (s *Server) ClientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			last := xff[len(xff)-1]
			if i := strings.LastIndexByte(last, ','); i >= 0 {
				last = last[i+1:]
			}
			if ip := strings.TrimSpace(last); ip != "" {
				return limitKey(ip)
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return limitKey(r.RemoteAddr)
	}
	return limitKey(host)
}

// limitKey groups addresses for rate limits: IPv6 by /64, since one host
// commonly holds a whole /64.
func limitKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return addr.String()
}

// AllowRegistration rate-limits self-registration by source IP.
func (s *Server) AllowRegistration(r *http.Request) bool { return s.register.allow(s.ClientIP(r)) }

func readJSON(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		writeProblem(w, http.StatusBadRequest, "bad-request", err.Error())
		return false
	}
	return true
}

// ReadJSON decodes a strict JSON body or writes a 400.
func ReadJSON(w http.ResponseWriter, r *http.Request, into any) bool { return readJSON(w, r, into) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteJSON writes v with status.
func WriteJSON(w http.ResponseWriter, status int, v any) { writeJSON(w, status, v) }

func parseWait(w http.ResponseWriter, r *http.Request) (time.Duration, bool) {
	v := r.URL.Query().Get("wait")
	if v == "" {
		return 0, true
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		writeProblem(w, http.StatusBadRequest, "bad-request", "wait must be a duration such as 30s")
		return 0, false
	}
	return min(d, MaxWait), true
}

// ParseWait reads ?wait=, capped at MaxWait.
func ParseWait(w http.ResponseWriter, r *http.Request) (time.Duration, bool) { return parseWait(w, r) }

func queryInt(r *http.Request, name string) int {
	n, _ := strconv.Atoi(r.URL.Query().Get(name))
	return n
}

// RunTimers runs expiry, lapse, auto-close and pruning until ctx ends.
func (s *Server) RunTimers(ctx context.Context) {
	t := time.NewTicker(s.cfg.TimerInterval)
	defer t.Stop()
	slow := time.NewTicker(time.Hour)
	defer slow.Stop()
	grants := time.NewTicker(30 * time.Second)
	defer grants.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Tick(ctx)
		case <-grants.C:
			// Revoke alarms are due within minutes (spec §9.2).
			if err := s.st.RunGrantTimers(ctx); err != nil && !errors.Is(err, context.Canceled) {
				s.cfg.Logger.Error().Err(err).Msg("grant timers")
			}
		case <-slow.C:
			s.SlowTick(ctx)
		}
	}
}

// Tick runs expiry and lapse once.
func (s *Server) Tick(ctx context.Context) {
	if _, err := s.st.RunTimers(ctx); err != nil && !errors.Is(err, context.Canceled) {
		s.cfg.Logger.Error().Err(err).Msg("timers")
	}
}

// SlowTick runs auto-close and pruning once.
func (s *Server) SlowTick(ctx context.Context) {
	if n, err := s.st.AutoClose(ctx, s.cfg.AutoCloseAfter); err != nil {
		s.cfg.Logger.Error().Err(err).Msg("auto-close")
	} else if n > 0 {
		s.cfg.Logger.Info().Int("closed", n).Msg("auto-closed resolved requests")
	}
	if err := s.st.RunGrantTimers(ctx); err != nil {
		s.cfg.Logger.Error().Err(err).Msg("grant timers")
	}
	if err := s.st.PruneOutbox(ctx, 7*24*time.Hour); err != nil {
		s.cfg.Logger.Error().Err(err).Msg("prune outbox")
	}
	if n, err := s.st.PurgeResolved(ctx, s.cfg.ResolvedRetention); err != nil {
		s.cfg.Logger.Error().Err(err).Msg("purge resolved")
	} else if n > 0 {
		s.cfg.Logger.Info().Int("purged", n).Msg("deleted bodies of old requests")
	}
	if err := s.st.PurgeAuth(ctx); err != nil {
		s.cfg.Logger.Error().Err(err).Msg("purge sessions")
	}
	if n, err := s.st.PruneActors(ctx, s.cfg.PendingActorTTL); err != nil {
		s.cfg.Logger.Error().Err(err).Msg("prune actors")
	} else if n > 0 {
		s.cfg.Logger.Info().Int("pruned", n).Msg("pruned pending actors")
	}
}
