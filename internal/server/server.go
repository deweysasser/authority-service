// Package server is the HTTP API (spec §6): a thin layer over the store
// with bearer-token authentication, problem+json errors and long-polling.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"github.com/deweysasser/approval-service/internal/auth"
	"github.com/deweysasser/approval-service/internal/scope"
	"github.com/deweysasser/approval-service/internal/store"
)

// MaxWait caps long-poll waits.
const MaxWait = 60 * time.Second

const maxBody = 64 << 10

// Config configures a Server.
type Config struct {
	Store     *store.Store
	PublicURL string // base for request URLs, e.g. https://approvals.example
	Logger    zerolog.Logger
	// TimerInterval is how often expiry and lapse run. Default 1s.
	TimerInterval time.Duration
}

// Server serves the API.
type Server struct {
	cfg Config
	st  *store.Store
	hub *hub
}

// New returns a Server.
func New(cfg Config) *Server {
	if cfg.TimerInterval <= 0 {
		cfg.TimerInterval = time.Second
	}
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	return &Server{cfg: cfg, st: cfg.Store, hub: newHub()}
}

type ctxKey struct{}

func principal(r *http.Request) store.Principal {
	p, _ := r.Context().Value(ctxKey{}).(store.Principal)
	return p
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })

	client := func(h http.HandlerFunc) http.Handler { return s.authed(h, auth.KindClient) }
	voter := func(h http.HandlerFunc) http.Handler { return s.authed(h, auth.KindHuman, auth.KindAgent) }
	anyone := func(h http.HandlerFunc) http.Handler {
		return s.authed(h, auth.KindClient, auth.KindHuman, auth.KindAgent)
	}

	mux.Handle("POST /requests", client(s.createRequest))
	mux.Handle("GET /requests", client(s.listRequests))
	mux.Handle("GET /request/{id}", anyone(s.getRequest))
	mux.Handle("POST /request/{id}/withdraw", client(s.withdraw))
	mux.Handle("POST /request/{id}/close", client(s.closeRequest))
	mux.Handle("POST /request/{id}/vote", voter(s.vote))
	mux.Handle("GET /me", anyone(s.me))
	mux.Handle("GET /me/inbox", voter(s.inbox))
	return s.logRequests(mux)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		r = r.WithContext(s.cfg.Logger.WithContext(r.Context()))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(sw, r)
		s.cfg.Logger.Debug().Str("method", r.Method).Str("path", r.URL.Path).Int("status", sw.status).
			Dur("dur", time.Since(start)).Msg("http")
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }

// authed requires a bearer token of one of kinds.
func (s *Server) authed(h http.HandlerFunc, kinds ...auth.Kind) http.Handler {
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
		allowed := false
		for _, k := range kinds {
			allowed = allowed || p.Kind == k
		}
		if !allowed {
			writeProblem(w, http.StatusForbidden, "forbidden", fmt.Sprintf("not available to %s tokens", p.Kind))
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}

func readJSON(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		writeProblem(w, http.StatusBadRequest, "bad-request", err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// RequestDoc is the API form of a request: the store document plus its URL
// and the server's clock (spec §6.1).
type RequestDoc struct {
	store.Request
	URL        string    `json:"url"`
	ServerTime time.Time `json:"server_time"`
}

func (s *Server) doc(r store.Request) RequestDoc {
	return RequestDoc{Request: r, URL: s.cfg.PublicURL + "/r/" + r.ID, ServerTime: s.st.Now()}
}

func (s *Server) docs(rs []store.Request) []RequestDoc {
	out := make([]RequestDoc, len(rs))
	for i, r := range rs {
		out[i] = s.doc(r)
	}
	return out
}

func (s *Server) createRequest(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var nr store.NewRequest
	if !readJSON(w, r, &nr) {
		return
	}
	req, replayed, err := s.st.CreateRequest(r.Context(), p.ID, nr, r.Header.Get("Idempotency-Key"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	w.Header().Set("Location", "/request/"+req.ID)
	if replayed {
		writeJSON(w, http.StatusOK, s.doc(req))
		return
	}
	keys := []string{}
	for _, st := range req.Seats {
		keys = append(keys, "actor:"+st.Assignee.ID)
	}
	s.hub.notify(keys...)
	writeJSON(w, http.StatusCreated, s.doc(req))
}

func (s *Server) listRequests(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	rs, err := s.st.ListRequests(r.Context(), principal(r).ID, q.Get("state"), q.Get("cursor"), limit)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	resp := map[string]any{"requests": s.docs(rs)}
	if len(rs) > 0 && len(rs) == effectiveLimit(limit) {
		resp["next_cursor"] = rs[len(rs)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

func effectiveLimit(n int) int {
	if n <= 0 || n > 100 {
		return 50
	}
	return n
}

// visible loads a request and checks the caller may see it (spec §5.4).
// Anything else is ErrNotFound.
func (s *Server) visible(ctx context.Context, p store.Principal, id string) (store.Request, error) {
	req, err := s.st.Request(ctx, id)
	if err != nil {
		return store.Request{}, err
	}
	switch p.Kind {
	case auth.KindClient:
		if req.Client.ID == p.ID {
			return req, nil
		}
	case auth.KindHuman, auth.KindAgent:
		if req.CanSee(p.ID) {
			return req, nil
		}
	}
	return store.Request{}, store.ErrNotFound
}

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

func (s *Server) getRequest(w http.ResponseWriter, r *http.Request) {
	p, id := principal(r), r.PathValue("id")
	wait, ok := parseWait(w, r)
	if !ok {
		return
	}
	after := 0
	if v := r.URL.Query().Get("after_revision"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeProblem(w, http.StatusBadRequest, "bad-request", "after_revision must be a non-negative integer")
			return
		}
		after = n
	}
	ch, cancel := s.hub.subscribe("req:" + id)
	defer cancel()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		req, err := s.visible(r.Context(), p, id)
		if err != nil {
			writeErr(w, r, err)
			return
		}
		if wait == 0 || req.Revision > after || req.Terminal() {
			writeJSON(w, http.StatusOK, s.doc(req))
			return
		}
		select {
		case <-ch:
		case <-deadline.C:
			wait = 0
		case <-r.Context().Done():
			return
		}
	}
}

type closeBody struct {
	ActedOn *int   `json:"acted_on,omitempty"`
	Note    string `json:"note,omitempty"`
}

func (s *Server) withdraw(w http.ResponseWriter, r *http.Request) {
	var b closeBody
	if r.ContentLength != 0 && !readJSON(w, r, &b) {
		return
	}
	req, err := s.st.Withdraw(r.Context(), principal(r).ID, r.PathValue("id"), b.Note)
	s.after(w, r, req, err)
}

func (s *Server) closeRequest(w http.ResponseWriter, r *http.Request) {
	var b closeBody
	if r.ContentLength != 0 && !readJSON(w, r, &b) {
		return
	}
	req, err := s.st.CloseRequest(r.Context(), principal(r).ID, r.PathValue("id"), b.ActedOn, b.Note)
	s.after(w, r, req, err)
}

// after writes a changed request and wakes its waiters.
func (s *Server) after(w http.ResponseWriter, r *http.Request, req store.Request, err error) {
	if err != nil {
		writeErr(w, r, err)
		return
	}
	s.hub.notify("req:" + req.ID)
	writeJSON(w, http.StatusOK, s.doc(req))
}

// VoteBody is the body of POST /request/{id}/vote (spec §6.2).
type VoteBody struct {
	Choice          string       `json:"choice"` // approve | reject
	Scope           scope.Values `json:"scope,omitempty"`
	Duration        string       `json:"duration,omitempty"` // "1h"; "0" ends an approval now
	Note            string       `json:"note,omitempty"`
	ExpectedVoteRev int          `json:"expected_vote_rev"`
}

func (s *Server) vote(w http.ResponseWriter, r *http.Request) {
	p, id := principal(r), r.PathValue("id")
	var b VoteBody
	if !readJSON(w, r, &b) {
		return
	}
	in := store.VoteInput{RequestID: id, ActorID: p.ID, Scope: b.Scope, Note: b.Note, ExpectedRev: b.ExpectedVoteRev}
	switch b.Choice {
	case "approve":
		in.Approve = true
	case "reject":
	default:
		writeProblem(w, http.StatusUnprocessableEntity, "invalid", `choice must be "approve" or "reject"`)
		return
	}
	if b.Duration != "" {
		d, err := time.ParseDuration(b.Duration)
		if err != nil {
			writeProblem(w, http.StatusUnprocessableEntity, "invalid", "duration must be a duration such as 1h")
			return
		}
		if d == 0 {
			in.EndNow = true
		} else {
			in.Duration = &d
		}
	}
	req, err := s.st.Vote(r.Context(), in)
	s.after(w, r, req, err)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	writeJSON(w, http.StatusOK, map[string]any{"id": p.ID, "kind": p.Kind, "name": p.Name})
}

func (s *Server) inbox(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	wait, ok := parseWait(w, r)
	if !ok {
		return
	}
	ch, cancel := s.hub.subscribe("actor:" + p.ID)
	defer cancel()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		rs, err := s.st.Inbox(r.Context(), p.ID)
		if err != nil {
			writeErr(w, r, err)
			return
		}
		if len(rs) > 0 || wait == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"requests": s.docs(rs)})
			return
		}
		select {
		case <-ch:
		case <-deadline.C:
			wait = 0
		case <-r.Context().Done():
			return
		}
	}
}

// RunTimers runs expiry and lapse until ctx ends.
func (s *Server) RunTimers(ctx context.Context) {
	t := time.NewTicker(s.cfg.TimerInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Tick(ctx)
		}
	}
}

// Tick runs expiry and lapse once and wakes waiters on changed requests.
func (s *Server) Tick(ctx context.Context) {
	ids, err := s.st.RunTimers(ctx)
	if err != nil && !errors.Is(err, context.Canceled) {
		s.cfg.Logger.Error().Err(err).Msg("timers")
	}
	for _, id := range ids {
		s.hub.notify("req:" + id)
	}
}
