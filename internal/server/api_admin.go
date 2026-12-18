package server

import (
	"net/http"
	"slices"
	"strconv"

	"github.com/deweysasser/authority-service/internal/store"
)

type registerBody struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Operator    string `json:"operator"`
}

// registerAgent is unauthenticated: it creates a pending agent and returns
// its token once (spec §5.2).
func (s *Server) registerAgent(w http.ResponseWriter, r *http.Request) {
	if !s.AllowRegistration(r) {
		writeProblem(w, http.StatusTooManyRequests, "rate-limited", "too many registrations from this address")
		return
	}
	var b registerBody
	if !readJSON(w, r, &b) {
		return
	}
	a, tok, err := s.st.RegisterAgent(r.Context(), b.Name, b.Description, b.Operator)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": a.ID, "name": a.Name, "token": tok, "state": a.State})
}

// requireRole writes 404 (not 403: admin endpoints don't exist for others)
// unless the caller holds role.
func (s *Server) requireRole(w http.ResponseWriter, r *http.Request, role string) bool {
	if s.st.HasRole(r.Context(), principal(r).ID, role) {
		return true
	}
	writeErr(w, r, store.ErrNotFound)
	return false
}

func (s *Server) adminActors(w http.ResponseWriter, r *http.Request) {
	if !s.requireRole(w, r, store.RoleActorAdmin) {
		return
	}
	limit := queryInt(r, "limit")
	as, err := s.st.ListActors(r.Context(), r.URL.Query().Get("state"), r.URL.Query().Get("cursor"), limit)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	resp := map[string]any{"actors": as}
	if lim := max(limit, 0); len(as) > 0 && len(as) == effectiveActorLimit(lim) {
		resp["next_cursor"] = as[len(as)-1].Name
	}
	writeJSON(w, http.StatusOK, resp)
}

func effectiveActorLimit(n int) int {
	if n <= 0 || n > 500 {
		return 100
	}
	return n
}

func (s *Server) adminActorVerb(w http.ResponseWriter, r *http.Request) {
	if !s.requireRole(w, r, store.RoleActorAdmin) {
		return
	}
	verb := r.PathValue("verb")
	if !slices.Contains([]string{"approve", "reject", "suspend", "resume"}, verb) {
		writeErr(w, r, store.ErrNotFound)
		return
	}
	p, target := principal(r), r.PathValue("id")
	if target == p.ID {
		writeProblem(w, http.StatusForbidden, "forbidden", "you cannot change your own state")
		return
	}
	// Only an admin may act on an admin.
	if s.st.HasRole(r.Context(), target, store.RoleAdmin) && !s.st.HasRole(r.Context(), p.ID, store.RoleAdmin) {
		writeProblem(w, http.StatusForbidden, "forbidden", "only an admin may change an admin's state")
		return
	}
	a, err := s.st.SetActorState(r.Context(), p.By(), target, verb)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) adminAudit(w http.ResponseWriter, r *http.Request) {
	if !s.requireRole(w, r, store.RoleViewAll) {
		return
	}
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("cursor"), 10, 64)
	es, next, err := s.st.AuditPage(r.Context(), q.Get("action"), q.Get("target"), before, queryInt(r, "limit"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	resp := map[string]any{"entries": es}
	if next > 0 {
		resp["next_cursor"] = strconv.FormatInt(next, 10)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) adminStats(w http.ResponseWriter, r *http.Request) {
	if !s.requireRole(w, r, store.RoleViewAll) {
		return
	}
	st, err := s.st.Stats(r.Context())
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) adminVersion(w http.ResponseWriter, r *http.Request) {
	if !s.requireRole(w, r, store.RoleViewAll) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"version": s.cfg.Version})
}
