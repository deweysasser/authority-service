package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/store"
	"github.com/deweysasser/authority-service/internal/workflow"
)

// MaxGrantPage bounds one page of GET /executor/{id}/grants.
const MaxGrantPage = 500

func (s *Server) mountExecutorAPI(mux *http.ServeMux) {
	ex := s.kinds(auth.KindExecutor)
	hum := s.kinds(auth.KindHuman)
	voter := s.kinds(auth.KindHuman, auth.KindAgent)

	mux.HandleFunc("POST /executors", s.registerExecutor)
	mux.Handle("POST /executor/{id}/tasks", ex(s.claimTask))
	mux.Handle("GET /executor/{id}/grants", ex(s.executorGrants))
	mux.Handle("POST /lease/{id}/heartbeat", ex(s.heartbeat))
	mux.Handle("PUT /lease/{id}/result", ex(s.leaseResult))
	mux.Handle("POST /lease/{id}/failure", ex(s.leaseFailure))

	mux.Handle("GET /request/{id}/artifact", voter(s.artifact))
	mux.Handle("POST /request/{id}/relinquish", voter(s.relinquish))
	mux.Handle("POST /request/{id}/retry-grant", voter(s.retryGrant))

	mux.Handle("GET /workflows", s.kinds(auth.KindHuman, auth.KindAgent, auth.KindClient)(s.listWorkflows))
	mux.Handle("PUT /admin/workflows/{name}", hum(s.putWorkflow))
	mux.Handle("GET /admin/executors", hum(s.adminExecutors))
	mux.Handle("POST /admin/executor/{id}/{verb}", hum(s.adminExecutorVerb))
}

// grantDoc is a request document's "grant".
func (s *Server) grantDoc(ctx context.Context, requestID string) (any, error) {
	g, err := s.st.GrantFor(ctx, requestID)
	if err != nil {
		return nil, err
	}
	return g, nil
}

func (s *Server) registerExecutor(w http.ResponseWriter, r *http.Request) {
	if !s.AllowRegistration(r) {
		writeProblem(w, http.StatusTooManyRequests, "rate-limited", "too many registrations from this address")
		return
	}
	var b struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !readJSON(w, r, &b) {
		return
	}
	e, tok, err := s.st.RegisterExecutor(r.Context(), b.Name, b.Description)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": e.ID, "name": e.Name, "token": tok, "state": e.State})
}

func (s *Server) ownExecutor(w http.ResponseWriter, r *http.Request) bool {
	if r.PathValue("id") != principal(r).ID {
		writeErr(w, r, store.ErrNotFound)
		return false
	}
	return true
}

// claimTask leases the next task, waiting up to ?wait= for one (spec §9.6).
func (s *Server) claimTask(w http.ResponseWriter, r *http.Request) {
	if !s.ownExecutor(w, r) {
		return
	}
	wait, ok := parseWait(w, r)
	if !ok {
		return
	}
	var b struct {
		Instances []string `json:"instances"`
		Version   string   `json:"version"`
	}
	if r.ContentLength != 0 && !readJSON(w, r, &b) {
		return
	}
	p := principal(r)
	ch, cancel := s.hub.subscribe("grants")
	defer cancel()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		t, err := s.st.ClaimTask(r.Context(), p.ID, b.Version, b.Instances)
		if err != nil {
			writeErr(w, r, err)
			return
		}
		if t != nil {
			s.cfg.Logger.Info().Str("event", "grant.task").Str("kind", t.Kind).Str("instance", t.Instance).
				Str("grant", t.GrantID).Str("executor", p.Name).Msg("leased")
			writeJSON(w, http.StatusOK, t)
			return
		}
		if wait == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		select {
		case <-ch:
		case <-deadline.C:
			wait = 0
		case <-time.After(5 * time.Second): // backoff and lease expiry are time-based
		case <-r.Context().Done():
			return
		}
	}
}

func leaseErr(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrLeaseGone) {
		writeProblem(w, http.StatusGone, "lease-gone", "the lease expired or was taken over")
		return
	}
	writeErr(w, r, err)
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	exp, err := s.st.Heartbeat(r.Context(), principal(r).ID, r.PathValue("id"))
	if err != nil {
		leaseErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"expires_at": exp})
}

func (s *Server) leaseResult(w http.ResponseWriter, r *http.Request) {
	var out workflow.Outcome
	if !readJSON(w, r, &out) {
		return
	}
	if err := s.st.CompleteTask(r.Context(), principal(r).ID, r.PathValue("id"), out); err != nil {
		leaseErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) leaseFailure(w http.ResponseWriter, r *http.Request) {
	var f workflow.Failure
	if !readJSON(w, r, &f) {
		return
	}
	if err := s.st.FailTask(r.Context(), principal(r).ID, r.PathValue("id"), f); err != nil {
		leaseErr(w, r, err)
		return
	}
	s.cfg.Logger.Warn().Str("event", "grant.task_failed").Str("lease", r.PathValue("id")).Bool("retryable", f.Retryable).
		Msg("task failed")
	w.WriteHeader(http.StatusNoContent)
}

// executorGrants lists an instance's live grants, one page at a time;
// next_cursor is absent on the last page.
func (s *Server) executorGrants(w http.ResponseWriter, r *http.Request) {
	if !s.ownExecutor(w, r) {
		return
	}
	limit := queryInt(r, "limit")
	if limit <= 0 || limit > MaxGrantPage {
		limit = MaxGrantPage
	}
	gs, err := s.st.ActiveGrants(r.Context(), principal(r).ID, r.URL.Query().Get("instance"), r.URL.Query().Get("cursor"), limit)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	resp := map[string]any{"grants": gs}
	if len(gs) == limit {
		resp["next_cursor"] = gs[len(gs)-1].GrantID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) artifact(w http.ResponseWriter, r *http.Request) {
	a, err := s.st.Artifact(r.Context(), principal(r), r.PathValue("id"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"artifact": a})
}

func (s *Server) relinquish(w http.ResponseWriter, r *http.Request) {
	req, err := s.st.Relinquish(r.Context(), principal(r), r.PathValue("id"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.Doc(r.Context(), req))
}

func (s *Server) retryGrant(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if err := s.st.RetryGrant(r.Context(), p, s.st.HasRole(r.Context(), p.ID, store.RoleAdmin), r.PathValue("id")); err != nil {
		writeErr(w, r, err)
		return
	}
	req, err := s.st.Request(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.Doc(r.Context(), req))
}

func (s *Server) listWorkflows(w http.ResponseWriter, r *http.Request) {
	is, err := s.st.Instances(r.Context())
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if is == nil {
		is = []store.Instance{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"workflows": is})
}

func (s *Server) putWorkflow(w http.ResponseWriter, r *http.Request) {
	if !s.requireRole(w, r, store.RoleAdmin) {
		return
	}
	var in store.InstanceInput
	if !readJSON(w, r, &in) {
		return
	}
	i, err := s.st.PutInstance(r.Context(), principal(r).By(), r.PathValue("name"), in)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, i)
}

func (s *Server) adminExecutors(w http.ResponseWriter, r *http.Request) {
	if !s.requireRole(w, r, store.RoleAdmin) {
		return
	}
	es, err := s.st.Executors(r.Context())
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if es == nil {
		es = []store.ExecutorInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"executors": es})
}

func (s *Server) adminExecutorVerb(w http.ResponseWriter, r *http.Request) {
	if !s.requireRole(w, r, store.RoleAdmin) {
		return
	}
	var b struct {
		Groups []string `json:"groups"`
	}
	if r.ContentLength != 0 && !readJSON(w, r, &b) {
		return
	}
	e, err := s.st.SetExecutor(r.Context(), principal(r).By(), r.PathValue("id"), r.PathValue("verb"), b.Groups)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}
