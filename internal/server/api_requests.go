package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/store"
)

// RequestDoc is the API form of a request: the store document plus its URL,
// the server's clock and, for workflow-backed requests, the grant.
type RequestDoc struct {
	store.Request
	URL        string    `json:"url"`
	ServerTime time.Time `json:"server_time"`
	Grant      any       `json:"grant"`
}

// GrantView returns the grant of a request for documents (set by the
// workflow layer).
type GrantView func(ctx context.Context, requestID string) (any, error)

// SetGrantView installs the grant lookup for request documents.
func (s *Server) SetGrantView(f GrantView) { s.grantView = f }

// Doc builds the API document of r.
func (s *Server) Doc(ctx context.Context, r store.Request) RequestDoc {
	d := RequestDoc{Request: r, URL: s.RequestURL(r.ID), ServerTime: s.st.Now()}
	if s.grantView != nil {
		if g, err := s.grantView(ctx, r.ID); err == nil {
			d.Grant = g
		}
	}
	return d
}

func (s *Server) docs(ctx context.Context, rs []store.Request) []RequestDoc {
	out := make([]RequestDoc, len(rs))
	for i, r := range rs {
		out[i] = s.Doc(ctx, r)
	}
	return out
}

func (s *Server) createRequest(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !s.creates.allow(p.ID) {
		writeProblem(w, http.StatusTooManyRequests, "rate-limited", "too many requests from this client")
		return
	}
	var nr store.NewRequest
	if !readJSON(w, r, &nr) {
		return
	}
	req, replayed, err := s.st.CreateRequest(r.Context(), p.ID, nr, r.Header.Get("Idempotency-Key"))
	s.created(w, r, req, replayed, err)
}

func (s *Server) created(w http.ResponseWriter, r *http.Request, req store.Request, replayed bool, err error) {
	if err != nil {
		writeErr(w, r, err)
		return
	}
	w.Header().Set("Location", "/request/"+req.ID)
	status := http.StatusCreated
	if replayed {
		status = http.StatusOK
	}
	writeJSON(w, status, s.Doc(r.Context(), req))
}

func (s *Server) fileCase(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !s.creates.allow(p.ID) {
		writeProblem(w, http.StatusTooManyRequests, "rate-limited", "too many requests")
		return
	}
	var nr store.NewRequest
	if !readJSON(w, r, &nr) {
		return
	}
	req, replayed, err := s.st.FileCase(r.Context(), p, r.PathValue("key"), nr, r.Header.Get("Idempotency-Key"))
	s.created(w, r, req, replayed, err)
}

func (s *Server) listRequests(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := queryInt(r, "limit")
	rs, err := s.st.ListRequests(r.Context(), principal(r).ID, q.Get("state"), q.Get("cursor"), limit)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	resp := map[string]any{"requests": s.docs(r.Context(), rs)}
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

// Visible loads a request and checks p may see it (spec §5.4). Anything
// else is ErrNotFound.
func (s *Server) Visible(ctx context.Context, p store.Principal, id string) (store.Request, error) {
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
		if p.Kind == auth.KindHuman && s.st.HasRole(ctx, p.ID, store.RoleViewAll) {
			return req, nil
		}
	}
	return store.Request{}, store.ErrNotFound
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
		req, err := s.Visible(r.Context(), p, id)
		if err != nil {
			writeErr(w, r, err)
			return
		}
		if wait == 0 || req.Revision > after || req.Terminal() {
			writeJSON(w, http.StatusOK, s.Doc(r.Context(), req))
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
	s.reply(w, r, req, err)
}

func (s *Server) closeRequest(w http.ResponseWriter, r *http.Request) {
	var b closeBody
	if r.ContentLength != 0 && !readJSON(w, r, &b) {
		return
	}
	req, err := s.st.CloseRequest(r.Context(), principal(r).ID, r.PathValue("id"), b.ActedOn, b.Note)
	s.reply(w, r, req, err)
}

func (s *Server) reply(w http.ResponseWriter, r *http.Request, req store.Request, err error) {
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.Doc(r.Context(), req))
}

// VoteBody is the body of POST /request/{id}/vote (spec §6.2).
type VoteBody struct {
	Choice          string       `json:"choice"` // approve | reject
	Scope           scope.Values `json:"scope,omitempty"`
	Duration        string       `json:"duration,omitempty"` // "1h", from when enough approve; "0" ends an approval now
	Until           *time.Time   `json:"until,omitempty"`    // not past this
	Note            string       `json:"note,omitempty"`
	ExpectedVoteRev int          `json:"expected_vote_rev"`
}

// VoteInput converts a vote body into store input.
func VoteInput(reqID, actorID string, b VoteBody) (store.VoteInput, error) {
	in := store.VoteInput{RequestID: reqID, ActorID: actorID, Scope: b.Scope, Until: b.Until, Note: b.Note,
		ExpectedRev: b.ExpectedVoteRev}
	switch b.Choice {
	case "approve":
		in.Approve = true
	case "reject":
	default:
		return in, errors.New(`choice must be "approve" or "reject"`)
	}
	if b.Duration != "" {
		d, err := time.ParseDuration(b.Duration)
		if err != nil {
			return in, errors.New("duration must be a duration such as 1h")
		}
		if d == 0 {
			if b.Until != nil {
				return in, errors.New(`duration "0" ends the approval now and takes no until`)
			}
			in.EndNow = true
		} else {
			in.Duration = &d
		}
	}
	return in, nil
}

func (s *Server) vote(w http.ResponseWriter, r *http.Request) {
	p, id := principal(r), r.PathValue("id")
	if p.Kind == auth.KindAgent && !s.votes.allow(p.ID) {
		writeProblem(w, http.StatusTooManyRequests, "rate-limited", "agents are limited to 60 votes a minute")
		return
	}
	var b VoteBody
	if !readJSON(w, r, &b) {
		return
	}
	in, err := VoteInput(id, p.ID, b)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "invalid", err.Error())
		return
	}
	in.AuthTime, in.MaxAuthAge = p.AuthTime, s.cfg.MaxAuthAge
	req, err := s.st.Vote(r.Context(), in)
	if errors.Is(err, store.ErrStepUp) {
		s.cfg.Metrics.Inc("approval_step_up_total", "result", "required")
		w.Header().Set("Location", s.RequestURL(id))
		writeProblem(w, http.StatusUnauthorized, "step-up-required",
			err.Error()+"; vote on the approval page, or run `approval login` again")
		return
	}
	if errors.Is(err, store.ErrEvidence) {
		w.Header().Set("Location", s.RequestURL(id))
		writeProblem(w, http.StatusUnauthorized, "verified-vote-required",
			"this workflow needs a verified approval: vote on the approval page")
		return
	}
	s.reply(w, r, req, err)
}

type delegateBody struct {
	To   string `json:"to"`
	Note string `json:"note,omitempty"`
}

func (s *Server) delegate(w http.ResponseWriter, r *http.Request) {
	var b delegateBody
	if !readJSON(w, r, &b) {
		return
	}
	req, err := s.st.Delegate(r.Context(), principal(r), r.PathValue("id"), b.To, b.Note)
	s.reply(w, r, req, err)
}

func (s *Server) escalate(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Note string `json:"note,omitempty"`
	}
	if r.ContentLength != 0 && !readJSON(w, r, &b) {
		return
	}
	req, err := s.st.Escalate(r.Context(), principal(r), r.PathValue("id"), b.Note)
	s.reply(w, r, req, err)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	out := map[string]any{"id": p.ID, "kind": p.Kind, "name": p.Name, "state": p.State}
	if p.State == "" {
		out["state"] = store.StateActive
	}
	if p.Kind == auth.KindHuman {
		roles, _ := s.st.RolesOf(r.Context(), p.ID)
		out["roles"] = roles
		if p.AuthTime != nil {
			out["auth_time"] = p.AuthTime
		}
	}
	writeJSON(w, http.StatusOK, out)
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
			writeJSON(w, http.StatusOK, map[string]any{"requests": s.docs(r.Context(), rs)})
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

func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit")
	rs, err := s.st.VoteHistory(r.Context(), principal(r).ID, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	resp := map[string]any{"requests": s.docs(r.Context(), rs)}
	if len(rs) > 0 && len(rs) == effectiveLimit(limit) {
		resp["next_cursor"] = rs[len(rs)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}
