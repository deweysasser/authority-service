package server

import (
	"net/http"

	"github.com/deweysasser/authority-service/internal/store"
)

func (s *Server) listStanding(w http.ResponseWriter, r *http.Request) {
	sts, err := s.st.ListStanding(r.Context(), principal(r))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if sts == nil {
		sts = []store.StandingRequest{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"standing": sts})
}

func (s *Server) getStanding(w http.ResponseWriter, r *http.Request) {
	sts, err := s.st.ListStanding(r.Context(), principal(r))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	for _, st := range sts {
		if st.Key == r.PathValue("key") {
			writeJSON(w, http.StatusOK, st)
			return
		}
	}
	writeErr(w, r, store.ErrNotFound)
}

func (s *Server) createStanding(w http.ResponseWriter, r *http.Request) {
	var in store.StandingInput
	if !readJSON(w, r, &in) {
		return
	}
	st, err := s.st.CreateStanding(r.Context(), principal(r), in)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, st)
}

func (s *Server) updateStanding(w http.ResponseWriter, r *http.Request) {
	var in store.StandingInput
	if !readJSON(w, r, &in) {
		return
	}
	st, err := s.st.UpdateStanding(r.Context(), principal(r), r.PathValue("key"), in)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) archiveStanding(w http.ResponseWriter, r *http.Request) {
	if err := s.st.ArchiveStanding(r.Context(), principal(r), r.PathValue("key")); err != nil {
		writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listDelegations(w http.ResponseWriter, r *http.Request) {
	ds, err := s.st.Delegations(r.Context(), principal(r).ID)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if ds == nil {
		ds = []store.Delegation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"delegations": ds})
}

type standingDelegationBody struct {
	Standing string `json:"standing"`
	To       string `json:"to"`
	Note     string `json:"note,omitempty"`
}

func (s *Server) createDelegation(w http.ResponseWriter, r *http.Request) {
	var b standingDelegationBody
	if !readJSON(w, r, &b) {
		return
	}
	d, err := s.st.DelegateStanding(r.Context(), principal(r), b.Standing, b.To, b.Note)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) revokeDelegation(w http.ResponseWriter, r *http.Request) {
	if err := s.st.RevokeDelegation(r.Context(), principal(r), r.PathValue("id")); err != nil {
		writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
