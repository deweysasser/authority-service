package server

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/rs/zerolog"

	"github.com/deweysasser/authority-service/internal/netguard"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/seal"
	"github.com/deweysasser/authority-service/internal/store"
)

// problem is an RFC 9457 problem document with a stable type slug.
type problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
}

func writeProblem(w http.ResponseWriter, status int, slug, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem{Type: slug, Title: http.StatusText(status), Status: status, Detail: detail})
}

// writeErr maps store and scope errors to problems. Unknown errors are
// logged and reported without detail.
func writeErr(w http.ResponseWriter, r *http.Request, err error) {
	type m struct {
		target error
		status int
		slug   string
	}
	for _, c := range []m{
		{store.ErrNotFound, http.StatusNotFound, "not-found"},
		{scope.ErrWidened, http.StatusUnprocessableEntity, "scope-widened"},
		{scope.ErrDurationTooLong, http.StatusUnprocessableEntity, "duration-too-long"},
		{store.ErrNotAccepted, http.StatusUnprocessableEntity, "client-not-accepted"},
		{store.ErrInvalid, http.StatusUnprocessableEntity, "invalid"},
		{store.ErrVoteConflict, http.StatusConflict, "vote-conflict"},
		{store.ErrClosed, http.StatusConflict, "closed"},
		{store.ErrConflict, http.StatusConflict, "conflict"},
		{store.ErrForbidden, http.StatusForbidden, "forbidden"},
		{store.ErrAlreadySeated, http.StatusUnprocessableEntity, "already-seated"},
		{store.ErrDelegationCycle, http.StatusUnprocessableEntity, "delegation-cycle"},
		{store.ErrNotEnoughApprovers, http.StatusUnprocessableEntity, "not-enough-approvers"},
		{store.ErrStepUp, http.StatusUnauthorized, "step-up-required"},
		{store.ErrEvidence, http.StatusUnauthorized, "verified-vote-required"},
		{store.ErrCallbackNotAllowed, http.StatusUnprocessableEntity, "callback-not-allowed"},
		{seal.ErrNoKey, http.StatusUnprocessableEntity, "no-secret-key"},
		{netguard.ErrBlocked, http.StatusUnprocessableEntity, "destination-not-allowed"},
	} {
		if errors.Is(err, c.target) {
			detail := err.Error()
			if c.target == store.ErrNotFound {
				detail = "" // never hint at why
			}
			writeProblem(w, c.status, c.slug, detail)
			return
		}
	}
	zerolog.Ctx(r.Context()).Error().Err(err).Str("path", r.URL.Path).Msg("internal error")
	writeProblem(w, http.StatusInternalServerError, "internal", "")
}
