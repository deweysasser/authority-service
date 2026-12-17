package server

import (
	"net/http"
	"strings"

	"github.com/deweysasser/authority-service/internal/store"
)

func (s *Server) listChannels(w http.ResponseWriter, r *http.Request) {
	cs, err := s.st.Channels(r.Context(), principal(r).ID)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if cs == nil {
		cs = []store.Channel{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": cs})
}

func (s *Server) createChannel(w http.ResponseWriter, r *http.Request) {
	var in store.ChannelInput
	if !readJSON(w, r, &in) {
		return
	}
	if in.Kind == store.ChanWebhook {
		if _, err := s.cfg.Guard.CheckURL(in.Address); err != nil {
			writeErr(w, r, err)
			return
		}
	}
	c, secret, err := s.st.CreateChannel(r.Context(), principal(r).ID, in)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	out := map[string]any{"channel": c}
	if secret != "" {
		out["secret"] = secret // shown once
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) updateChannel(w http.ResponseWriter, r *http.Request) {
	var in store.ChannelInput
	if !readJSON(w, r, &in) {
		return
	}
	c, err := s.st.UpdateChannel(r.Context(), principal(r).ID, r.PathValue("id"), in)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) deleteChannel(w http.ResponseWriter, r *http.Request) {
	if err := s.st.DeleteChannel(r.Context(), principal(r).ID, r.PathValue("id")); err != nil {
		writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) verifyChannel(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &b) {
		return
	}
	if err := s.st.VerifyChannel(r.Context(), principal(r).ID, r.PathValue("id"), b.Code); err != nil {
		writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) resendChannel(w http.ResponseWriter, r *http.Request) {
	if err := s.st.ResendVerification(r.Context(), principal(r).ID, r.PathValue("id")); err != nil {
		writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) testChannel(w http.ResponseWriter, r *http.Request) {
	if err := s.st.TestChannel(r.Context(), principal(r).ID, r.PathValue("id")); err != nil {
		writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ResultFYI string `json:"result_fyi"`
	}
	if !readJSON(w, r, &b) {
		return
	}
	if err := s.st.SetResultFYI(r.Context(), principal(r).ID, b.ResultFYI); err != nil {
		writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getCallbacks(w http.ResponseWriter, r *http.Request) {
	c, err := s.st.Callbacks(r.Context(), principal(r), r.PathValue("name"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) putCallbacks(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Allow  []string `json:"allow"`
		Rotate bool     `json:"rotate"`
	}
	if !readJSON(w, r, &b) {
		return
	}
	c, err := s.st.SetCallbacks(r.Context(), principal(r), r.PathValue("name"), b.Allow, b.Rotate)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// PurposeUnsubscribe is the MAC purpose of unsubscribe links.
const PurposeUnsubscribe = "unsubscribe"

// UnsubscribeURL is a channel's one-click unsubscribe link ("" without a
// secret key).
func (s *Server) UnsubscribeURL(channelID string) string {
	mac := s.st.Sealer().MAC(PurposeUnsubscribe, channelID)
	if mac == "" {
		return ""
	}
	return strings.TrimRight(s.cfg.PublicURL, "/") + "/unsubscribe/" + channelID + "?t=" + mac
}

// unsubscribe is RFC 8058 one-click: a POST with the link's MAC disables
// the channel. Mail clients send it without a session.
func (s *Server) unsubscribe(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.st.Sealer().CheckMAC(PurposeUnsubscribe, id, r.URL.Query().Get("t")) {
		writeProblem(w, http.StatusNotFound, "not-found", "")
		return
	}
	if err := s.st.DisableChannel(r.Context(), id); err != nil {
		writeErr(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("Unsubscribed. Turn the channel back on from your notification settings.\n"))
}
