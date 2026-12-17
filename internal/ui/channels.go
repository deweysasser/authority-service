package ui

import (
	"net/http"

	"github.com/deweysasser/authority-service/internal/server"
)

// handleVerifyLink confirms an email channel from the link in its
// verification message; the link only works for the channel's owner.
func (u *UI) handleVerifyLink(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := u.st.VerifyChannel(r.Context(), rc.P.ID, r.PathValue("id"), r.URL.Query().Get("code")); err != nil {
		return err
	}
	u.render(w, r, rc, "message", "Address confirmed", map[string]any{"Heading": "Address confirmed",
		"Text": "Notifications will be sent to this address."})
	return nil
}

// handleUnsubscribePage asks before unsubscribing: link scanners follow GET
// links, so only the POST (RFC 8058 one-click, or this form) acts.
func (u *UI) handleUnsubscribePage(w http.ResponseWriter, r *http.Request) {
	id, t := r.PathValue("id"), r.URL.Query().Get("t")
	if !u.st.Sealer().CheckMAC(server.PurposeUnsubscribe, id, t) {
		u.fail(w, r, nil, &uiError{http.StatusNotFound, "Not found."})
		return
	}
	u.render(w, r, nil, "unsubscribe", "Unsubscribe", map[string]any{"Action": "/unsubscribe/" + id + "?t=" + t})
}
