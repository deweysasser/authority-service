package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/server"
	"github.com/deweysasser/authority-service/internal/store"
)

// flowPayload rides along an OIDC round trip.
type flowPayload struct {
	// MaxAge is the step-up requirement the sign-in must meet (0: none).
	MaxAge time.Duration `json:"max_age,omitempty"`
	// Binding is the hash of the browser-binding cookie's value.
	Binding string `json:"binding"`
	// Restore is a vote form to put back after a step-up, for HumanID only.
	Restore *voteForm `json:"restore,omitempty"`
	HumanID string    `json:"human_id,omitempty"`
	// Evidence: a verified approval. The sign-in is forced fresh with
	// Nonce bound to the vote, which the callback records for RequestID.
	Evidence  bool   `json:"evidence,omitempty"`
	Nonce     string `json:"nonce,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// evidenceAuthAge is how fresh a verified approval's sign-in must be.
const evidenceAuthAge = 5 * time.Minute

// safeReturn keeps post-login redirects on this site: it rebuilds a
// path-and-query from the parsed value and refuses anything with a scheme,
// host, user info, control characters or backslashes.
func safeReturn(s string) string {
	const home = "/inbox"
	for _, c := range s {
		if c < 0x20 || c == 0x7f || c == '\\' {
			return home
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" {
		return home
	}
	p := u.EscapedPath()
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return home
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}

// flowCookie names the cookie that binds a sign-in to the browser that
// started it (login CSRF): the callback must present it.
func (u *UI) flowCookie(state string) string {
	name := "approval_flow_" + auth.S256(state)[:12]
	if u.secure {
		name = "__Host-" + name
	}
	return name
}

// startSignIn sends the browser to the IdP. maxAge > 0 is a step-up.
func (u *UI) startSignIn(w http.ResponseWriter, r *http.Request, returnTo string, p flowPayload) {
	if !u.logins.Allow(u.srv.ClientIP(r)) {
		w.WriteHeader(http.StatusTooManyRequests)
		u.render(w, r, nil, "error", "Slow down", map[string]any{"Status": 429, "Message": "Too many sign-in attempts. Wait a minute."})
		return
	}
	if u.cfg.OIDC == nil {
		u.fail(w, r, nil, &uiError{http.StatusServiceUnavailable, "Sign-in is not configured on this server (--oidc-issuer)."})
		return
	}
	state, nonce, verifier := auth.RandomString(24), auth.RandomString(24), auth.RandomString(48)
	if p.Evidence {
		nonce = p.Nonce
	}
	binding := auth.RandomString(24)
	p.Binding = auth.HashToken(binding)
	payload, _ := json.Marshal(p)
	if err := u.st.SaveFlow(r.Context(), state, store.Flow{Nonce: nonce, Verifier: verifier,
		ReturnTo: safeReturn(returnTo), Payload: payload}); err != nil {
		u.fail(w, r, nil, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: u.flowCookie(state), Value: binding, Path: "/", HttpOnly: true,
		Secure: u.secure, SameSite: http.SameSiteLaxMode, MaxAge: int(store.FlowTTL.Seconds())})
	http.Redirect(w, r, u.cfg.OIDC.AuthURL(state, nonce, verifier, p.MaxAge, p.Evidence), http.StatusSeeOther)
}

func (u *UI) handleLogin(w http.ResponseWriter, r *http.Request) {
	u.startSignIn(w, r, r.URL.Query().Get("return"), flowPayload{})
}

func (u *UI) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		u.fail(w, r, nil, errForbidden("The identity provider refused sign-in: "+e))
		return
	}
	state := q.Get("state")
	flow, err := u.st.TakeFlow(r.Context(), state)
	if err != nil {
		u.fail(w, r, nil, errBadRequest("This sign-in link has expired or was already used. Start again."))
		return
	}
	var p flowPayload
	if len(flow.Payload) > 0 {
		_ = json.Unmarshal(flow.Payload, &p)
	}
	bc, err := r.Cookie(u.flowCookie(state))
	if err != nil || p.Binding == "" || !auth.Equal(auth.HashToken(bc.Value), p.Binding) {
		u.fail(w, r, nil, errForbidden("This sign-in was started in another browser. Start again here."))
		return
	}
	http.SetCookie(w, &http.Cookie{Name: u.flowCookie(state), Value: "", Path: "/", HttpOnly: true,
		Secure: u.secure, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	id, err := u.cfg.OIDC.Exchange(r.Context(), q.Get("code"), flow.Verifier, flow.Nonce)
	if err != nil {
		u.log.Warn().Err(err).Msg("oidc callback")
		u.fail(w, r, nil, errForbidden("Sign-in failed."))
		return
	}
	now := u.st.Now()
	if p.MaxAge > 0 && !id.FreshEnough(now, p.MaxAge) {
		u.srv.Metrics().Inc("approval_step_up_total", "result", "stale")
		msg := fmt.Sprintf("The identity provider did not ask you to sign in again (last sign-in %s ago; this needs %s). Sign out of the identity provider and retry.",
			formatDuration(now.Sub(id.AuthTime)), formatDuration(p.MaxAge))
		if id.AuthTime.IsZero() {
			msg = "The identity provider did not say when you signed in (no auth_time), so a recent sign-in can't be confirmed. An administrator can turn this check off with --vote-max-auth-age 0."
		}
		u.fail(w, r, nil, errForbidden(msg))
		return
	}
	actor, err := u.st.SignInHuman(r.Context(), store.SignIn{
		Issuer: id.Issuer, Subject: id.Subject, Email: id.Email, EmailVerified: id.EmailVerified, Name: id.Name,
		PreferredUsername: id.PreferredUsername, Claims: id.Claims, AuthTime: id.AuthTime,
		AutoApprove: matchClaims(id.Claims, u.cfg.AutoApprove), Bootstrap: u.isBootstrap(id),
	})
	if err != nil {
		u.fail(w, r, nil, err)
		return
	}
	if actor.State != store.StateActive && actor.State != store.StatePending {
		u.fail(w, r, nil, errForbidden("Your account is "+actor.State+"."))
		return
	}
	if c, err := r.Cookie(u.cookieName()); err == nil {
		_ = u.st.DeleteSession(r.Context(), c.Value)
	}
	tok, _, err := u.st.CreateSession(r.Context(), actor.ID, id.AuthTime, u.cfg.SessionTTL)
	if err != nil {
		u.fail(w, r, nil, err)
		return
	}
	ev := "auth.login"
	if p.MaxAge > 0 {
		u.srv.Metrics().Inc("approval_step_up_total", "result", "ok")
		ev = "auth.step_up"
	}
	u.log.Info().Str("event", ev).Str("actor_id", actor.ID).Str("state", actor.State).
		Time("auth_time", id.AuthTime).Bool("evidence", p.Evidence).Msg(ev)
	u.setSessionCookie(w, tok, u.cfg.SessionTTL)
	ret := flow.ReturnTo
	if p.Evidence && p.Restore != nil && p.HumanID == actor.ID {
		if err := u.recordEvidenceVote(r, actor.ID, p, id); err != nil {
			p.Restore.Err = err.Error()
		} else {
			u.srv.Wake("req:" + p.RequestID)
			http.Redirect(w, r, safeReturn(ret), http.StatusSeeOther)
			return
		}
	}
	if p.Restore != nil && p.HumanID == actor.ID {
		// Put the vote form back: the human reviews and submits it again.
		key := auth.RandomString(24)
		b, _ := json.Marshal(p)
		if err := u.st.SaveFlow(r.Context(), "restore:"+key, store.Flow{Nonce: "-", Verifier: "-", Payload: b}); err == nil {
			ret += "?restore=" + url.QueryEscape(key)
		}
	}
	http.Redirect(w, r, safeReturn(ret), http.StatusSeeOther)
}

// takeRestore returns the vote form saved across a step-up, if it belongs
// to this human.
func (u *UI) takeRestore(r *http.Request, rc *reqCtx) *voteForm {
	key := r.URL.Query().Get("restore")
	if key == "" {
		return nil
	}
	f, err := u.st.TakeFlow(r.Context(), "restore:"+key)
	if err != nil {
		return nil
	}
	var p flowPayload
	if json.Unmarshal(f.Payload, &p) != nil || p.HumanID != rc.P.ID {
		return nil
	}
	return p.Restore
}

func (u *UI) isBootstrap(id auth.Identity) bool {
	b := u.cfg.BootstrapAdmin
	if b == "" {
		return false
	}
	return b == id.Subject || (id.EmailVerified && strings.EqualFold(b, id.Email))
}

// matchClaims reports whether any "claim=value" rule matches the ID token:
// a string claim equal to value, or an array claim containing it.
func matchClaims(claims json.RawMessage, rules []string) bool {
	if len(rules) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(claims, &m) != nil {
		return false
	}
	for _, rule := range rules {
		k, v, ok := strings.Cut(rule, "=")
		if !ok {
			continue
		}
		switch c := m[k].(type) {
		case string:
			if c == v {
				return true
			}
		case bool:
			if strconv.FormatBool(c) == v {
				return true
			}
		case []any:
			for _, e := range c {
				if s, ok := e.(string); ok && s == v {
					return true
				}
			}
		}
	}
	return false
}

func (u *UI) handleLogout(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if c, err := r.Cookie(u.cookieName()); err == nil {
		_ = u.st.DeleteSession(r.Context(), c.Value)
	}
	u.clearSessionCookie(w)
	u.render(w, r, nil, "signedout", "Signed out", nil)
	return nil
}

// CLI sign-in (spec §11.1): `approval login` opens /auth/cli with a PKCE
// challenge and either a loopback port or nothing (copy the code). The
// signed-in human confirms; the CLI redeems the code with its verifier.

func (u *UI) cliParams(r *http.Request) (challenge string, port int, err error) {
	challenge = r.FormValue("challenge")
	if len(challenge) < 43 || len(challenge) > 128 {
		return "", 0, errBadRequest("Missing or bad challenge. Run `approval login` again.")
	}
	if p := r.FormValue("port"); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil || port < 1024 || port > 65535 {
			return "", 0, errBadRequest("Bad port.")
		}
	}
	return challenge, port, nil
}

func (u *UI) handleCLIPage(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	challenge, port, err := u.cliParams(r)
	if err != nil {
		return err
	}
	u.render(w, r, rc, "cli", "Sign in the CLI", map[string]any{"Challenge": challenge, "Port": port})
	return nil
}

func (u *UI) handleCLIApprove(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	challenge, port, err := u.cliParams(r)
	if err != nil {
		return err
	}
	code, err := u.st.CreateCLILogin(r.Context(), rc.P.ID, challenge, rc.Sess.AuthTime)
	if err != nil {
		return err
	}
	if port > 0 {
		http.Redirect(w, r, fmt.Sprintf("http://127.0.0.1:%d/callback?code=%s", port, url.QueryEscape(code)), http.StatusSeeOther)
		return nil
	}
	u.render(w, r, rc, "cli", "Sign in the CLI", map[string]any{"Code": code})
	return nil
}

// handleCLIToken redeems a CLI code: {"code","verifier"} → {"token"}.
func (u *UI) handleCLIToken(w http.ResponseWriter, r *http.Request) {
	if !u.logins.Allow(u.srv.ClientIP(r)) {
		http.Error(w, `{"title":"rate-limited"}`, http.StatusTooManyRequests)
		return
	}
	var b struct{ Code, Verifier string }
	if !server.ReadJSON(w, r, &b) {
		return
	}
	tok, err := u.st.ExchangeCLILogin(r.Context(), b.Code, b.Verifier)
	if err != nil {
		server.WriteJSON(w, http.StatusBadRequest, map[string]string{"type": "about:blank#invalid-code",
			"title": "invalid code", "detail": "the code is wrong, used or expired; run `approval login` again"})
		return
	}
	server.WriteJSON(w, http.StatusOK, map[string]any{"token": tok, "expires_in": int(store.CLITokenTTL.Seconds())})
}

// recordEvidenceVote records a verified approval with the ID token the
// IdP just issued for it. Store.Vote checks the token's nonce matches the
// vote; the token's signature was verified by Exchange.
func (u *UI) recordEvidenceVote(r *http.Request, actorID string, p flowPayload, id auth.Identity) error {
	pr := store.Principal{Kind: "human", ID: actorID}
	req, err := u.srv.Visible(r.Context(), pr, p.RequestID)
	if err != nil {
		return err
	}
	in, err := p.Restore.input(req, actorID)
	if err != nil {
		return err
	}
	at := id.AuthTime
	in.AuthTime, in.MaxAuthAge, in.Evidence = &at, u.srv.MaxAuthAge(), id.RawIDToken
	_, err = u.st.Vote(r.Context(), in)
	var need *store.EvidenceNeeded
	switch {
	case errors.As(err, &need):
		return &uiError{http.StatusConflict, "Your vote changed since you signed in. Review it and vote again."}
	case errors.Is(err, store.ErrVoteConflict):
		return &uiError{http.StatusConflict, "Someone else changed this seat's vote while you were signing in. Review it and vote again."}
	case err != nil:
		if isUserError(err) || errors.Is(err, store.ErrEvidence) || errors.Is(err, store.ErrClosed) ||
			errors.Is(err, scope.ErrWidened) || errors.Is(err, scope.ErrDurationTooLong) {
			return err
		}
		u.log.Error().Err(err).Msg("evidence vote")
		return &uiError{http.StatusInternalServerError, "Your vote could not be recorded. Try again."}
	}
	return nil
}
