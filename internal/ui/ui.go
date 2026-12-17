// Package ui is the web UI (spec §8): server-rendered html/template with
// vendored htmx, behind OIDC sign-in. Every notification links to the
// approval page /r/{id}; nothing is revealed before sign-in.
package ui

import (
	"bytes"
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/server"
	"github.com/deweysasser/authority-service/internal/store"
)

const maxFormBytes = 64 << 10

// Config configures the UI.
type Config struct {
	OIDC       *auth.OIDC
	SessionTTL time.Duration // default 12h
	// AutoApprove lists claim matches that make a new human active at once
	// ("groups=approvers", "hd=example.com").
	AutoApprove []string
	// BootstrapAdmin is an email (verified) or subject that becomes admin
	// at its first sign-in, once.
	BootstrapAdmin string
}

// UI is the web interface. Create it with New and Mount it on the server.
type UI struct {
	srv    *server.Server
	st     *store.Store
	cfg    Config
	log    zerolog.Logger
	pages  map[string]*template.Template
	assets map[string]asset
	secure bool // https public URL: __Host- cookie, Secure
	logins *server.Limiter
}

// New builds the UI.
func New(srv *server.Server, cfg Config) *UI {
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 12 * time.Hour
	}
	u := &UI{srv: srv, st: srv.Store(), cfg: cfg, log: srv.Logger(), assets: loadAssets(),
		secure: strings.HasPrefix(srv.PublicURL(), "https://"),
		logins: server.NewLimiter(6*time.Second, 20)}
	u.pages = parsePages(u.funcs())
	return u
}

// Mount registers the UI's routes on the server.
func (u *UI) Mount(mux *http.ServeMux) {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.fail(w, r, nil, errForbidden("cross-origin request"))
	}))
	page := func(h handler) http.Handler { return securityHeaders(cop.Handler(u.authed(h))) }
	open := func(h http.HandlerFunc) http.Handler { return securityHeaders(cop.Handler(h)) }

	mux.Handle("GET /static/{name}", open(u.handleStatic))
	mux.Handle("GET /auth/login", open(u.handleLogin))
	mux.Handle("GET /auth/callback", open(u.handleCallback))
	mux.Handle("POST /auth/logout", page(u.handleLogout))
	mux.Handle("GET /auth/cli", page(u.handleCLIPage))
	mux.Handle("POST /auth/cli", page(u.handleCLIApprove))
	mux.HandleFunc("POST /auth/cli/token", u.handleCLIToken) // API: JSON, no session

	mux.Handle("GET /{$}", page(func(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
		http.Redirect(w, r, "/inbox", http.StatusSeeOther)
		return nil
	}))
	mux.Handle("GET /inbox", page(u.handleInbox))
	mux.Handle("GET /r/{id}", page(u.handleRequest))
	mux.Handle("GET /r/{id}/panel", page(u.handlePanel))
	mux.Handle("POST /r/{id}/vote", page(u.handleVote))
	mux.Handle("POST /r/{id}/delegate", page(u.handleDelegate))
	mux.Handle("POST /r/{id}/escalate", page(u.handleEscalate))
	mux.Handle("POST /r/{id}/done", page(u.handleDone))
	mux.Handle("POST /r/{id}/retry-grant", page(u.handleRetryGrant))
	mux.Handle("GET /channels/{id}/verify", page(u.handleVerifyLink))
	u.mountPages(mux, page)
	mux.Handle("GET /unsubscribe/{id}", open(u.handleUnsubscribePage))
}

// securityHeaders sets the headers of every UI response (spec §8).
func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// reqCtx is a signed-in request.
type reqCtx struct {
	Sess    store.Session
	P       store.Principal
	Roles   []string
	CSRF    string
	Pending bool
}

func (rc *reqCtx) has(role string) bool {
	for _, r := range rc.Roles {
		if r == role || r == store.RoleAdmin {
			return true
		}
	}
	return false
}

type handler func(w http.ResponseWriter, r *http.Request, rc *reqCtx) error

func (u *UI) cookieName() string {
	if u.secure {
		return "__Host-approval"
	}
	return "approval_session"
}

func (u *UI) setSessionCookie(w http.ResponseWriter, tok string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: u.cookieName(), Value: tok, Path: "/", HttpOnly: true, Secure: u.secure,
		SameSite: http.SameSiteLaxMode, MaxAge: int(ttl.Seconds())})
}

func (u *UI) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: u.cookieName(), Value: "", Path: "/", HttpOnly: true, Secure: u.secure,
		SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

// authed resolves the session and checks CSRF on mutations. Without a
// session the browser goes through sign-in and comes back; pending humans
// see only the waiting page.
func (u *UI) authed(h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		safe := r.Method == http.MethodGet || r.Method == http.MethodHead
		if !safe {
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		}
		var tok string
		if c, err := r.Cookie(u.cookieName()); err == nil {
			tok = c.Value
		}
		sess, err := u.st.SessionByToken(r.Context(), tok)
		if err != nil {
			if !safe {
				u.fail(w, r, nil, errForbidden("your session has ended; sign in again"))
				return
			}
			http.Redirect(w, r, "/auth/login?return="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		roles, _ := u.st.RolesOf(r.Context(), sess.HumanID)
		rc := &reqCtx{Sess: sess, P: sess.Principal(), Roles: roles, CSRF: sess.CSRF, Pending: sess.State != store.StateActive}
		if !safe {
			got := r.Header.Get("X-CSRF-Token")
			if got == "" {
				got = r.PostFormValue("csrf")
			}
			if !auth.Equal(got, sess.CSRF) {
				u.fail(w, r, rc, errForbidden("missing or bad CSRF token"))
				return
			}
		}
		if rc.Pending && r.URL.Path != "/auth/logout" {
			w.WriteHeader(http.StatusForbidden)
			u.render(w, r, rc, "pending", "Waiting for approval", nil)
			return
		}
		if err := h(w, r, rc); err != nil {
			u.fail(w, r, rc, err)
		}
	})
}

// pageData is what every page template receives.
type pageData struct {
	Title  string
	Active string
	User   string
	CSRF   string
	Nav    navFlags
	CSS    string
	JS     string
	HTMX   string
	Data   any
}

type navFlags struct{ Admin, ViewAll, ActorAdmin bool }

func (u *UI) render(w http.ResponseWriter, r *http.Request, rc *reqCtx, page, title string, data any) {
	t, ok := u.pages[page]
	if !ok {
		http.Error(w, "no page "+page, http.StatusInternalServerError)
		return
	}
	pd := pageData{Title: title, Active: page, CSS: u.assetURL("style.css"), JS: u.assetURL("ui.js"),
		HTMX: u.assetURL("htmx.min.js"), Data: data}
	if rc != nil {
		pd.User, pd.CSRF = rc.P.Name, rc.CSRF
		pd.Nav = navFlags{Admin: rc.has(store.RoleAdmin), ViewAll: rc.has(store.RoleViewAll), ActorAdmin: rc.has(store.RoleActorAdmin)}
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", pd); err != nil {
		u.log.Error().Err(err).Str("page", page).Msg("render")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// renderFragment renders one named template alone (htmx swaps).
func (u *UI) renderFragment(w http.ResponseWriter, page, name string, data any) error {
	var buf bytes.Buffer
	if err := u.pages[page].ExecuteTemplate(&buf, name, data); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, err := buf.WriteTo(w)
	return err
}

// uiError is an error with a status and a message safe to show.
type uiError struct {
	status int
	msg    string
}

func (e *uiError) Error() string { return e.msg }

func errForbidden(msg string) error  { return &uiError{http.StatusForbidden, msg} }
func errBadRequest(msg string) error { return &uiError{http.StatusBadRequest, msg} }

// fail renders an error page. Store errors map as in the API: not-found
// stays opaque.
func (u *UI) fail(w http.ResponseWriter, r *http.Request, rc *reqCtx, err error) {
	status, msg := http.StatusInternalServerError, "Something went wrong."
	var ue *uiError
	switch {
	case errors.As(err, &ue):
		status, msg = ue.status, ue.msg
	case errors.Is(err, store.ErrNotFound):
		status, msg = http.StatusNotFound, "Not found."
	case errors.Is(err, store.ErrVoteConflict), errors.Is(err, store.ErrClosed), errors.Is(err, store.ErrConflict):
		status, msg = http.StatusConflict, err.Error()
	case errors.Is(err, store.ErrInvalid), errors.Is(err, store.ErrAlreadySeated), errors.Is(err, store.ErrDelegationCycle),
		errors.Is(err, store.ErrNotAccepted), errors.Is(err, store.ErrNotEnoughApprovers):
		status, msg = http.StatusUnprocessableEntity, err.Error()
	case errors.Is(err, store.ErrForbidden):
		status, msg = http.StatusForbidden, err.Error()
	case errors.Is(err, context.Canceled):
		return
	default:
		u.log.Error().Err(err).Str("path", r.URL.Path).Msg("ui error")
	}
	w.WriteHeader(status)
	u.render(w, r, rc, "error", "Error", map[string]any{"Status": status, "Message": msg})
}
