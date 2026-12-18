package ui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/auth/oidctest"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/server"
	"github.com/deweysasser/authority-service/internal/store"
)

// offsetClock is real time plus an adjustable offset, so the IdP (real
// time) and the store agree while tests can move the store forward.
type offsetClock struct {
	mu  sync.Mutex
	off time.Duration
}

func (c *offsetClock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return time.Now().Add(c.off) }
func (c *offsetClock) Add(d time.Duration) { c.mu.Lock(); c.off += d; c.mu.Unlock() }

type uienv struct {
	clk    *offsetClock
	t      *testing.T
	st     *store.Store
	idp    *oidctest.IdP
	base   string
	client store.Client
	logs   *lockedBuffer // every server log line, for the golden log test
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// logger writes to the test log and e.logs.
func (e *uienv) logger() zerolog.Logger {
	return zerolog.New(io.MultiWriter(zerolog.NewTestWriter(e.t), e.logs))
}

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func newEnv(t *testing.T, maxAuthAge time.Duration, opts ...func(*Config)) *uienv {
	t.Helper()
	ctx := context.Background()
	clk := &offsetClock{}
	st, err := store.Open(ctx, store.Config{Path: filepath.Join(t.TempDir(), "a.db"), Now: clk.Now})
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	_, err = st.CreateHuman(ctx, store.AdminCLI, "alice", "")
	require.NoError(t, err)
	cl, _, err := st.CreateClient(ctx, store.AdminCLI, "alice", "broker")
	require.NoError(t, err)

	idp := oidctest.New(oidctest.User{Subject: "dana-sub", Email: "dana@example.com", EmailVerified: true,
		PreferredUsername: "dana", Name: "Dana", Groups: []string{"approvers"}})
	t.Cleanup(idp.Close)

	ts := httptest.NewUnstartedServer(nil)
	base := "http://" + ts.Listener.Addr().String()
	logs := &lockedBuffer{}
	srv := server.New(server.Config{Store: st, PublicURL: base, Logger: zerolog.New(io.MultiWriter(zerolog.NewTestWriter(t), logs)),
		MaxAuthAge: maxAuthAge})
	o, err := auth.NewOIDC(ctx, auth.OIDCConfig{Issuer: idp.URL, ClientID: idp.ClientID, ClientSecret: "s",
		RedirectURL: base + "/auth/callback"})
	require.NoError(t, err)
	cfg := Config{OIDC: o, AutoApprove: []string{"groups=approvers"}}
	for _, f := range opts {
		f(&cfg)
	}
	u := New(srv, cfg)
	srv.Mount(u.Mount)
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	return &uienv{t: t, st: st, idp: idp, base: base, client: cl, clk: clk, logs: logs}
}

func (e *uienv) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Timeout: 10 * time.Second}
}

func (e *uienv) get(c *http.Client, path string) (int, string, *url.URL) {
	e.t.Helper()
	resp, err := c.Get(e.base + path)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Request.URL
}

func (e *uienv) post(c *http.Client, path string, form url.Values) (int, string, *url.URL) {
	e.t.Helper()
	resp, err := c.PostForm(e.base+path, form)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Request.URL
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrfOf(t *testing.T, page string) string {
	m := csrfRE.FindStringSubmatch(page)
	require.NotNil(t, m, "page has a CSRF token")
	return m[1]
}

// signIn signs in the IdP's current user and returns the inbox page.
func (e *uienv) signIn(c *http.Client) string {
	e.t.Helper()
	code, body, u := e.get(c, "/inbox")
	require.Equal(e.t, http.StatusOK, code, body)
	require.Equal(e.t, "/inbox", u.Path)
	return body
}

func (e *uienv) request(to ...string) store.Request {
	e.t.Helper()
	sch := scope.Schema{Fields: []scope.Field{
		{Name: "hosts", Type: scope.TypeSet, Items: []scope.Item{{Key: "db-1"}, {Key: "db-2"}}, Requested: raw([]string{"db-1", "db-2"})},
		{Name: "role", Type: scope.TypeLevel, Values: []string{"read", "write", "admin"}, Requested: raw("write")},
	}}
	req, _, err := e.st.CreateRequest(context.Background(), e.client.ID, store.NewRequest{
		To: to, Title: "Prod DB access", Question: "Allow?", Scope: store.SchemaScope(sch),
		Justification: "Ticket [OPS-1](https://tickets.example/OPS-1) <script>alert(1)</script>",
		Duration:      &scope.DurationPolicy{Requested: scope.Duration(4 * time.Hour)},
	}, "")
	require.NoError(e.t, err)
	return req
}

func TestSignInAndApproveNarrowed(t *testing.T) {
	e := newEnv(t, 0)
	ctx := context.Background()
	dana := e.browser()
	inbox := e.signIn(dana)
	assert.Contains(t, inbox, "Inbox")
	a, err := e.st.ActorByName(ctx, "dana")
	require.NoError(t, err)
	assert.Equal(t, store.StateActive, a.State, "auto-approved by groups claim")
	require.NoError(t, e.st.AcceptClient(ctx, store.AdminCLI, "dana", "broker"))

	req := e.request("dana")
	_, inbox, _ = e.get(dana, "/inbox")
	assert.Contains(t, inbox, "/r/"+req.ID)

	code, page, _ := e.get(dana, "/r/"+req.ID)
	require.Equal(t, http.StatusOK, code)
	assert.Contains(t, page, req.Code)
	assert.Contains(t, page, "&lt;https://tickets.example/OPS-1&gt;", "link targets are shown")
	assert.NotContains(t, page, "<script>alert", "justification is sanitized")

	code, page, u := e.post(dana, "/r/"+req.ID+"/vote", url.Values{"csrf": {csrfOf(t, page)}, "rev": {"0"},
		"choice": {"approve"}, "f.hosts": {"db-1"}, "f.role": {"read"}, "duration": {"1h"}, "note": {"only db-1"}})
	require.Equal(t, http.StatusOK, code, page)
	assert.Equal(t, "/r/"+req.ID, u.Path)
	got, err := e.st.Request(ctx, req.ID)
	require.NoError(t, err)
	require.NotNil(t, got.Result)
	assert.Equal(t, "approved", got.Result.Status)
	assert.JSONEq(t, `["db-1"]`, string(got.Result.Scope["hosts"]))
	assert.JSONEq(t, `"read"`, string(got.Result.Scope["role"]))
	require.NotNil(t, got.Result.ValidUntil)
	assert.WithinDuration(t, time.Now().Add(time.Hour), *got.Result.ValidUntil, time.Minute)

	// Widening is refused, and the form comes back.
	code, page, _ = e.post(dana, "/r/"+req.ID+"/vote", url.Values{"csrf": {csrfOf(t, page)}, "rev": {"1"},
		"choice": {"approve"}, "f.hosts": {"db-1"}, "f.role": {"admin"}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Contains(t, page, "Your vote was not recorded yet")

	// Someone who isn't on the panel sees nothing.
	e.idp.SetUser(oidctest.User{Subject: "eve", PreferredUsername: "eve", Groups: []string{"approvers"}})
	eve := e.browser()
	e.signIn(eve)
	code, _, _ = e.get(eve, "/r/"+req.ID)
	assert.Equal(t, http.StatusNotFound, code)
}

func TestCSRFAndHeaders(t *testing.T) {
	e := newEnv(t, 0)
	c := e.browser()
	e.signIn(c)
	resp, err := c.Get(e.base + "/inbox")
	require.NoError(t, err)
	resp.Body.Close()
	assert.Contains(t, resp.Header.Get("Content-Security-Policy"), "script-src 'self'")
	assert.Equal(t, "DENY", resp.Header.Get("X-Frame-Options"))

	code, _, _ := e.post(c, "/auth/logout", url.Values{})
	assert.Equal(t, http.StatusForbidden, code, "no CSRF token")

	r, _ := http.NewRequest("POST", e.base+"/auth/logout", strings.NewReader(""))
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err = c.Do(r)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "cross-origin")
}

func TestOpenRedirectRefused(t *testing.T) {
	e := newEnv(t, 0)
	for _, ret := range []string{"//evil.example/x", "https://evil.example", "/\\evil.example"} {
		c := e.browser()
		_, _, u := e.get(c, "/auth/login?return="+url.QueryEscape(ret))
		assert.Equal(t, "/inbox", u.Path, ret)
		assert.Equal(t, strings.TrimPrefix(e.base, "http://"), u.Host, ret)
	}
}

func TestPendingHumanSeesNothing(t *testing.T) {
	e := newEnv(t, 0)
	e.idp.SetUser(oidctest.User{Subject: "x", PreferredUsername: "stranger"})
	c := e.browser()
	code, body, _ := e.get(c, "/inbox")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "Waiting for approval")
}

func TestStepUpRestoresForm(t *testing.T) {
	e := newEnv(t, 10*time.Minute)
	ctx := context.Background()
	e.idp.SetAuthTime(time.Now().Add(-time.Hour))
	dana := e.browser()
	e.signIn(dana)
	require.NoError(t, e.st.AcceptClient(ctx, store.AdminCLI, "dana", "broker"))
	req := e.request("dana")

	_, page, _ := e.get(dana, "/r/"+req.ID)
	assert.Contains(t, page, "be asked to sign in again")
	code, page, u := e.post(dana, "/r/"+req.ID+"/vote", url.Values{"csrf": {csrfOf(t, page)}, "rev": {"0"},
		"choice": {"approve"}, "f.hosts": {"db-2"}, "f.role": {"read"}, "duration": {"requested"}, "note": {"kept"}})
	require.Equal(t, http.StatusOK, code, page)
	assert.Equal(t, "600", e.idp.LastAuthorize.Get("max_age"), "step-up asks for a fresh sign-in")
	assert.Equal(t, "/r/"+req.ID, u.Path)
	assert.NotEmpty(t, u.Query().Get("restore"))
	assert.Contains(t, page, "Your vote was not recorded yet")
	assert.Regexp(t, `value="db-2" checked`, page)
	assert.NotRegexp(t, `value="db-1" checked`, page)
	assert.Contains(t, page, ">kept</textarea>")
	got, _ := e.st.Request(ctx, req.ID)
	assert.Nil(t, got.Result, "nothing was recorded before the fresh sign-in")

	code, _, _ = e.post(dana, "/r/"+req.ID+"/vote", url.Values{"csrf": {csrfOf(t, page)}, "rev": {"0"},
		"choice": {"approve"}, "f.hosts": {"db-2"}, "f.role": {"read"}, "duration": {"requested"}})
	require.Equal(t, http.StatusOK, code)
	got, _ = e.st.Request(ctx, req.ID)
	require.NotNil(t, got.Result)
	assert.Equal(t, "approved", got.Result.Status)
}

func TestStepUpIdPIgnoresMaxAge(t *testing.T) {
	e := newEnv(t, 10*time.Minute)
	ctx := context.Background()
	e.idp.SetAuthTime(time.Now().Add(-time.Hour))
	dana := e.browser()
	e.signIn(dana)
	require.NoError(t, e.st.AcceptClient(ctx, store.AdminCLI, "dana", "broker"))
	req := e.request("dana")
	_, page, _ := e.get(dana, "/r/"+req.ID)
	e.idp.IgnoreMaxAge = true
	code, body, _ := e.post(dana, "/r/"+req.ID+"/vote", url.Values{"csrf": {csrfOf(t, page)}, "rev": {"0"},
		"choice": {"approve"}, "f.hosts": {"db-1"}, "f.role": {"read"}})
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "did not ask you to sign in again")
	got, _ := e.st.Request(ctx, req.ID)
	assert.Nil(t, got.Result)
}

func TestCLILogin(t *testing.T) {
	e := newEnv(t, 0)
	c := e.browser()
	e.signIn(c)
	verifier := auth.RandomString(32)
	code, page, _ := e.get(c, "/auth/cli?challenge="+auth.S256(verifier))
	require.Equal(t, http.StatusOK, code)
	assert.Contains(t, page, "Only continue if you just ran")
	code, page, _ = e.post(c, "/auth/cli", url.Values{"csrf": {csrfOf(t, page)}, "challenge": {auth.S256(verifier)}})
	require.Equal(t, http.StatusOK, code)
	m := regexp.MustCompile(`<code class="token">([^<]+)</code>`).FindStringSubmatch(page)
	require.NotNil(t, m)

	resp, err := http.Post(e.base+"/auth/cli/token", "application/json",
		strings.NewReader(`{"code":"`+m[1]+`","verifier":"`+verifier+`"}`))
	require.NoError(t, err)
	var out struct{ Token string }
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	r, _ := http.NewRequest("GET", e.base+"/me", nil)
	r.Header.Set("Authorization", "Bearer "+out.Token)
	resp, err = http.DefaultClient.Do(r)
	require.NoError(t, err)
	var me map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&me))
	resp.Body.Close()
	assert.Equal(t, "dana", me["name"])

	resp, err = http.Post(e.base+"/auth/cli/token", "application/json",
		strings.NewReader(`{"code":"`+m[1]+`","verifier":"`+verifier+`"}`))
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "single use")
}

func TestSignOut(t *testing.T) {
	e := newEnv(t, 0)
	c := e.browser()
	page := e.signIn(c)
	code, body, _ := e.post(c, "/auth/logout", url.Values{"csrf": {csrfOf(t, page)}})
	assert.Equal(t, http.StatusOK, code)
	assert.Contains(t, body, "Signed out")
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Get(e.base + "/inbox")
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.True(t, strings.HasPrefix(resp.Header.Get("Location"), "/auth/login"))
}

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{
		"/r/abc?restore=x":       "/r/abc?restore=x",
		"/inbox":                 "/inbox",
		"":                       "/inbox",
		"//evil.example":         "/inbox",
		"/\\evil.example":        "/inbox",
		"https://evil.example/":  "/inbox",
		"javascript:alert(1)":    "/inbox",
		"/x\r\nSet-Cookie: a=b":  "/inbox",
		"/x\tfoo":                "/inbox",
		"r/relative":             "/inbox",
		"/%2F/evil.example":      "/%2F/evil.example",
		"//user@evil.example/":   "/inbox",
		"/ok\x7f":                "/inbox",
		"/caf\u00e9?q=1#frag":    "/caf%C3%A9?q=1",
		"http:/evil.example":     "/inbox",
		"/./..//evil.example":    "/./..//evil.example",
		"/\u2028evil":            "/%E2%80%A8evil",
		"%2F%2Fevil.example/x":   "/inbox",
		"/a b":                   "/a%20b",
		"/a?next=//evil.example": "/a?next=//evil.example",
	} {
		assert.Equal(t, want, safeReturn(in), "%q", in)
	}
}

func TestLoginCSRFRefused(t *testing.T) {
	e := newEnv(t, 0)
	// The attacker starts a sign-in and stops before the callback…
	attacker := e.browser()
	attacker.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if req.URL.Path == "/auth/callback" {
			return http.ErrUseLastResponse
		}
		return nil
	}
	resp, err := attacker.Get(e.base + "/auth/login")
	require.NoError(t, err)
	resp.Body.Close()
	cb := resp.Header.Get("Location")
	require.Contains(t, cb, "/auth/callback?")
	// …and lures the victim to the callback URL.
	code, body, _ := e.get(e.browser(), strings.TrimPrefix(cb, e.base))
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "started in another browser")
}

// TestVendoredHTMX pins the embedded htmx to the release it claims to be.
func TestVendoredHTMX(t *testing.T) {
	b, err := staticFS.ReadFile("static/htmx.min.js")
	require.NoError(t, err)
	sum := sha256.Sum256(b)
	assert.Equal(t, htmxSHA256, hex.EncodeToString(sum[:]), "htmx %s", htmxVersion)
}

// TestVoteUntilForm: the "not past" field, as sent with and without ui.js.
func TestVoteUntilForm(t *testing.T) {
	e := newEnv(t, 0)
	ctx := context.Background()
	dana := e.browser()
	e.signIn(dana)
	require.NoError(t, e.st.AcceptClient(ctx, store.AdminCLI, "dana", "broker"))
	until := time.Now().UTC().Add(90 * time.Minute).Truncate(time.Minute)

	for name, fields := range map[string]url.Values{
		"plain form is UTC": {"until": {until.Format(untilInput)}},
		"ui.js sends the zone": {"until": {until.Add(5 * time.Hour).Format(untilInput)},
			"until_utc": {until.Format("2006-01-02T15:04:05.000Z07:00")}},
	} {
		req := e.request("dana")
		_, page, _ := e.get(dana, "/r/"+req.ID)
		form := url.Values{"csrf": {csrfOf(t, page)}, "rev": {"0"}, "choice": {"approve"}, "f.hosts": {"db-1"},
			"f.role": {"read"}, "duration": {"requested"}}
		for k, v := range fields {
			form[k] = v
		}
		code, page, _ := e.post(dana, "/r/"+req.ID+"/vote", form)
		require.Equal(t, http.StatusOK, code, page)
		got, err := e.st.Request(ctx, req.ID)
		require.NoError(t, err)
		assert.Equal(t, until, *got.Result.ValidUntil, name)
	}

	// A refused form comes back with its time.
	req := e.request("dana")
	_, page, _ := e.get(dana, "/r/"+req.ID)
	code, page, _ := e.post(dana, "/r/"+req.ID+"/vote", url.Values{"csrf": {csrfOf(t, page)}, "rev": {"0"},
		"choice": {"approve"}, "f.hosts": {"db-1"}, "f.role": {"read"}, "duration": {"9h"}, "until": {until.Format(untilInput)}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Contains(t, page, `value="`+until.Format(untilInput)+`"`)
	assert.Contains(t, page, `data-utc="`+until.Format(time.RFC3339)+`"`)
}
