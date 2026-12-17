package onecli

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/workflow"
)

const testToken = "oc_key_s3cr3t"

// fakeOneCLI implements the slice of the OneCLI management API the type
// uses (docs/research/onecli.md).
type fakeOneCLI struct {
	mu       sync.Mutex
	sessions map[string]*fakeSession
	pageSize int
	calls    []string
	failPut  int // status to return for PUTs, if non-zero
}

type fakeSession struct {
	status   string
	services map[string]bool
}

func newFake() *fakeOneCLI {
	return &fakeOneCLI{sessions: map[string]*fakeSession{}, pageSize: 2}
}

func (f *fakeOneCLI) add(id, status string, svcs ...string) {
	s := &fakeSession{status: status, services: map[string]bool{}}
	for _, v := range svcs {
		s.services[v] = true
	}
	f.sessions[id] = s
}

func (f *fakeOneCLI) services(id string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[id]
	if !ok {
		return nil
	}
	var out []string
	for k := range s.services {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func jsonErr(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code, "message": code, "requestId": "req_1"}})
}

func (f *fakeOneCLI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		jsonErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != "v2" || parts[1] != "agent-sessions" {
		jsonErr(w, http.StatusNotFound, "not_found")
		return
	}
	switch {
	case len(parts) == 2 && r.Method == http.MethodGet:
		f.list(w, r)
	case len(parts) == 3 && r.Method == http.MethodGet:
		s, ok := f.sessions[parts[2]]
		if !ok {
			jsonErr(w, http.StatusNotFound, "not_found")
			return
		}
		var svcs []map[string]string
		for _, k := range slices.Sorted(maps.Keys(s.services)) {
			svcs = append(svcs, map[string]string{"id": k, "kind": "api_key", "name": "n-" + k})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": parts[2], "status": s.status, "services": svcs})
	case len(parts) == 5 && parts[3] == "services" && r.Method == http.MethodPut:
		if f.failPut != 0 {
			jsonErr(w, f.failPut, "boom "+r.Header.Get("Authorization"))
			return
		}
		s, ok := f.sessions[parts[2]]
		if !ok {
			jsonErr(w, http.StatusNotFound, "not_found")
			return
		}
		if s.status == "ended" {
			jsonErr(w, http.StatusConflict, "session_ended")
			return
		}
		s.services[parts[4]] = true
		w.WriteHeader(http.StatusNoContent)
	case len(parts) == 5 && parts[3] == "services" && r.Method == http.MethodDelete:
		if s, ok := f.sessions[parts[2]]; ok {
			delete(s.services, parts[4])
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		jsonErr(w, http.StatusMethodNotAllowed, "method")
	}
}

// list pages through sessions sorted by id; the cursor is the next index.
func (f *fakeOneCLI) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	svc := q.Get("service")
	var ids []string
	for _, id := range slices.Sorted(maps.Keys(f.sessions)) {
		if svc == "" || f.sessions[id].services[svc] {
			ids = append(ids, id)
		}
	}
	start := 0
	if c := q.Get("cursor"); c != "" {
		start, _ = strconv.Atoi(strings.TrimPrefix(c, "c"))
	}
	end := min(start+f.pageSize, len(ids))
	var data []map[string]any
	for _, id := range ids[start:end] {
		data = append(data, map[string]any{"id": id, "status": f.sessions[id].status})
	}
	var next any
	if end < len(ids) {
		next = fmt.Sprintf("c%d", end)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "nextCursor": next})
}

type fixture struct {
	o     *OneCLI
	fake  *fakeOneCLI
	cfg   string
	state string
}

func (f *fixture) reopen(t *testing.T) {
	t.Helper()
	o, err := New(workflow.Env{
		Instance: "onecli-access",
		Decode:   func(v any) error { return yaml.Unmarshal([]byte(f.cfg), v) },
		StateDir: f.state,
	})
	require.NoError(t, err)
	f.o = o
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	fake := newFake()
	fake.add("ses_bot", "live")
	fake.add("ses_other", "live")
	fake.add("ses_ended", "ended")
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	tok := filepath.Join(dir, "onecli.key")
	require.NoError(t, os.WriteFile(tok, []byte(testToken+"\n"), 0o600))
	cfg := fmt.Sprintf(`url: %s
allow_http: true
token_file: %q
timeout: 5s
services: {stripe: svc_stripe, github: svc_github, aws: svc_aws}
sessions: {release-bot: ses_bot, other-bot: ses_other, old-bot: ses_ended}
`, srv.URL, tok)
	f := &fixture{fake: fake, cfg: cfg, state: filepath.Join(dir, "state")}
	f.reopen(t)
	return f
}

func task(t *testing.T, id, requester string, secrets ...string) workflow.Task {
	b, err := json.Marshal(secrets)
	require.NoError(t, err)
	vu := time.Now().Add(time.Hour)
	return workflow.Task{Kind: workflow.KindGrant, GrantID: id, RequestID: "r-" + id, Instance: "onecli-access",
		Type: TypeName, Scope: scope.Values{"secrets": b}, ValidUntil: &vu,
		Requester: workflow.Requester{Name: requester, Kind: "agent"}}
}

func TestGrantUpdateRevoke(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	assert.Equal(t, workflow.Caps{NativeExpiry: false, EarlyEnd: workflow.EarlyEndYes}, f.o.Caps())

	tk := task(t, "g1", "release-bot", "stripe", "github")
	out, err := f.o.Grant(ctx, tk)
	require.NoError(t, err)
	assert.JSONEq(t, `{"session":"ses_bot","services":["svc_github","svc_stripe"]}`, string(out.Installed))
	assert.Equal(t, []string{"svc_github", "svc_stripe"}, f.fake.services("ses_bot"))
	assert.NotContains(t, out.Details+out.Artifact+string(out.Installed), testToken)

	// Idempotent.
	out, err = f.o.Grant(ctx, tk)
	require.NoError(t, err)
	assert.Equal(t, []string{"svc_github", "svc_stripe"}, f.fake.services("ses_bot"))

	up := task(t, "g1", "release-bot", "stripe", "aws")
	up.Kind = workflow.KindUpdate
	up.Installed = out.Installed
	out, err = f.o.Update(ctx, up)
	require.NoError(t, err)
	assert.Equal(t, []string{"svc_aws", "svc_stripe"}, f.fake.services("ses_bot"))

	// Deadline-style revoke from Installed alone, on a fresh instance with
	// an empty ledger.
	f.state = t.TempDir()
	f.reopen(t)
	rv := workflow.Task{GrantID: "g1", Instance: "onecli-access", Installed: out.Installed}
	require.NoError(t, f.o.Revoke(ctx, rv))
	require.NoError(t, f.o.Revoke(ctx, rv))
	assert.Empty(t, f.fake.services("ses_bot"))
}

func TestRevokeKeepsServiceSharedWithAnotherGrant(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a, err := f.o.Grant(ctx, task(t, "a", "release-bot", "stripe", "github"))
	require.NoError(t, err)
	_, err = f.o.Grant(ctx, task(t, "b", "release-bot", "stripe"))
	require.NoError(t, err)
	require.NoError(t, f.o.Revoke(ctx, workflow.Task{GrantID: "a", Installed: a.Installed}))
	assert.Equal(t, []string{"svc_stripe"}, f.fake.services("ses_bot"))
}

func TestLocalLimitsArePermanent(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cases := map[string]workflow.Task{
		"unmapped requester": task(t, "g1", "mallory", "stripe"),
		"unknown secret":     task(t, "g1", "release-bot", "stripe", "prod-db"),
		"no secrets":         task(t, "g1", "release-bot"),
		"ended session":      task(t, "g1", "old-bot", "stripe"),
	}
	for name, tk := range cases {
		_, err := f.o.Grant(ctx, tk)
		require.Error(t, err, name)
		assert.True(t, workflow.IsPermanent(err), "%s: %v", name, err)
	}
	assert.Empty(t, f.fake.services("ses_bot"))
}

func TestErrorsNeverCarryToken(t *testing.T) {
	f := newFixture(t)
	f.fake.failPut = http.StatusInternalServerError
	_, err := f.o.Grant(context.Background(), task(t, "g1", "release-bot", "stripe"))
	require.Error(t, err)
	assert.False(t, workflow.IsPermanent(err))
	assert.Contains(t, err.Error(), "HTTP 500")
	assert.NotContains(t, err.Error(), testToken)
}

func TestRevokeIgnoresForeignInstalled(t *testing.T) {
	f := newFixture(t)
	f.fake.mu.Lock()
	f.fake.add("ses_foreign", "live", "svc_stripe")
	f.fake.sessions["ses_bot"].services["svc_unlisted"] = true
	f.fake.mu.Unlock()
	ctx := context.Background()
	in := `{"session":"ses_foreign","services":["svc_stripe"]}`
	require.NoError(t, f.o.Revoke(ctx, workflow.Task{GrantID: "x", Installed: json.RawMessage(in)}))
	in = `{"session":"ses_bot","services":["svc_unlisted"]}`
	require.NoError(t, f.o.Revoke(ctx, workflow.Task{GrantID: "x", Installed: json.RawMessage(in)}))
	assert.Equal(t, []string{"svc_stripe"}, f.fake.services("ses_foreign"))
	assert.Equal(t, []string{"svc_unlisted"}, f.fake.services("ses_bot"))
}

func TestReconcile(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	// Enough sessions holding an allow-listed service to need several pages.
	f.fake.mu.Lock()
	for i := range 5 {
		f.fake.add(fmt.Sprintf("ses_x%d", i), "live", "svc_aws")
	}
	f.fake.mu.Unlock()

	_, err := f.o.Grant(ctx, task(t, "live", "release-bot", "stripe"))
	require.NoError(t, err)
	_, err = f.o.Grant(ctx, task(t, "gone", "other-bot", "github"))
	require.NoError(t, err)
	// Planted by hand on a mapped session: owned, so removed.
	f.fake.mu.Lock()
	f.fake.sessions["ses_bot"].services["svc_aws"] = true
	f.fake.sessions["ses_bot"].services["svc_unlisted"] = true
	f.fake.mu.Unlock()

	removed, err := f.o.Reconcile(ctx, map[string]bool{"live": true})
	require.NoError(t, err)
	assert.Equal(t, []string{"gone"}, removed)
	assert.Equal(t, []string{"svc_stripe", "svc_unlisted"}, f.fake.services("ses_bot"))
	assert.Empty(t, f.fake.services("ses_other"))
	// Unmapped sessions are not this executor's.
	assert.Equal(t, []string{"svc_aws"}, f.fake.services("ses_x4"))

	// Listing followed every page.
	var pages int
	for _, c := range f.fake.calls {
		if strings.HasPrefix(c, "GET /v2/agent-sessions?") && strings.Contains(c, "service=svc_aws") {
			pages++
		}
	}
	assert.Equal(t, 3, pages, "6 sessions hold svc_aws at 2 per page")

	removed, err = f.o.Reconcile(ctx, map[string]bool{"live": true})
	require.NoError(t, err)
	assert.Empty(t, removed)
	assert.Equal(t, []string{"svc_stripe", "svc_unlisted"}, f.fake.services("ses_bot"))
}

func TestPaginationErrorFailsReconcile(t *testing.T) {
	// A server that loops on the same cursor must not yield a partial list.
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/agent-sessions" {
			n++
			_, _ = w.Write([]byte(`{"data":[{"id":"ses_bot"}],"nextCursor":"same"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"ses_bot","services":[]}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	tok := filepath.Join(dir, "k")
	require.NoError(t, os.WriteFile(tok, []byte(testToken), 0o600))
	cfg := fmt.Sprintf("url: %s\nallow_http: true\ntoken_file: %q\nservices: {a: svc_a}\nsessions: {b: ses_bot}\n", srv.URL, tok)
	o, err := New(workflow.Env{StateDir: dir, Decode: func(v any) error { return yaml.Unmarshal([]byte(cfg), v) }})
	require.NoError(t, err)
	_, err = o.Reconcile(context.Background(), nil)
	assert.ErrorContains(t, err, "repeated")
}

func TestNoRedirects(t *testing.T) {
	var hit bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = r.Header.Get("Authorization") != ""
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	dir := t.TempDir()
	tok := filepath.Join(dir, "k")
	require.NoError(t, os.WriteFile(tok, []byte(testToken), 0o600))
	cfg := fmt.Sprintf("url: %s\nallow_http: true\ntoken_file: %q\nservices: {a: svc_a}\nsessions: {b: ses_bot}\n", srv.URL, tok)
	o, err := New(workflow.Env{StateDir: dir, Decode: func(v any) error { return yaml.Unmarshal([]byte(cfg), v) }})
	require.NoError(t, err)
	_, err = o.Grant(context.Background(), task(t, "g", "b", "a"))
	require.Error(t, err)
	assert.False(t, hit)
}

func TestConfigValidation(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "k")
	require.NoError(t, os.WriteFile(tok, []byte(testToken), 0o600))
	loose := filepath.Join(dir, "loose")
	require.NoError(t, os.WriteFile(loose, []byte(testToken), 0o644))
	require.NoError(t, os.Chmod(loose, 0o644))
	empty := filepath.Join(dir, "empty")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	base := "services: {a: svc_a}\nsessions: {b: ses_b}\n"
	cases := map[string]string{
		"no url":          fmt.Sprintf("token_file: %q\n", tok) + base,
		"http":            fmt.Sprintf("url: http://x\ntoken_file: %q\n", tok) + base,
		"userinfo":        fmt.Sprintf("url: https://u:p@x\ntoken_file: %q\n", tok) + base,
		"no token file":   "url: https://x\n" + base,
		"missing token":   fmt.Sprintf("url: https://x\ntoken_file: %q\n", filepath.Join(dir, "none")) + base,
		"empty token":     fmt.Sprintf("url: https://x\ntoken_file: %q\n", empty) + base,
		"no services":     fmt.Sprintf("url: https://x\ntoken_file: %q\nsessions: {b: ses_b}\n", tok),
		"no sessions":     fmt.Sprintf("url: https://x\ntoken_file: %q\nservices: {a: svc_a}\n", tok),
		"bad service id":  fmt.Sprintf("url: https://x\ntoken_file: %q\nservices: {a: \"../x\"}\nsessions: {b: ses_b}\n", tok),
		"bad session id":  fmt.Sprintf("url: https://x\ntoken_file: %q\nservices: {a: svc_a}\nsessions: {b: \"a/b\"}\n", tok),
		"bad timeout":     fmt.Sprintf("url: https://x\ntoken_file: %q\ntimeout: soon\n", tok) + base,
		"missing ca_file": fmt.Sprintf("url: https://x\ntoken_file: %q\nca_file: /nonexistent\n", tok) + base,
	}
	if runtime.GOOS != "windows" {
		cases["loose token"] = fmt.Sprintf("url: https://x\ntoken_file: %q\n", loose) + base
	}
	for name, cfg := range cases {
		_, err := workflow.New(TypeName, workflow.Env{StateDir: t.TempDir(), Decode: func(v any) error { return yaml.Unmarshal([]byte(cfg), v) }})
		if assert.Error(t, err, name) {
			assert.NotContains(t, err.Error(), testToken, name)
		}
	}
	ok := fmt.Sprintf("url: https://x\ntoken_file: %q\n", tok) + base
	_, err := workflow.New(TypeName, workflow.Env{StateDir: t.TempDir(), Decode: func(v any) error { return yaml.Unmarshal([]byte(ok), v) }})
	assert.NoError(t, err)
}

// TestErrorBodyNeverHoldsToken: a server reflecting the token across the
// truncation point leaves no part of it in the error.
func TestErrorBodyNeverHoldsToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(strings.Repeat("x", maxErrBody-10) + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
	}))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "tok")
	require.NoError(t, os.WriteFile(tok, []byte(testToken), 0o600))
	c, err := newClient(srv.URL, tok, "", true, 5*time.Second)
	require.NoError(t, err)
	_, err = c.do(context.Background(), http.MethodGet, []string{"v2", "agent-sessions"}, nil, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testToken[:10])
	assert.Contains(t, err.Error(), "[redacted]")
}
