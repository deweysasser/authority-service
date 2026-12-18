//go:build unix

package executor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/client"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/seal"
	"github.com/deweysasser/authority-service/internal/server"
	"github.com/deweysasser/authority-service/internal/store"
	"github.com/deweysasser/authority-service/internal/workflow"
)

const pubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	st    *store.Store
	ts    *httptest.Server
	clk   *clock
	ex    *Executor
	keys  string // authorized_keys of account deploy
	alice store.Principal
	carl  store.Principal
}

func newEnv(t *testing.T, localMax time.Duration) *env {
	t.Helper()
	ctx := context.Background()
	clk := &clock{t: time.Now().UTC().Truncate(time.Second)}
	st, err := store.Open(ctx, store.Config{Path: filepath.Join(t.TempDir(), "a.db"), Now: clk.Now})
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	k, err := seal.New(make([]byte, 32))
	require.NoError(t, err)
	st.SetSealer(k)
	alice, err := st.CreateHuman(ctx, store.AdminCLI, "alice", "")
	require.NoError(t, err)
	carl, err := st.CreateHuman(ctx, store.AdminCLI, "carl", "")
	require.NoError(t, err)
	require.NoError(t, st.GrantRole(ctx, store.AdminCLI, alice.ID, store.RoleAdmin))
	_, _, err = st.CreateClient(ctx, store.AdminCLI, "alice", "ssh")
	require.NoError(t, err)
	_, err = st.PutInstance(ctx, store.AdminCLI, "prod-ssh", store.InstanceInput{Type: "ssh-authorized-keys", Group: "prod"})
	require.NoError(t, err)
	e, xtok, err := st.RegisterExecutor(ctx, "zone-a", "")
	require.NoError(t, err)
	_, err = st.SetExecutor(ctx, store.AdminCLI, e.ID, "approve", []string{"prod"})
	require.NoError(t, err)
	ap := store.Principal{Kind: auth.KindHuman, ID: alice.ID, Name: "alice"}
	_, err = st.CreateStanding(ctx, ap, store.StandingInput{Client: "ssh", Key: "prod-ssh", Panel: []string{"alice"},
		Quorum: 1, Title: "Prod SSH", Workflow: "prod-ssh", Requesters: &store.Requesters{Humans: []string{"*"}},
		Duration: &scope.DurationPolicy{Requested: scope.Duration(4 * time.Hour), Required: true},
		Scope: scope.Schema{Fields: []scope.Field{
			{Name: "hosts", Type: scope.TypeSet, Items: []scope.Item{{Key: "db-1"}, {Key: "db-2"}}, Requested: []byte(`["db-1","db-2"]`)},
			{Name: "account", Type: scope.TypeLevel, Values: []string{"app", "deploy"}, Requested: []byte(`"deploy"`)},
			{Name: store.PublicKeyField, Type: scope.TypeText, Requested: []byte(`""`)},
		}}})
	require.NoError(t, err)

	srv := server.New(server.Config{Store: st, PublicURL: "https://approvals.example", Logger: zerolog.Nop()})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	home := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "executor.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(fmt.Sprintf(`
server: %s
instances:
  prod-ssh:
    type: ssh-authorized-keys
    max_duration: %s
    config:
      hosts:
        db-1: {local: true}
        db-2: {local: true}
      accounts: [app, deploy]
      authorized_keys: %s/{account}/authorized_keys
`, ts.URL, localMax, home)), 0o600))
	cfg, err := LoadConfig(cfgPath)
	require.NoError(t, err)
	ex, err := New(ctx, Options{API: client.New(ts.URL, xtok), Config: cfg, StateDir: t.TempDir(), Now: clk.Now,
		Log: zerolog.Nop(), Version: "test", Heartbeat: time.Hour})
	require.NoError(t, err)
	return &env{st: st, ts: ts, clk: clk, ex: ex, keys: filepath.Join(home, "deploy", "authorized_keys"), alice: ap,
		carl: store.Principal{Kind: auth.KindHuman, ID: carl.ID, Name: "carl"}}
}

func (e *env) request(t *testing.T, d time.Duration) string {
	t.Helper()
	ctx := context.Background()
	r, _, err := e.st.FileCase(ctx, e.carl, "prod-ssh", store.NewRequest{Justification: "OPS-1", PublicKey: pubKey,
		Scope:    store.ValuesScope(scope.Values{"hosts": []byte(`["db-2"]`)}),
		Duration: &scope.DurationPolicy{Requested: scope.Duration(d)}}, "")
	require.NoError(t, err)
	_, err = e.st.Vote(ctx, store.VoteInput{RequestID: r.ID, ActorID: e.alice.ID, Approve: true})
	require.NoError(t, err)
	return r.ID
}

func (e *env) step(t *testing.T) {
	t.Helper()
	ok, err := e.ex.Step(context.Background(), 0)
	require.NoError(t, err)
	require.True(t, ok, "a task was waiting")
}

func (e *env) lines(t *testing.T) string {
	b, err := os.ReadFile(e.keys)
	if os.IsNotExist(err) {
		return ""
	}
	require.NoError(t, err)
	return string(b)
}

// TestPhase6Exit: request -> approve -> key installed with native expiry;
// the executor revokes at the deadline with the server gone; reconcile
// removes a planted orphan.
func TestPhase6Exit(t *testing.T) {
	e := newEnv(t, 8*time.Hour)
	ctx := context.Background()
	id := e.request(t, time.Hour)
	e.step(t)
	g, err := e.st.GrantFor(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, workflow.StateActive, g.State)
	got := e.lines(t)
	assert.Contains(t, got, "restrict,expiry-time=\""+e.clk.Now().Add(time.Hour).Format("20060102150405")+"Z\"")
	assert.Contains(t, got, pubKey+" approval:"+g.ID)
	_, ok := e.ex.State().Get(g.ID)
	assert.True(t, ok, "remembered for the deadline")

	// Reconcile: a planted orphan goes, the live grant and foreign lines stay.
	planted := got + "restrict " + pubKey + " approval:orphan-1\nssh-ed25519 AAAAforeign someone@laptop\n"
	require.NoError(t, os.WriteFile(e.keys, []byte(planted), 0o600))
	require.NoError(t, e.ex.Reconcile(ctx))
	got = e.lines(t)
	assert.NotContains(t, got, "orphan-1")
	assert.Contains(t, got, "approval:"+g.ID)
	assert.Contains(t, got, "someone@laptop")

	// The server goes away; the executor still revokes at valid_until.
	e.ts.Close()
	e.clk.Add(59 * time.Minute)
	e.ex.RunDeadlines(ctx)
	assert.Contains(t, e.lines(t), "approval:"+g.ID, "not yet")
	e.clk.Add(2 * time.Minute)
	e.ex.RunDeadlines(ctx)
	assert.NotContains(t, e.lines(t), "approval:"+g.ID, "revoked at the deadline without the server")
	assert.Contains(t, e.lines(t), "someone@laptop")
	assert.Error(t, e.ex.Reconcile(ctx), "no server: reconcile removes nothing and says so")
}

func TestServerRevokeAndLocalLimits(t *testing.T) {
	e := newEnv(t, 30*time.Minute)
	ctx := context.Background()

	// Beyond the executor's own max_duration: refused, whatever the server says.
	id := e.request(t, time.Hour)
	e.step(t)
	g, err := e.st.GrantFor(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, workflow.StateFailed, g.State)
	assert.Contains(t, g.LastError, "over this executor's limit")
	assert.Empty(t, strings.TrimSpace(e.lines(t)))
	e.step(t) // fail closed: a cleanup revoke follows; the grant stays failed
	g, err = e.st.GrantFor(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, workflow.StateFailed, g.State)
	assert.Contains(t, g.LastError, "over this executor's limit", "Retry still shows why")

	// Within it: granted, then relinquished and revoked through the server.
	id = e.request(t, 20*time.Minute)
	e.step(t)
	g, err = e.st.GrantFor(ctx, id)
	require.NoError(t, err)
	require.Equal(t, workflow.StateActive, g.State)
	assert.Contains(t, e.lines(t), "approval:"+g.ID)
	_, err = e.st.Relinquish(ctx, e.carl, id)
	require.NoError(t, err)
	e.step(t)
	g, err = e.st.GrantFor(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, workflow.StateRevoked, g.State)
	assert.NotContains(t, e.lines(t), "approval:"+g.ID)
	_, ok := e.ex.State().Get(g.ID)
	assert.False(t, ok)
}

// TestReconcileSpansPages: with the grant list split into pages of 2,
// reconcile still sees every live grant and removes only the orphan.
func TestReconcileSpansPages(t *testing.T) {
	e := newEnv(t, 8*time.Hour)
	ctx := context.Background()
	e.ex.o.GrantPage = 2
	var ids []string
	for range 5 {
		id := e.request(t, time.Hour)
		e.step(t)
		g, err := e.st.GrantFor(ctx, id)
		require.NoError(t, err)
		require.Equal(t, workflow.StateActive, g.State)
		ids = append(ids, g.ID)
	}
	got := e.lines(t)
	require.NoError(t, os.WriteFile(e.keys, []byte(got+"restrict "+pubKey+" approval:orphan-1\n"), 0o600))
	require.NoError(t, e.ex.Reconcile(ctx))
	got = e.lines(t)
	assert.NotContains(t, got, "orphan-1")
	for _, id := range ids {
		assert.Contains(t, got, "approval:"+id, "a grant on a later page survives")
	}
}

// TestFailedGrantKeepsLocalDeadline: a grant that fails partway still
// leaves a local deadline record, so whatever it did install is revoked
// on this executor's clock even if the server is gone.
func TestFailedGrantKeepsLocalDeadline(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	e := newEnv(t, time.Hour)
	ctx := context.Background()
	dir := filepath.Dir(e.keys)
	require.NoError(t, os.MkdirAll(dir, 0o500)) // not writable: the edit fails
	id := e.request(t, 20*time.Minute)
	e.step(t)
	g, err := e.st.GrantFor(ctx, id)
	require.NoError(t, err)
	require.NotEqual(t, workflow.StateActive, g.State)
	rec, ok := e.ex.State().Get(g.ID)
	require.True(t, ok, "the deadline was recorded before the attempt")
	assert.Equal(t, "prod-ssh", rec.Instance)

	require.NoError(t, os.Chmod(dir, 0o700))
	e.ts.Close() // the server is gone
	e.clk.Add(21 * time.Minute)
	e.ex.RunDeadlines(ctx)
	_, ok = e.ex.State().Get(g.ID)
	assert.False(t, ok, "revoked at the deadline and forgotten")
}

// TestFailedUpdateKeepsInstalled: an update that fails keeps the earlier
// install on record locally, so the deadline revoke still knows it.
func TestFailedUpdateKeepsInstalled(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	e := newEnv(t, time.Hour)
	ctx := context.Background()
	id := e.request(t, 20*time.Minute)
	e.step(t)
	g, err := e.st.GrantFor(ctx, id)
	require.NoError(t, err)
	require.Equal(t, workflow.StateActive, g.State)
	before, ok := e.ex.State().Get(g.ID)
	require.True(t, ok)
	require.NotEmpty(t, before.Installed)

	// A new revision (a shorter validity) needs an update; the edit fails.
	require.NoError(t, os.Chmod(filepath.Dir(e.keys), 0o500))
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(e.keys), 0o700) })
	shorter := 10 * time.Minute
	_, err = e.st.Vote(ctx, store.VoteInput{RequestID: id, ActorID: e.alice.ID, Approve: true, ExpectedRev: 1, Duration: &shorter})
	require.NoError(t, err)
	e.step(t)
	g, err = e.st.GrantFor(ctx, id)
	require.NoError(t, err)
	require.NotEmpty(t, g.LastError, "the update really failed")
	after, ok := e.ex.State().Get(g.ID)
	require.True(t, ok)
	assert.JSONEq(t, string(before.Installed), string(after.Installed), "the earlier install stays on record")
}

// TestReconcileKeepsGrantInstalledDuringList: a grant this executor installs
// while reconcile is fetching the server's list (and so isn't on it) is not
// taken for an orphan; a recorded grant the server no longer lists is.
func TestReconcileKeepsGrantInstalledDuringList(t *testing.T) {
	e := newEnv(t, 8*time.Hour)
	ctx := context.Background()
	id := e.request(t, time.Hour)
	e.step(t)
	g, err := e.st.GrantFor(ctx, id)
	require.NoError(t, err)

	// "gone-1" was recorded earlier and the server dropped it; "fresh-1" is
	// installed (key line and local record) while the list is in flight.
	require.NoError(t, e.ex.State().Put("gone-1", LocalGrant{Instance: "prod-ssh", ValidUntil: e.clk.Now().Add(time.Hour)}))
	require.NoError(t, os.WriteFile(e.keys, []byte(e.lines(t)+"restrict "+pubKey+" approval:gone-1\n"), 0o600))
	inner := e.ts.Config.Handler
	var once sync.Once
	e.ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/grants") {
			once.Do(func() {
				require.NoError(t, e.ex.State().Put("fresh-1", LocalGrant{Instance: "prod-ssh", ValidUntil: e.clk.Now().Add(time.Hour)}))
				require.NoError(t, os.WriteFile(e.keys, []byte(e.lines(t)+"restrict "+pubKey+" approval:fresh-1\n"), 0o600))
			})
		}
		inner.ServeHTTP(w, r)
	})
	require.NoError(t, e.ex.Reconcile(ctx))
	got := e.lines(t)
	assert.Contains(t, got, "approval:"+g.ID, "listed: kept")
	assert.Contains(t, got, "approval:fresh-1", "installed during the list: kept")
	assert.NotContains(t, got, "approval:gone-1", "recorded before, not listed: removed")
}

// TestDeadlineRevokeBacksOff: a deadline revoke that keeps failing is
// retried with growing delays, not every second, and is retried once due.
func TestDeadlineRevokeBacksOff(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	e := newEnv(t, time.Hour)
	ctx := context.Background()
	id := e.request(t, 20*time.Minute)
	e.step(t)
	g, err := e.st.GrantFor(ctx, id)
	require.NoError(t, err)
	dir := filepath.Dir(e.keys)
	require.NoError(t, os.Chmod(dir, 0o500)) // the revoke can't rewrite the file
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	e.clk.Add(21 * time.Minute)
	e.ex.RunDeadlines(ctx)
	r1 := e.ex.retryAt[g.ID]
	require.Equal(t, 5*time.Second, r1.delay)
	e.ex.RunDeadlines(ctx) // too soon: skipped
	assert.Equal(t, r1, e.ex.retryAt[g.ID])
	e.clk.Add(6 * time.Second)
	e.ex.RunDeadlines(ctx)
	assert.Equal(t, 10*time.Second, e.ex.retryAt[g.ID].delay, "doubled")

	require.NoError(t, os.Chmod(dir, 0o700))
	e.clk.Add(11 * time.Second)
	e.ex.RunDeadlines(ctx)
	_, ok := e.ex.State().Get(g.ID)
	assert.False(t, ok, "revoked once it could be")
	assert.NotContains(t, e.ex.retryAt, g.ID)
}
