package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/store"
)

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
	t                  *testing.T
	srv                *Server
	ts                 *httptest.Server
	clk                *clock
	client, alice, bob string // tokens
	other              string // another client's token
	aliceID            string
}

func setup(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	clk := &clock{t: time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)}
	st, err := store.Open(ctx, store.Config{Path: filepath.Join(t.TempDir(), "a.db"), Now: clk.Now})
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	a, err := st.CreateHuman(ctx, store.AdminCLI, "alice", "")
	require.NoError(t, err)
	_, err = st.CreateHuman(ctx, store.AdminCLI, "bob", "")
	require.NoError(t, err)
	_, ctok, err := st.CreateClient(ctx, store.AdminCLI, "alice", "broker")
	require.NoError(t, err)
	_, otok, err := st.CreateClient(ctx, store.AdminCLI, "bob", "other")
	require.NoError(t, err)
	atok, err := st.IssueToken(ctx, store.AdminCLI, "alice")
	require.NoError(t, err)
	btok, err := st.IssueToken(ctx, store.AdminCLI, "bob")
	require.NoError(t, err)

	srv := New(Config{Store: st, PublicURL: "https://approvals.example/", Logger: zerolog.Nop()})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &env{t: t, srv: srv, ts: ts, clk: clk, client: ctok, other: otok, alice: atok, bob: btok, aliceID: a.ID}
}

func (e *env) do(method, path, token string, body any) (int, map[string]any) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(e.t, err)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rd)
	require.NoError(e.t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

var accessBody = map[string]any{
	"to":            "alice",
	"title":         "Elevated access",
	"justification": "OPS-4411",
	"question":      "Grant?",
	"scope": map[string]any{"fields": []any{
		map[string]any{"name": "hosts", "type": "set",
			"items":     []any{map[string]any{"key": "db-1"}, map[string]any{"key": "db-2"}},
			"requested": []string{"db-1", "db-2"}},
		map[string]any{"name": "role", "type": "level", "values": []string{"read", "admin"}, "requested": "admin"},
	}},
	"duration": map[string]any{"requested": "4h", "required": true},
}

func (e *env) create() string {
	code, doc := e.do("POST", "/requests", e.client, accessBody)
	require.Equal(e.t, http.StatusCreated, code, "%v", doc)
	return doc["id"].(string)
}

func TestFlow(t *testing.T) {
	e := setup(t)
	code, doc := e.do("POST", "/requests", e.client, accessBody)
	require.Equal(t, http.StatusCreated, code, "%v", doc)
	id := doc["id"].(string)
	assert.Equal(t, "https://approvals.example/r/"+id, doc["url"])
	assert.Regexp(t, `^[2-9A-Z]{3}-[2-9A-Z]{3}$`, doc["code"])
	assert.Equal(t, "pending", doc["state"])

	code, inbox := e.do("GET", "/me/inbox", e.alice, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Len(t, inbox["requests"], 1)

	code, doc = e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{
		"choice": "approve", "scope": map[string]any{"role": "read"}, "duration": "1h", "note": "ok"})
	require.Equal(t, http.StatusOK, code, "%v", doc)
	assert.Equal(t, "approved", doc["state"])
	res := doc["result"].(map[string]any)
	assert.Equal(t, "read", res["scope"].(map[string]any)["role"])
	assert.Equal(t, "2026-12-16T15:00:00Z", res["valid_until"])

	code, doc = e.do("GET", "/request/"+id, e.client, nil)
	require.Equal(t, http.StatusOK, code)
	assert.EqualValues(t, 1, doc["revision"])

	code, doc = e.do("POST", "/request/"+id+"/close", e.client, map[string]any{"acted_on": 1})
	require.Equal(t, http.StatusOK, code, "%v", doc)
	assert.Equal(t, "closed", doc["state"])
}

func TestNotFoundRules(t *testing.T) {
	e := setup(t)
	id := e.create()
	for _, c := range []struct{ name, tok, path string }{
		{"other client", e.other, "/request/" + id},
		{"human without a seat", e.bob, "/request/" + id},
		{"missing id", e.client, "/request/0194aaaa-0000-7000-8000-000000000000"},
	} {
		code, doc := e.do("GET", c.path, c.tok, nil)
		assert.Equal(t, http.StatusNotFound, code, c.name)
		assert.Equal(t, "not-found", doc["type"], c.name)
		assert.Nil(t, doc["detail"], c.name)
	}
	code, _ := e.do("POST", "/request/"+id+"/vote", e.bob, map[string]any{"choice": "approve"})
	assert.Equal(t, http.StatusNotFound, code)
}

func TestAuthAndKinds(t *testing.T) {
	e := setup(t)
	code, doc := e.do("GET", "/me", "", nil)
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.Equal(t, "unauthorized", doc["type"])
	code, _ = e.do("GET", "/me", "aph_nope", nil)
	assert.Equal(t, http.StatusUnauthorized, code)
	code, _ = e.do("POST", "/requests", e.alice, accessBody)
	assert.Equal(t, http.StatusForbidden, code, "humans don't ask through /requests")
	code, _ = e.do("POST", "/request/x/vote", e.client, map[string]any{"choice": "approve"})
	assert.Equal(t, http.StatusForbidden, code, "clients don't vote")
}

func TestProblems(t *testing.T) {
	e := setup(t)
	id := e.create()
	code, doc := e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{
		"choice": "approve", "scope": map[string]any{"hosts": []string{"db-3"}}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "scope-widened", doc["type"])

	code, doc = e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{"choice": "approve", "duration": "5h"})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "duration-too-long", doc["type"])

	code, doc = e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{"choice": "maybe"})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "invalid", doc["type"])

	code, doc = e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{"choice": "reject", "extra": 1})
	assert.Equal(t, http.StatusBadRequest, code, "unknown fields are refused")
	assert.Equal(t, "bad-request", doc["type"])

	code, _ = e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{"choice": "reject"})
	require.Equal(t, http.StatusOK, code)
	code, doc = e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{"choice": "approve"})
	assert.Equal(t, http.StatusConflict, code)
	assert.Equal(t, "vote-conflict", doc["type"])

	body := map[string]any{}
	for k, v := range accessBody {
		body[k] = v
	}
	body["to"] = "nobody"
	code, doc = e.do("POST", "/requests", e.client, body)
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "client-not-accepted", doc["type"])
}

// parked waits until a long poll is waiting on key, so the test's action
// really has to wake it (rather than racing ahead of it).
func parked(t *testing.T, srv *Server, key string) {
	t.Helper()
	require.Eventually(t, func() bool { return srv.hub.waiting(key) > 0 }, 5*time.Second, 5*time.Millisecond,
		"no long poll waiting on %s", key)
}

func TestLongPollWakesOnVote(t *testing.T) {
	e := setup(t)
	id := e.create()
	done := make(chan map[string]any, 1)
	go func() {
		_, doc := e.do("GET", "/request/"+id+"?wait=10s", e.client, nil)
		done <- doc
	}()
	parked(t, e.srv, "req:"+id)
	select {
	case <-done:
		t.Fatal("returned before any result")
	default:
	}
	code, _ := e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{"choice": "approve"})
	require.Equal(t, http.StatusOK, code)
	select {
	case doc := <-done:
		assert.Equal(t, "approved", doc["state"])
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll did not wake")
	}
}

func TestLongPollWakesOnLapse(t *testing.T) {
	e := setup(t)
	id := e.create()
	code, doc := e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{"choice": "approve", "duration": "1h"})
	require.Equal(t, http.StatusOK, code, "%v", doc)

	done := make(chan map[string]any, 1)
	go func() {
		_, doc := e.do("GET", "/request/"+id+"?wait=10s&after_revision=1", e.client, nil)
		done <- doc
	}()
	parked(t, e.srv, "req:"+id)
	e.clk.Add(time.Hour)
	e.srv.Tick(context.Background())
	select {
	case doc := <-done:
		assert.Equal(t, "lapsed", doc["state"])
		assert.EqualValues(t, 2, doc["revision"])
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll did not wake on lapse")
	}
}

func TestLongPollTimesOut(t *testing.T) {
	e := setup(t)
	id := e.create()
	start := time.Now()
	code, doc := e.do("GET", "/request/"+id+"?wait=200ms", e.client, nil)
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "pending", doc["state"])
	assert.GreaterOrEqual(t, time.Since(start), 200*time.Millisecond)
}

func TestInboxLongPollWakesOnCreate(t *testing.T) {
	e := setup(t)
	done := make(chan map[string]any, 1)
	go func() {
		_, doc := e.do("GET", "/me/inbox?wait=10s", e.alice, nil)
		done <- doc
	}()
	parked(t, e.srv, "actor:"+e.aliceID)
	e.create()
	select {
	case doc := <-done:
		assert.Len(t, doc["requests"], 1)
	case <-time.After(5 * time.Second):
		t.Fatal("inbox long-poll did not wake")
	}
}

func httpGet(t *testing.T, h http.Handler) io.Reader {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	return rec.Body
}

func TestVoteUntil(t *testing.T) {
	e := setup(t)
	id := e.create()
	vote := func(body map[string]any) (int, map[string]any) {
		body["choice"] = "approve"
		return e.do("POST", "/request/"+id+"/vote", e.alice, body)
	}
	code, doc := vote(map[string]any{"until": "2026-12-16T13:00:00Z"})
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", doc)
	code, doc = vote(map[string]any{"duration": "0", "until": "2026-12-16T15:00:00Z"})
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", doc)
	code, doc = vote(map[string]any{"duration": "2h", "until": "2026-12-16T15:30:00+01:00"})
	require.Equal(t, http.StatusOK, code, "%v", doc)
	assert.Equal(t, "2026-12-16T14:30:00Z", doc["result"].(map[string]any)["valid_until"])
	assert.Equal(t, "2026-12-16T14:00:00Z", doc["approved_at"])
	v := doc["seats"].([]any)[0].(map[string]any)["vote"].(map[string]any)
	assert.Equal(t, "2h0m0s", v["duration"])
	assert.Equal(t, "2026-12-16T14:30:00Z", v["until"])
}
