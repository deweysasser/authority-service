package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/netguard"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/seal"
	"github.com/deweysasser/authority-service/internal/store"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// smtpServer is a minimal SMTP receiver.
type smtpServer struct {
	ln   net.Listener
	mu   sync.Mutex
	msgs []string
}

func newSMTP(t *testing.T) *smtpServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s := &smtpServer{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *smtpServer) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(l string) { _, _ = io.WriteString(c, l+"\r\n") }
	say("220 test")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			say("250 test")
		case strings.HasPrefix(cmd, "DATA"):
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			s.msgs = append(s.msgs, b.String())
			s.mu.Unlock()
			say("250 queued")
		case strings.HasPrefix(cmd, "QUIT"):
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (s *smtpServer) messages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.msgs...)
}

type env struct {
	t        *testing.T
	st       *store.Store
	clk      *clock
	d        *Dispatcher
	smtp     *smtpServer
	signal   *signalFake
	hook     *hookFake
	bob      store.Actor
	client   store.Client
	guardTLS *tls.Config
	hookURL  string
}

type signalFake struct {
	mu   sync.Mutex
	sent []map[string]any
	fail int
	srv  *httptest.Server
}

func (f *signalFake) handler(w http.ResponseWriter, r *http.Request) {
	var req map[string]any
	_ = json.NewDecoder(r.Body).Decode(&req)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail > 0 {
		f.fail--
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "error": map[string]any{"code": -1, "message": "boom"}})
		return
	}
	f.sent = append(f.sent, req)
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{"timestamp": 1}})
}

func (f *signalFake) texts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, s := range f.sent {
		out = append(out, s["params"].(map[string]any)["message"].(string))
	}
	return out
}

type hookFake struct {
	mu     sync.Mutex
	fail   int
	bodies [][]byte
	heads  []http.Header
}

func (h *hookFake) handler(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fail > 0 {
		h.fail--
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	h.bodies = append(h.bodies, b)
	h.heads = append(h.heads, r.Header.Clone())
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m["type"] == "verify" {
		_ = json.NewEncoder(w).Encode(map[string]any{"challenge": m["challenge"]})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	clk := &clock{t: time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)}
	st, err := store.Open(ctx, store.Config{Path: filepath.Join(t.TempDir(), "a.db"), Now: clk.Now})
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	k, _ := seal.New([]byte(strings.Repeat("k", 32)))
	st.SetSealer(k)
	_, err = st.CreateHuman(ctx, store.AdminCLI, "alice", "")
	require.NoError(t, err)
	bob, err := st.CreateHuman(ctx, store.AdminCLI, "bob", "")
	require.NoError(t, err)
	cl, _, err := st.CreateClient(ctx, store.AdminCLI, "alice", "broker")
	require.NoError(t, err)
	require.NoError(t, st.AcceptClient(ctx, store.AdminCLI, "bob", "broker"))

	e := &env{t: t, st: st, clk: clk, bob: bob, client: cl, smtp: newSMTP(t), signal: &signalFake{}, hook: &hookFake{}}
	e.signal.srv = httptest.NewServer(http.HandlerFunc(e.signal.handler))
	t.Cleanup(e.signal.srv.Close)
	hs := httptest.NewTLSServer(http.HandlerFunc(e.hook.handler))
	t.Cleanup(hs.Close)
	pool := x509.NewCertPool()
	pool.AddCert(hs.Certificate())
	e.guardTLS = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	e.d = New(Config{Store: st, PublicURL: "https://approvals.example",
		Guard:  netguard.Config{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, TLS: e.guardTLS},
		Email:  &Email{URL: "smtp://" + e.smtp.ln.Addr().String() + "?insecure=1", From: "approval@example.com"},
		Signal: &Signal{RPC: e.signal.srv.URL + "/api/v1/rpc", Account: "+15550000000"},
		Doc:    func(ctx context.Context, id string) (any, error) { return st.Request(ctx, id) },
		Logger: zerolog.New(zerolog.NewTestWriter(t))})
	e.hookURL = hs.URL + "/hook"
	return e
}

func (e *env) run() int { return e.d.Tick(context.Background()) }

func (e *env) request(prio string) store.Request {
	e.t.Helper()
	req, _, err := e.st.CreateRequest(context.Background(), e.client.ID, store.NewRequest{To: []string{"bob"},
		Title: "Prod DB", Question: "ok?", Justification: strings.Repeat("why ", 100), Priority: prio,
		Scope: store.SchemaScope(scope.Schema{Fields: []scope.Field{{Name: "role", Type: scope.TypeLevel,
			Values: []string{"read", "admin"}, Requested: json.RawMessage(`"admin"`)}}})}, "")
	require.NoError(e.t, err)
	return req
}

func TestSignalVerifyAndNotify(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _, err := e.st.CreateChannel(ctx, e.bob.ID, store.ChannelInput{Kind: store.ChanSignal, Address: "+15551230000"})
	require.NoError(t, err)
	e.run()
	texts := e.signal.texts()
	require.Len(t, texts, 1)
	code := strings.Fields(strings.TrimPrefix(texts[0], "Your approval verification code is "))[0]
	require.NoError(t, e.st.VerifyChannel(ctx, e.bob.ID, c.ID, strings.TrimSuffix(code, ".")))

	e.signal.fail = 2 // fault injection: two failures, then success
	req := e.request("normal")
	e.run()
	assert.Len(t, e.signal.texts(), 1, "first attempt failed")
	e.clk.Add(40 * time.Second) // 30s backoff plus up to 20% jitter
	e.run()
	e.clk.Add(80 * time.Second)
	e.run()
	texts = e.signal.texts()
	require.Len(t, texts, 2, "delivered after retries")
	assert.Contains(t, texts[1], "Your approval is needed")
	assert.Contains(t, texts[1], "https://approvals.example/r/"+req.ID)
	assert.Contains(t, texts[1], "Code "+req.Code)
	assert.Contains(t, texts[1], "why why", "summary included by default")
	assert.LessOrEqual(t, strings.Count(texts[1], "why"), 71, "summary capped at 280 characters")
}

func TestEmailWithUnsubscribe(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.d.cfg.Email.Unsubscribe = func(id string) string { return "https://approvals.example/unsubscribe/" + id + "?t=x" }
	c, _, err := e.st.CreateChannel(ctx, e.bob.ID, store.ChannelInput{Kind: store.ChanEmail, Address: "bob@example.com"})
	require.NoError(t, err)
	e.run()
	msgs := e.smtp.messages()
	require.Len(t, msgs, 1)
	msgs[0] = strings.ReplaceAll(strings.ReplaceAll(msgs[0], "=\r\n", ""), "=3D", "=")
	assert.Contains(t, msgs[0], "/channels/"+c.ID+"/verify?code=")
	assert.NotContains(t, msgs[0], "List-Unsubscribe", "not on verification mail")
	i := strings.Index(msgs[0], "code=")
	code := strings.Fields(msgs[0][i+5:])[0]
	require.NoError(t, e.st.VerifyChannel(ctx, e.bob.ID, c.ID, code))
	req := e.request("normal")
	e.run()
	msgs = e.smtp.messages()
	require.Len(t, msgs, 2)
	assert.Contains(t, msgs[1], "List-Unsubscribe: <https://approvals.example/unsubscribe/"+c.ID)
	assert.Contains(t, msgs[1], "List-Unsubscribe-Post: List-Unsubscribe=One-Click")
	assert.Contains(t, msgs[1], "Subject: [approval] Your approval is needed: Prod DB ("+req.Code+")")
}

func TestWebhookVerifySignAndRetry(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, secret, err := e.st.CreateChannel(ctx, e.bob.ID, store.ChannelInput{Kind: store.ChanWebhook, Address: e.hookURL})
	require.NoError(t, err)
	e.run()
	cs, _ := e.st.Channels(ctx, e.bob.ID)
	require.True(t, cs[0].Verified, "challenge echoed")
	_ = c

	e.hook.fail = 1
	e.request("normal")
	e.run()
	e.clk.Add(time.Minute)
	e.run()
	require.Len(t, e.hook.bodies, 2)
	b, h := e.hook.bodies[1], e.hook.heads[1]
	require.NoError(t, Verify(secret, b, h.Get("X-Approval-Timestamp"), h.Get("X-Approval-Signature"), e.clk.Now(), 5*time.Minute))
	assert.Error(t, Verify(secret, b, h.Get("X-Approval-Timestamp"), h.Get("X-Approval-Signature"), e.clk.Now().Add(10*time.Minute), 5*time.Minute), "replay window")
	assert.Error(t, Verify("other", b, h.Get("X-Approval-Timestamp"), h.Get("X-Approval-Signature"), e.clk.Now(), 5*time.Minute))
	assert.NotEmpty(t, h.Get("X-Approval-Event-Id"))
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	assert.Equal(t, "assigned", m["event"])
}

func TestQuietHoursAndGiveUp(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _, err := e.st.CreateChannel(ctx, e.bob.ID, store.ChannelInput{Kind: store.ChanSignal, Address: "+15551230000",
		Quiet: &store.Quiet{Start: "13:00", End: "15:00", TZ: "UTC"}})
	require.NoError(t, err)
	e.run() // verification is urgent: ignores quiet hours
	code := strings.TrimSuffix(strings.Fields(strings.TrimPrefix(e.signal.texts()[0], "Your approval verification code is "))[0], ".")
	require.NoError(t, e.st.VerifyChannel(ctx, e.bob.ID, c.ID, code))

	e.d.lastR = time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC) // no reminders in this test
	e.request("normal")
	e.run()
	assert.Len(t, e.signal.texts(), 1, "held during quiet hours")
	e.request("high")
	e.run()
	assert.Len(t, e.signal.texts(), 2, "high priority goes through")
	e.clk.Add(time.Hour + time.Minute) // 15:01
	e.run()
	assert.Len(t, e.signal.texts(), 3, "released when the window ends")

	e.signal.fail = 1000
	e.request("high")
	for i := 0; i < 40; i++ {
		e.clk.Add(time.Hour)
		e.run()
	}
	ost, err := e.st.OutboxStats(ctx)
	failed := ost.Failed
	require.NoError(t, err)
	assert.Equal(t, 1, failed, "gave up after 24h")
}

func TestCallbackDelivery(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	cfg, err := e.st.SetCallbacks(ctx, store.Principal{Kind: auth.KindHuman, ID: mustActor(t, e.st, "alice")},
		"broker", []string{strings.TrimSuffix(e.hookURL, "/hook") + "/"}, false)
	require.NoError(t, err)
	nr := store.NewRequest{To: []string{"bob"}, Title: "t", Question: "q", Callback: e.hookURL,
		Scope: store.SchemaScope(scope.Schema{Fields: []scope.Field{{Name: "f", Type: scope.TypeFlag, Requested: json.RawMessage("true")}}})}
	req, _, err := e.st.CreateRequest(ctx, e.client.ID, nr, "")
	require.NoError(t, err)
	_, err = e.st.Vote(ctx, store.VoteInput{RequestID: req.ID, ActorID: e.bob.ID, Approve: true})
	require.NoError(t, err)

	e.hook.fail = 3
	for i := 0; i < 6; i++ {
		e.run()
		e.clk.Add(5 * time.Minute)
	}
	require.Len(t, e.hook.bodies, 1, "delivered once after failures")
	b, h := e.hook.bodies[0], e.hook.heads[0]
	require.NoError(t, Verify(cfg.Secret, b, h.Get("X-Approval-Timestamp"), h.Get("X-Approval-Signature"),
		time.Unix(mustInt(t, h.Get("X-Approval-Timestamp")), 0), 5*time.Minute))
	var m struct {
		Event    string         `json:"event"`
		Revision int            `json:"revision"`
		Request  map[string]any `json:"request"`
	}
	require.NoError(t, json.Unmarshal(b, &m))
	assert.Equal(t, "resolved", m.Event)
	assert.Equal(t, 1, m.Revision)
	assert.Equal(t, "approved", m.Request["state"])
}

func TestBlockedCallbackFailsFast(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.d.cfg.Guard = netguard.Config{TLS: e.guardTLS} // loopback not allowed
	e.d.hc = e.d.cfg.Guard.Client()
	_, err := e.st.SetCallbacks(ctx, store.Principal{Kind: auth.KindHuman, ID: mustActor(t, e.st, "alice")},
		"broker", []string{strings.TrimSuffix(e.hookURL, "/hook") + "/"}, false)
	require.NoError(t, err)
	req, _, err := e.st.CreateRequest(ctx, e.client.ID, store.NewRequest{To: []string{"bob"}, Title: "t", Question: "q",
		Callback: e.hookURL, Scope: store.SchemaScope(scope.Schema{Fields: []scope.Field{{Name: "f", Type: scope.TypeFlag,
			Requested: json.RawMessage("true")}}})}, "")
	require.NoError(t, err)
	_, err = e.st.Vote(ctx, store.VoteInput{RequestID: req.ID, ActorID: e.bob.ID, Approve: true})
	require.NoError(t, err)
	e.run()
	ost, _ := e.st.OutboxStats(ctx)
	failed := ost.Failed
	assert.Equal(t, 1, failed, "a private address is a permanent failure")
	assert.Empty(t, e.hook.bodies)
}

func TestInQuiet(t *testing.T) {
	q := &store.Quiet{Start: "22:00", End: "07:00", TZ: "America/New_York"}
	ny, _ := time.LoadLocation("America/New_York")
	in, end := inQuiet(q, time.Date(2026, 12, 16, 23, 30, 0, 0, ny))
	assert.True(t, in)
	assert.Equal(t, time.Date(2026, 12, 17, 7, 0, 0, 0, ny), end)
	in, _ = inQuiet(q, time.Date(2026, 12, 16, 12, 0, 0, 0, ny))
	assert.False(t, in)
	in, end = inQuiet(q, time.Date(2026, 12, 17, 3, 0, 0, 0, ny))
	assert.True(t, in)
	assert.Equal(t, time.Date(2026, 12, 17, 7, 0, 0, 0, ny), end)
}

func TestRenderStripsControls(t *testing.T) {
	m := render(store.Notice{Event: store.NAssigned, Title: "a\r\nBcc: x@y\x1b[31m", RequestID: "r1"}, "https://h/", false)
	assert.NotContains(t, m.Subject, "\r")
	assert.NotContains(t, m.Subject, "\n")
	assert.NotContains(t, m.Text, "\x1b")
	assert.Contains(t, m.Text, "https://h/r/r1")
}

func mustActor(t *testing.T, st *store.Store, name string) string {
	a, err := st.ActorByName(context.Background(), name)
	require.NoError(t, err)
	return a.ID
}

func mustInt(t *testing.T, s string) int64 {
	var n int64
	for _, c := range s {
		n = n*10 + int64(c-'0')
	}
	return n
}

func TestRedact(t *testing.T) {
	err := redact(&url.Error{Op: "Post", URL: "https://hooks.example/secret/path?token=abc", Err: io.EOF})
	assert.Equal(t, "Post https://hooks.example: EOF", err.Error())
	assert.ErrorIs(t, err, io.EOF)
	err = redact(errors.New("550 5.1.1 <bob@example.com>: no such user; +15551234567 unknown; see https://x.example/a/b"))
	assert.NotContains(t, err.Error(), "bob@example.com")
	assert.NotContains(t, err.Error(), "+15551234567")
	assert.NotContains(t, err.Error(), "/a/b")
	var p errPermanent
	assert.True(t, errors.As(redact(permanent(errors.New("x@y.example"))), &p), "stays permanent")
}

func TestSummaryIsFenced(t *testing.T) {
	m := render(store.Notice{Event: store.NAssigned, RequestID: "r", Client: "broker",
		Summary: "line one\nhttps://approvals.example/r/fake\u202e\x1b[2J"}, "https://h", true)
	assert.Contains(t, m.Text, "broker says (not verified):\n> line one\n> https://approvals.example/r/fake")
	assert.NotContains(t, m.Text, "\u202e")
	assert.NotContains(t, m.Text, "\x1b")
}
