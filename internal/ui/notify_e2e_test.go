package ui

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/netguard"
	"github.com/deweysasser/authority-service/internal/notify"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/seal"
	"github.com/deweysasser/authority-service/internal/store"
)

// TestSignalLinkToApproval is phase 4's exit criterion: the phone gets a
// Signal message with a link, the link opens the page through OIDC, the
// approval goes through, and the asker's callback arrives despite
// failures.
func TestSignalLinkToApproval(t *testing.T) {
	e := newEnv(t, 0)
	ctx := context.Background()
	k, _ := seal.New([]byte(strings.Repeat("s", 32)))
	e.st.SetSealer(k)

	var mu sync.Mutex
	var texts []string
	sig := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     string `json:"id"`
			Params struct {
				Message string `json:"message"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		texts = append(texts, req.Params.Message)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{}})
	}))
	defer sig.Close()

	fails := 2
	var callbacks [][]byte
	var cbHeaders []http.Header
	asker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if fails > 0 {
			fails--
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		callbacks = append(callbacks, b)
		cbHeaders = append(cbHeaders, r.Header.Clone())
	}))
	defer asker.Close()
	pool := x509.NewCertPool()
	pool.AddCert(asker.Certificate())

	d := notify.New(notify.Config{Store: e.st, PublicURL: e.base,
		Guard:  netguard.Config{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, TLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		Signal: &notify.Signal{RPC: sig.URL, Account: "+15550000000"},
		Doc:    func(ctx context.Context, id string) (any, error) { return e.st.Request(ctx, id) },
		Logger: e.logger()})

	// Dana signs in once, adds and verifies her phone.
	dana := e.browser()
	e.signIn(dana)
	a, err := e.st.ActorByName(ctx, "dana")
	require.NoError(t, err)
	require.NoError(t, e.st.AcceptClient(ctx, store.AdminCLI, "dana", "broker"))
	ch, _, err := e.st.CreateChannel(ctx, a.ID, store.ChannelInput{Kind: store.ChanSignal, Address: "+15557654321"})
	require.NoError(t, err)
	d.Tick(ctx)
	require.Len(t, texts, 1)
	code := regexp.MustCompile(`\d{6}`).FindString(texts[0])
	require.NoError(t, e.st.VerifyChannel(ctx, a.ID, ch.ID, code))

	// The broker asks, with a callback.
	alice, _ := e.st.ActorByName(ctx, "alice")
	cfg, err := e.st.SetCallbacks(ctx, store.Principal{Kind: auth.KindHuman, ID: alice.ID}, "broker", []string{asker.URL + "/"}, false)
	require.NoError(t, err)
	req, _, err := e.st.CreateRequest(ctx, e.client.ID, store.NewRequest{To: []string{"dana"}, Title: "Deploy to prod",
		Question: "Ship it?", Justification: "JUSTIFICATION-TEXT", Callback: asker.URL + "/hooks/approval",
		Scope: store.SchemaScope(scope.Schema{Fields: []scope.Field{{Name: "env", Type: scope.TypeLevel,
			Values: []string{"staging", "prod"}, Requested: json.RawMessage(`"prod"`)}}})}, "")
	require.NoError(t, err)
	d.Tick(ctx)
	require.Len(t, texts, 2)
	link := regexp.MustCompile(`http://\S+/r/\S+`).FindString(texts[1])
	assert.Equal(t, e.base+"/r/"+req.ID, link)
	assert.NotContains(t, texts[1], "prod\"", "scope values are not sent")

	// The link, opened on a phone with no session, goes through sign-in.
	phone := e.browser()
	lu, _ := url.Parse(link)
	code2, page, final := e.get(phone, lu.Path)
	require.Equal(t, http.StatusOK, code2)
	assert.Equal(t, lu.Path, final.Path, "back on the request after OIDC")
	assert.Contains(t, page, req.Code)
	code2, _, _ = e.post(phone, lu.Path+"/vote", url.Values{"csrf": {csrfOf(t, page)}, "rev": {"0"},
		"choice": {"approve"}, "f.env": {"staging"}, "note": {"PRIVATE-NOTE"}})
	require.Equal(t, http.StatusOK, code2)

	// The callback fails twice, then arrives, signed.
	for i := 0; i < 5 && len(callbacks) == 0; i++ {
		d.Tick(ctx)
		e.clk.Add(5 * time.Minute)
	}
	require.Len(t, callbacks, 1)
	h := cbHeaders[0]
	require.NoError(t, notify.Verify(cfg.Secret, callbacks[0], h.Get("X-Approval-Timestamp"), h.Get("X-Approval-Signature"),
		e.clk.Now(), time.Hour))
	var body struct {
		Event   string `json:"event"`
		Request struct {
			Result struct {
				Status string            `json:"status"`
				Scope  map[string]string `json:"scope"`
			} `json:"result"`
		} `json:"request"`
	}
	require.NoError(t, json.Unmarshal(callbacks[0], &body))
	assert.Equal(t, "resolved", body.Event)
	assert.Equal(t, "approved", body.Request.Result.Status)
	assert.Equal(t, "staging", body.Request.Result.Scope["env"], "narrowed on the phone")

	// Golden log check (spec §12): the events are there; content is not.
	logs := e.logs.String()
	for _, ev := range []string{"request.created", "request.routed", "request.vote", "request.result", "auth.login",
		"notify.sent", "notify.retry", "callback.sent"} {
		assert.Contains(t, logs, `"event":"`+ev+`"`, ev)
	}
	for what, secret := range map[string]string{
		"phone number": "+15557654321", "question": "Ship it?", "justification": "JUSTIFICATION-TEXT",
		"note": "PRIVATE-NOTE", "scope value": `"staging"`, "callback secret": cfg.Secret,
		"verification code": code, "email": "dana@example.com", "JWT": "eyJ", "client token": "apc_",
		"human token": "aph_", "OIDC code": "code=", "session cookie": "approval_session",
	} {
		assert.NotContains(t, logs, secret, "%s in the logs", what)
	}
}
