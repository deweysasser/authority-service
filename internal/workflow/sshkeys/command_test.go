//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package sshkeys

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/deweysasser/authority-service/internal/workflow"
)

func TestCommandMode(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "akc.token")
	require.NoError(t, os.WriteFile(tokFile, []byte("0123456789abcdef0123\n"), 0o600))
	now := t0
	cfg := "mode: command\ncommand: {listen: '127.0.0.1:0', token_file: " + tokFile + "}\n" +
		"hosts: {db-1: {}, db-2: {}}\naccounts: [app, deploy]\n"
	k, err := New(workflow.Env{Instance: "prod-keys", StateDir: dir, Now: func() time.Time { return now },
		Decode: func(v any) error { return yaml.Unmarshal([]byte(cfg), v) }})
	require.NoError(t, err)
	srv := httptest.NewServer(k.Handler())
	defer srv.Close()
	get := func(tok, host, account string) (int, string) {
		req, _ := http.NewRequest("GET", srv.URL+"/authorized-keys?host="+host+"&account="+account, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	const tok = "0123456789abcdef0123"

	key := pubKey(t)
	tk := task(t, "g1", key, map[string]any{"hosts": []string{"db-1", "db-2"}, "account": "deploy"})
	out, err := k.Grant(ctx, tk)
	require.NoError(t, err)
	assert.JSONEq(t, `{"hosts":["db-1","db-2"],"account":"deploy"}`, string(out.Installed))
	_, err = k.Grant(ctx, tk) // idempotent
	require.NoError(t, err)

	code, body := get(tok, "db-1", "deploy")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, 1, strings.Count(body, "\n"))
	assert.Contains(t, body, strings.TrimSpace(key))
	assert.Contains(t, body, "restrict,expiry-time=")
	assert.Contains(t, body, workflow.Tag("g1"))
	_, body = get(tok, "db-1", "app")
	assert.Empty(t, body, "other account")
	_, body = get(tok, "db-9", "deploy")
	assert.Empty(t, body, "unknown host")
	code, _ = get("", "db-1", "deploy")
	assert.Equal(t, http.StatusUnauthorized, code)
	code, _ = get("wrong-token-wrong-token", "db-1", "deploy")
	assert.Equal(t, http.StatusUnauthorized, code)

	// Narrowing drops a host at once.
	up := tk
	up.Kind, up.Installed = workflow.KindUpdate, out.Installed
	up.Scope = vals(t, map[string]any{"hosts": []string{"db-2"}, "account": "deploy"})
	_, err = k.Update(ctx, up)
	require.NoError(t, err)
	_, body = get(tok, "db-1", "deploy")
	assert.Empty(t, body)
	_, body = get(tok, "db-2", "deploy")
	assert.NotEmpty(t, body)

	// Expiry is enforced at read time, with no revoke.
	now = tk.ValidUntil.Add(time.Second)
	_, body = get(tok, "db-2", "deploy")
	assert.Empty(t, body, "expired")
	now = t0

	// Reconcile keeps active grants and drops the rest; revoke is instant.
	_, err = k.Grant(ctx, task(t, "g2", pubKey(t), map[string]any{"hosts": []string{"db-1"}, "account": "app"}))
	require.NoError(t, err)
	removed, err := k.Reconcile(ctx, map[string]bool{"g1": true})
	require.NoError(t, err)
	assert.Equal(t, []string{"g2"}, removed)
	require.NoError(t, k.Revoke(ctx, workflow.Task{GrantID: "g1"}))
	require.NoError(t, k.Revoke(ctx, workflow.Task{GrantID: "g1"}))
	_, body = get(tok, "db-2", "deploy")
	assert.Empty(t, body)

	// A token file others can read is refused.
	require.NoError(t, os.Chmod(tokFile, 0o644))
	code, _ = get(tok, "db-2", "deploy")
	assert.Equal(t, http.StatusServiceUnavailable, code)
}

func TestCommandModeConfig(t *testing.T) {
	for _, cfg := range []string{
		"mode: command\nhosts: {h: {}}\naccounts: [app]\n",
		"mode: command\ncommand: {listen: ':1', token_file: /x}\nhosts: {h: {local: true}}\naccounts: [app]\n",
		"mode: command\ncommand: {listen: ':1', token_file: /x, tls_cert: /c}\nhosts: {h: {}}\naccounts: [app]\n",
		"mode: sideways\nhosts: {h: {local: true}}\naccounts: [app]\n",
	} {
		_, err := New(workflow.Env{StateDir: t.TempDir(), Decode: func(v any) error { return yaml.Unmarshal([]byte(cfg), v) }})
		assert.Error(t, err, cfg)
	}
}
