//go:build unix

package program

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/deweysasser/authority-service/internal/client"
	"github.com/deweysasser/authority-service/internal/executor"
)

func startServer(t *testing.T, data string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan string, 1)
	sc := &ServerCmd{Data: data, Listen: "127.0.0.1:0", ready: func(a string) { addrc <- a }}
	done := make(chan error, 1)
	go func() { done <- sc.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	select {
	case a := <-addrc:
		return "http://" + a
	case err := <-done:
		t.Fatalf("server failed: %v", err)
	}
	return ""
}

// TestWorkflowCLI: define a workflow, register and approve an executor,
// request access, approve, see the key installed, relinquish, see it gone.
func TestWorkflowCLI(t *testing.T) {
	data := t.TempDir()
	must(t, "admin", "--data", data, "create-human", "--name", "alice")
	must(t, "admin", "--data", data, "create-human", "--name", "carl")
	must(t, "admin", "--data", data, "grant", "--name", "alice", "--role", "admin")
	must(t, "admin", "--data", data, "create-client", "--owner", "alice", "--name", "ssh")
	atok := tokenRE.FindStringSubmatch(must(t, "admin", "--data", data, "issue-token", "--actor", "alice"))[1]
	ctok := tokenRE.FindStringSubmatch(must(t, "admin", "--data", data, "issue-token", "--actor", "carl"))[1]
	base := startServer(t, data)
	as := func(tok string, args ...string) string {
		return must(t, append(args, "--server", base, "--token", tok)...)
	}

	out := as(atok, "workflows", "put", "prod-ssh", "--type", "ssh-authorized-keys", "--group", "prod", "--max-duration", "8h")
	assert.Contains(t, out, "early end yes")
	assert.Contains(t, as(ctok, "workflows"), "prod-ssh")

	xtok := strings.TrimSpace(must(t, "executor", "register", "--server", base, "--name", "zone-a"))
	require.True(t, strings.HasPrefix(xtok, "apx_"), xtok)
	assert.Contains(t, as(atok, "executors"), "pending")
	assert.Contains(t, as(atok, "executors", "approve", "zone-a", "--group", "prod"), "zone-a: active, groups prod")

	policy := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(policy, []byte(`{"client": "ssh", "key": "prod-ssh", "title": "Prod SSH",
		"panel": ["alice"], "quorum": 1, "workflow": "prod-ssh", "requesters": {"humans": ["*"]},
		"duration": {"requested": "4h", "required": true},
		"scope": {"fields": [
			{"name": "hosts", "type": "set", "items": [{"key": "db-1"}, {"key": "db-2"}], "requested": ["db-1", "db-2"]},
			{"name": "account", "type": "level", "values": ["app", "deploy"], "requested": "deploy"},
			{"name": "public_key", "type": "text", "requested": ""}]}}`), 0o600))
	as(atok, "standing", "create", policy)

	// The executor, with its own local config.
	home := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "executor.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(fmt.Sprintf(`server: %s
instances:
  prod-ssh:
    type: ssh-authorized-keys
    max_duration: 8h
    config:
      hosts: {db-1: {local: true}, db-2: {local: true}}
      accounts: [app, deploy]
      authorized_keys: %s/{account}/authorized_keys
`, base, home)), 0o600))
	cfg, err := executor.LoadConfig(cfgPath)
	require.NoError(t, err)
	ex, err := executor.New(context.Background(), executor.Options{API: client.New(base, xtok), Config: cfg,
		StateDir: t.TempDir(), Log: zerolog.Nop()})
	require.NoError(t, err)

	// carl asks for db-2 as app for 30 minutes, with his own key.
	pk, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	spk, err := ssh.NewPublicKey(pk)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "id_ed25519.pub")
	require.NoError(t, os.WriteFile(keyFile, ssh.MarshalAuthorizedKey(spk), 0o600))
	_, errOut, err := cli(t, "request", "prod-ssh", "--server", base, "--token", ctok, "--set", "hosts=db-2",
		"--set", "account=app", "--duration", "30m", "--justification", "OPS-7", "--key", keyFile, "--no-wait")
	require.NoError(t, err, errOut)
	assert.Contains(t, errOut, "key SHA256:")
	id := regexp.MustCompile(`request (\S+)`).FindStringSubmatch(errOut)[1]

	as(atok, "vote", id, "approve")
	ok, err := ex.Step(context.Background(), time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	keys, err := os.ReadFile(filepath.Join(home, "app", "authorized_keys"))
	require.NoError(t, err)
	assert.Contains(t, string(keys), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(spk))))
	assert.Contains(t, as(ctok, "status", id, "--json"), `"state": "active"`)

	as(ctok, "done", id)
	ok, err = ex.Step(context.Background(), time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	keys, err = os.ReadFile(filepath.Join(home, "app", "authorized_keys"))
	require.NoError(t, err)
	assert.NotContains(t, string(keys), "approval:")

	// executor test runs the instance end to end, without the server.
	out = must(t, "executor", "test", "--config", cfgPath, "--instance", "prod-ssh", "--set", "hosts=db-1",
		"--set", "account=deploy")
	assert.Contains(t, out, "revoke again (idem)")
	assert.NotContains(t, out, "FAILED")
	assert.Contains(t, out, "native expiry true, early end yes")
}
