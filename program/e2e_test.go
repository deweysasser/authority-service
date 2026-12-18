package program

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/client"
	"github.com/deweysasser/authority-service/internal/server"
)

// cli runs one command line in-process, as main does, and returns stdout
// and stderr. Commands must not run concurrently (stdout is global).
func cli(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	stdout, stderr = &out, &errb
	defer func() { stdout, stderr = os.Stdout, os.Stderr }()
	var opts Options
	kctx, err := opts.Parse(args)
	if err != nil {
		return out.String(), errb.String(), err
	}
	ctx := log.Logger.WithContext(context.Background())
	kctx.BindTo(ctx, (*context.Context)(nil))
	kctx.Bind(log.Logger)
	err = kctx.Run(&opts)
	return out.String(), errb.String(), err
}

var tokenRE = regexp.MustCompile(`token (ap[a-z]_\S+)`)

func must(t *testing.T, args ...string) string {
	t.Helper()
	out, errOut, err := cli(t, args...)
	require.NoError(t, err, "%v\nstdout: %s\nstderr: %s", args, out, errOut)
	return out
}

func TestEndToEnd(t *testing.T) {
	data := t.TempDir()
	must(t, "admin", "--data", data, "create-human", "--name", "alice")
	must(t, "admin", "--data", data, "create-human", "--name", "bob")
	ctok := tokenRE.FindStringSubmatch(must(t, "admin", "--data", data, "create-client", "--owner", "alice", "--name", "broker"))[1]
	atok := tokenRE.FindStringSubmatch(must(t, "admin", "--data", data, "issue-token", "--actor", "alice"))[1]
	must(t, "admin", "--data", data, "accept-client", "--human", "bob", "--client", "broker")

	_, _, err := cli(t, "admin", "--data", data, "create-human", "--name", "alice")
	assert.Error(t, err, "duplicate name")

	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan string, 1)
	sc := &ServerCmd{Data: data, Listen: "127.0.0.1:0", ready: func(a string) { addrc <- a }}
	done := make(chan error, 1)
	go func() { done <- sc.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			assert.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	var base string
	select {
	case a := <-addrc:
		base = "http://" + a
	case err := <-done:
		t.Fatalf("server failed: %v", err)
	}

	scopeFile := filepath.Join(t.TempDir(), "scope.json")
	require.NoError(t, os.WriteFile(scopeFile, []byte(`{"fields": [
		{"name": "role", "type": "level", "values": ["read", "admin"], "requested": "admin"}]}`), 0o600))

	t.Run("ask without wait prints link and code", func(t *testing.T) {
		out, errOut, err := cli(t, "ask", "--server", base, "--token", ctok, "--to", "alice",
			"--title", "deploy", "--scope-file", scopeFile, "--duration", "2h")
		require.NoError(t, err, errOut)
		assert.Regexp(t, `approval link: `+regexp.QuoteMeta(base)+`/r/\S+`, errOut)
		assert.Regexp(t, `code: [2-9A-Z]{3}-[2-9A-Z]{3}`, errOut)
		assert.Contains(t, out, "[pending]")

		id := regexp.MustCompile(`request (\S+)`).FindStringSubmatch(errOut)[1]
		out = must(t, "inbox", "--server", base, "--token", atok)
		assert.Contains(t, out, id)

		out = must(t, "vote", "--server", base, "--token", atok, id, "approve",
			"--set", `role="read"`, "--duration", "1h", "--note", "read only")
		assert.Contains(t, out, "[approved]")
		assert.Contains(t, out, `role: "read"`)

		_, _, err = cli(t, "vote", "--server", base, "--token", atok, id, "approve", "--set", `role="nope"`)
		var apiErr *client.Error
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, "scope-widened", apiErr.Type)
		assert.Contains(t, apiErr.Detail, "unknown level")

		out = must(t, "end", "--server", base, "--token", atok, id)
		assert.Contains(t, out, "[lapsed]")
	})

	t.Run("two approvers and an until", func(t *testing.T) {
		btok := tokenRE.FindStringSubmatch(must(t, "admin", "--data", data, "issue-token", "--actor", "bob"))[1]
		until := time.Now().UTC().Add(45 * time.Minute).Truncate(time.Second)
		_, errOut, err := cli(t, "ask", "--server", base, "--token", ctok, "--to", "alice,bob", "--quorum", "2",
			"--title", "rotate keys", "--until", until.Format(time.RFC3339), "--duration-required")
		require.NoError(t, err, errOut)
		id := regexp.MustCompile(`request (\S+)`).FindStringSubmatch(errOut)[1]
		out := must(t, "vote", "--server", base, "--token", atok, id, "approve", "--duration", "30m")
		assert.Contains(t, out, "approve by alice for up to 30m0s once enough approve, not past "+until.Format(time.RFC3339))
		out = must(t, "vote", "--server", base, "--token", btok, id, "approve", "--duration", "2h")
		assert.Contains(t, out, "[approved]")
		assert.Regexp(t, `approve by alice until \d{4}-`, out)
		assert.Contains(t, out, "approve by bob until "+until.Format(time.RFC3339))
	})

	t.Run("ask --wait exits with the result", func(t *testing.T) {
		code := -1
		exitFunc = func(c int) { code = c }
		defer func() { exitFunc = os.Exit }()

		alice := client.New(base, atok)
		go func() {
			// Reject whatever arrives in alice's inbox.
			docs, err := alice.Inbox(context.Background(), server.MaxWait)
			if err == nil && len(docs) == 1 {
				_, _ = alice.Vote(context.Background(), docs[0].ID, server.VoteBody{Choice: "reject", Note: "no"})
			}
		}()
		out, errOut, err := cli(t, "ask", "--server", base, "--token", ctok, "--to", "alice",
			"--title", "drop table", "--wait")
		require.NoError(t, err, errOut)
		assert.Contains(t, out, "[rejected]")
		assert.Equal(t, ExitRejected, code)
	})

	t.Run("bad token", func(t *testing.T) {
		_, _, err := cli(t, "inbox", "--server", base, "--token", "aph_wrong")
		var apiErr *client.Error
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, 401, apiErr.Status)
	})

	t.Run("channels", func(t *testing.T) {
		id := strings.TrimSpace(must(t, "channels", "add", "signal", "+15551112222", "--server", base, "--token", atok,
			"--quiet-start", "22:00", "--quiet-end", "07:00", "--tz", "Europe/Berlin"))
		out := must(t, "channels", "--server", base, "--token", atok)
		assert.Contains(t, out, id)
		assert.Contains(t, out, "unverified")
		assert.Contains(t, out, "quiet 22:00-07:00 Europe/Berlin")
		_, _, err := cli(t, "channels", "verify", id, "000000", "--server", base, "--token", atok)
		assert.Error(t, err)
		must(t, "channels", "rm", id, "--server", base, "--token", atok)
		assert.NotContains(t, must(t, "channels", "--server", base, "--token", atok), id)
	})
}

// TestRequireTLS: --require-tls refuses to start on a non-https public URL
// (and releases its listener).
func TestRequireTLS(t *testing.T) {
	sc := &ServerCmd{Data: t.TempDir(), Listen: "127.0.0.1:0", PublicURL: "http://approval.example", RequireTLS: true}
	err := sc.Run(context.Background())
	require.ErrorContains(t, err, "--require-tls")
}
