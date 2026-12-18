//go:build unix

package execwf

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/workflow"
)

var t0 = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

type fixture struct {
	e   *Exec
	dir string
	log string
}

// script writes an executable sh script and returns its path.
func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755))
	return p
}

func newFixture(t *testing.T, cfg string, scripts map[string]string) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{dir: dir, log: filepath.Join(dir, "log")}
	for name, body := range scripts {
		body = strings.ReplaceAll(body, "$LOG", f.log)
		body = strings.ReplaceAll(body, "$DIR", dir)
		p := script(t, dir, name, body)
		cfg = strings.ReplaceAll(cfg, "{"+name+"}", p)
	}
	e, err := New(workflow.Env{
		Instance: "sudo",
		Decode:   func(v any) error { return yaml.Unmarshal([]byte(cfg), v) },
		StateDir: t.TempDir(),
		Now:      func() time.Time { return t0 },
	})
	require.NoError(t, err)
	f.e = e
	return f
}

func (f *fixture) readLog(t *testing.T) string {
	b, err := os.ReadFile(f.log)
	if os.IsNotExist(err) {
		return ""
	}
	require.NoError(t, err)
	return string(b)
}

func grantTask() workflow.Task {
	vu := t0.Add(time.Hour)
	return workflow.Task{
		Kind: workflow.KindGrant, GrantID: "g1", RequestID: "r1", Instance: "sudo", Type: TypeName,
		Scope:      scope.Values{"hosts": json.RawMessage(`["db-1"]`), "level": json.RawMessage(`"root"`)},
		ValidUntil: &vu, PublicKey: "ssh-ed25519 AAAA",
		Requester: workflow.Requester{ID: "u1", Name: "alice", Kind: "human", Email: "a@example.com", Subject: "sub-1", Issuer: "https://idp"},
		Installed: json.RawMessage(`{"prev":true}`),
	}
}

const basic = `grant: ["{grant}", "--flag"]
revoke: ["{revoke}"]
timeout: 5s
`

func TestGrantProtocol(t *testing.T) {
	f := newFixture(t, basic, map[string]string{
		"grant":  `cat > "$DIR/stdin.json"; printf '%s\n' "$@" > "$DIR/args"; echo '{"state":"active","installed":{"file":"/etc/sudoers.d/g1"},"artifact":"art","details":"ok"}'`,
		"revoke": `cat >> "$LOG"; echo >> "$LOG"`,
	})
	out, err := f.e.Grant(context.Background(), grantTask())
	require.NoError(t, err)
	assert.JSONEq(t, `{"file":"/etc/sudoers.d/g1"}`, string(out.Installed))
	assert.Equal(t, "art", out.Artifact)
	assert.Equal(t, "ok", out.Details)

	b, err := os.ReadFile(filepath.Join(f.dir, "stdin.json"))
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"kind": "grant", "grant_id": "g1", "request_id": "r1", "instance": "sudo",
		"requester": {"name": "alice", "kind": "human", "email": "a@example.com", "subject": "sub-1"},
		"scope": {"hosts": ["db-1"], "level": "root"},
		"valid_until": "2026-12-17T13:00:00Z", "public_key": "ssh-ed25519 AAAA",
		"installed": {"prev": true}
	}`, string(b))
	args, _ := os.ReadFile(filepath.Join(f.dir, "args"))
	assert.Equal(t, "--flag\n", string(args))
	assert.Equal(t, workflow.Caps{NativeExpiry: false, EarlyEnd: workflow.EarlyEndYes}, f.e.Caps())
}

func TestEnvironmentIsAllowListed(t *testing.T) {
	t.Setenv("EXECWF_ALLOWED", "yes")
	t.Setenv("EXECWF_SECRET", "hunter2")
	f := newFixture(t, basic+"env: [PATH, EXECWF_ALLOWED, EXECWF_UNSET]\n", map[string]string{
		"grant":  `env > "$DIR/env"`,
		"revoke": `true`,
	})
	_, err := f.e.Grant(context.Background(), grantTask())
	require.NoError(t, err)
	b, _ := os.ReadFile(filepath.Join(f.dir, "env"))
	assert.Contains(t, string(b), "EXECWF_ALLOWED=yes")
	assert.Contains(t, string(b), "PATH=")
	assert.NotContains(t, string(b), "hunter2")
	assert.NotContains(t, string(b), "EXECWF_UNSET")

	f2 := newFixture(t, basic, map[string]string{"grant": `env > "$DIR/env"`, "revoke": `true`})
	_, err = f2.e.Grant(context.Background(), grantTask())
	require.NoError(t, err)
	b, _ = os.ReadFile(filepath.Join(f2.dir, "env"))
	assert.NotContains(t, string(b), "EXECWF_ALLOWED")
}

func TestFailures(t *testing.T) {
	cases := map[string]struct {
		body      string
		permanent bool
		contains  string
	}{
		"exit 1":         {`echo "line one" >&2; printf 'boom\033[31m\001' >&2; exit 1`, false, "line one boom"},
		"exit 3":         {`echo "host not allowed" >&2; exit 3`, true, "host not allowed"},
		"bad json":       {`echo 'not json'`, false, "not a JSON result"},
		"state failed":   {`echo '{"state":"failed","details":"no such role"}'`, false, "no such role"},
		"huge stdout":    {`head -c 2000000 /dev/zero | tr '\0' x`, false, "exceeds 1 MiB"},
		"long stderr":    {`i=0; while [ $i -lt 300 ]; do printf 'abcdefghij' >&2; i=$((i+1)); done; printf END >&2; exit 2`, false, "END"},
		"killed by self": {`kill -9 $$`, false, "signal"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, basic, map[string]string{"grant": c.body, "revoke": `true`})
			_, err := f.e.Grant(context.Background(), grantTask())
			require.Error(t, err)
			assert.Equal(t, c.permanent, workflow.IsPermanent(err), err)
			assert.Contains(t, err.Error(), c.contains)
			assert.NotContains(t, err.Error(), "\033")
			assert.NotContains(t, err.Error(), "\001")
			assert.Less(t, len(err.Error()), StderrTail+200)
		})
	}
}

func TestTimeoutKillsProcessGroup(t *testing.T) {
	f := newFixture(t, "grant: [\"{grant}\"]\nrevoke: [\"{revoke}\"]\ntimeout: 300ms\n", map[string]string{
		"grant":  `echo started >&2; sleep 30 & sleep 30; echo done`,
		"revoke": `true`,
	})
	start := time.Now()
	_, err := f.e.Grant(context.Background(), grantTask())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "timed out")
	assert.False(t, workflow.IsPermanent(err))
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestRevokeIdempotentAndFromInstalledOnly(t *testing.T) {
	f := newFixture(t, basic, map[string]string{
		"grant":  `true`,
		"revoke": `cat >> "$LOG"; echo >> "$LOG"`,
	})
	rv := workflow.Task{GrantID: "g1", Instance: "sudo", Installed: json.RawMessage(`{"file":"x"}`)}
	require.NoError(t, f.e.Revoke(context.Background(), rv))
	require.NoError(t, f.e.Revoke(context.Background(), rv))
	lines := strings.Split(strings.TrimSpace(f.readLog(t)), "\n")
	require.Len(t, lines, 2)
	var in Input
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &in))
	assert.Equal(t, "revoke", in.Kind)
	assert.Equal(t, "g1", in.GrantID)
	assert.JSONEq(t, `{"file":"x"}`, string(in.Installed))
	assert.Nil(t, in.ValidUntil)

	assert.True(t, workflow.IsPermanent(f.e.Revoke(context.Background(), workflow.Task{})))
}

func TestGrantTwice(t *testing.T) {
	f := newFixture(t, basic, map[string]string{
		"grant":  `touch "$DIR/state"; echo '{"installed":{"n":1}}'`,
		"revoke": `true`,
	})
	for range 2 {
		out, err := f.e.Grant(context.Background(), grantTask())
		require.NoError(t, err)
		assert.JSONEq(t, `{"n":1}`, string(out.Installed))
	}
}

func TestUpdateWithoutCommandRevokesThenGrants(t *testing.T) {
	f := newFixture(t, basic, map[string]string{
		"grant":  `read -r l; echo "grant $l" >> "$LOG"; echo '{"installed":{"v":2}}'`,
		"revoke": `read -r l; echo "revoke $l" >> "$LOG"`,
	})
	tk := grantTask()
	tk.Kind = workflow.KindUpdate
	out, err := f.e.Update(context.Background(), tk)
	require.NoError(t, err)
	assert.JSONEq(t, `{"v":2}`, string(out.Installed))
	lines := strings.Split(strings.TrimSpace(f.readLog(t)), "\n")
	require.Len(t, lines, 2)
	assert.True(t, strings.HasPrefix(lines[0], `revoke {"kind":"revoke"`), lines[0])
	assert.Contains(t, lines[0], `"installed":{"prev":true}`)
	assert.True(t, strings.HasPrefix(lines[1], `grant {"kind":"grant"`), lines[1])
	assert.NotContains(t, lines[1], `"installed"`)
}

func TestUpdateCommand(t *testing.T) {
	f := newFixture(t, basic+"update: [\"{update}\"]\n", map[string]string{
		"grant":  `exit 1`,
		"revoke": `exit 1`,
		"update": `cat > "$LOG"; echo '{"details":"narrowed"}'`,
	})
	out, err := f.e.Update(context.Background(), grantTask())
	require.NoError(t, err)
	assert.Equal(t, "narrowed", out.Details)
	var in Input
	require.NoError(t, json.Unmarshal([]byte(f.readLog(t)), &in))
	assert.Equal(t, "update", in.Kind)
}

func TestLocalLimits(t *testing.T) {
	f := newFixture(t, basic, map[string]string{"grant": `touch "$LOG"`, "revoke": `true`})
	tk := grantTask()
	past := t0.Add(-time.Second)
	tk.ValidUntil = &past
	_, err := f.e.Grant(context.Background(), tk)
	assert.True(t, workflow.IsPermanent(err))
	_, err = f.e.Update(context.Background(), tk)
	assert.True(t, workflow.IsPermanent(err))
	_, err = os.Stat(f.log)
	assert.True(t, os.IsNotExist(err), "command must not run")
}

func TestReconcile(t *testing.T) {
	f := newFixture(t, basic+"reconcile: [\"{reconcile}\"]\n", map[string]string{
		"grant":     `true`,
		"revoke":    `true`,
		"reconcile": `cat > "$LOG"; echo '{"removed":["orphan-id"]}'`,
	})
	removed, err := f.e.Reconcile(context.Background(), map[string]bool{"b": true, "a": true, "gone": false})
	require.NoError(t, err)
	assert.Equal(t, []string{"orphan-id"}, removed)
	assert.JSONEq(t, `{"kind":"reconcile","instance":"sudo","active":["a","b"]}`, f.readLog(t))

	f2 := newFixture(t, basic, map[string]string{"grant": `true`, "revoke": `true`})
	removed, err = f2.e.Reconcile(context.Background(), map[string]bool{"a": true})
	require.NoError(t, err)
	assert.Empty(t, removed)
}

func TestConfig(t *testing.T) {
	bad := map[string]string{
		"no grant":     "revoke: [x]\n",
		"no revoke":    "grant: [x]\n",
		"empty argv0":  "grant: [\"\"]\nrevoke: [x]\n",
		"bad timeout":  "grant: [x]\nrevoke: [x]\ntimeout: forever\n",
		"bad env":      "grant: [x]\nrevoke: [x]\nenv: [\"A=B\"]\n",
		"bad earlyend": "grant: [x]\nrevoke: [x]\nearly_end: maybe\n",
	}
	for name, cfg := range bad {
		_, err := workflow.New(TypeName, workflow.Env{Decode: func(v any) error { return yaml.Unmarshal([]byte(cfg), v) }})
		assert.Error(t, err, name)
	}
	e, err := New(workflow.Env{Decode: func(v any) error {
		return yaml.Unmarshal([]byte("grant: [x]\nrevoke: [x]\nnative_expiry: true\nearly_end: no\n"), v)
	}})
	require.NoError(t, err)
	assert.Equal(t, workflow.Caps{NativeExpiry: true, EarlyEnd: workflow.EarlyEndNo}, e.Caps())
	assert.Equal(t, DefaultTimeout, e.timeout)
}
