//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package sshkeys

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/workflow"
)

var t0 = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func pubKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pk, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}

// fixture is an instance with two hosts, each with its own root dir.
type fixture struct {
	k    *Keys
	root string
}

func (f *fixture) file(host, account string) string {
	return filepath.Join(f.root, host, account, ".ssh", "authorized_keys")
}

func (f *fixture) read(t *testing.T, host, account string) string {
	t.Helper()
	b, err := os.ReadFile(f.file(host, account))
	if os.IsNotExist(err) {
		return ""
	}
	require.NoError(t, err)
	return string(b)
}

func (f *fixture) write(t *testing.T, host, account, content string) {
	t.Helper()
	p := f.file(host, account)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
}

// shim stands in for ssh: it ignores options and the destination and
// runs the remote command locally.
const shim = `#!/bin/sh
for last; do :; done
exec sh -c "$last"
`

func newFixture(t *testing.T, remote bool, extra string) *fixture {
	t.Helper()
	root := t.TempDir()
	hostCfg := func(name string) string {
		tmpl := filepath.Join(root, name, "{account}", ".ssh", "authorized_keys")
		if remote {
			return fmt.Sprintf("  %s: {ssh: \"admin@%s.internal\", authorized_keys: %q}\n", name, name, tmpl)
		}
		return fmt.Sprintf("  %s: {local: true, authorized_keys: %q}\n", name, tmpl)
	}
	cfg := "hosts:\n" + hostCfg("db-1") + hostCfg("db-2") + "accounts: [app, deploy, root]\n"
	if remote {
		dir := t.TempDir()
		sh := filepath.Join(dir, "fake-ssh")
		require.NoError(t, os.WriteFile(sh, []byte(shim), 0o755))
		cfg += fmt.Sprintf("ssh_command: [%q, \"-o\", \"BatchMode=yes\"]\n", sh)
	}
	cfg += extra
	k, err := New(workflow.Env{
		Instance: "prod-keys",
		Decode:   func(v any) error { return yaml.Unmarshal([]byte(cfg), v) },
		StateDir: t.TempDir(),
		Now:      func() time.Time { return t0 },
	})
	require.NoError(t, err)
	return &fixture{k: k, root: root}
}

func vals(t *testing.T, m map[string]any) scope.Values {
	t.Helper()
	out := scope.Values{}
	for k, v := range m {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		out[k] = b
	}
	return out
}

func task(t *testing.T, id, key string, sc map[string]any) workflow.Task {
	vu := t0.Add(2 * time.Hour)
	return workflow.Task{
		Kind: workflow.KindGrant, GrantID: id, RequestID: "req-" + id, Instance: "prod-keys",
		Type: TypeName, Scope: vals(t, sc), ValidUntil: &vu, PublicKey: key,
		Requester: workflow.Requester{Name: "alice", Kind: "human"},
	}
}

func modes(t *testing.T, fn func(t *testing.T, remote bool)) {
	t.Run("local", func(t *testing.T) { fn(t, false) })
	t.Run("remote", func(t *testing.T) { fn(t, true) })
}

func countTag(s, id string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		if tag, ok := lineTag(l); ok && tag == id {
			n++
		}
	}
	return n
}

func TestGrantLineFormatAndIdempotency(t *testing.T) {
	modes(t, func(t *testing.T, remote bool) {
		f := newFixture(t, remote, "from: \"10.0.0.0/8\"\n")
		key := pubKey(t)
		f.write(t, "db-1", "app", "ssh-ed25519 AAAAuntagged admin@laptop\n")
		tk := task(t, "g1", key+" alice@laptop", map[string]any{
			"hosts": []string{"db-1", "db-2"}, "account": "app", "pty": true, "port_forwarding": false,
		})
		ctx := context.Background()
		out, err := f.k.Grant(ctx, tk)
		require.NoError(t, err)
		_, err = f.k.Grant(ctx, tk) // twice
		require.NoError(t, err)

		want := `restrict,expiry-time="20261217140000Z",pty,from="10.0.0.0/8" ` + key + " approval:g1"
		assert.Equal(t, "ssh-ed25519 AAAAuntagged admin@laptop\n"+want+"\n", f.read(t, "db-1", "app"))
		assert.Equal(t, want+"\n", f.read(t, "db-2", "app"))
		assert.Equal(t, "", f.read(t, "db-1", "deploy"))

		st, err := os.Stat(f.file("db-2", "app"))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
		dst, err := os.Stat(filepath.Dir(f.file("db-2", "app")))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), dst.Mode().Perm())

		var in Installed
		require.NoError(t, json.Unmarshal(out.Installed, &in))
		assert.Equal(t, Installed{Hosts: []string{"db-1", "db-2"}, Account: "app"}, in)
		assert.NotContains(t, string(out.Installed), "AAAA")
	})
}

func TestNoNativeExpiry(t *testing.T) {
	f := newFixture(t, false, "native_expiry: false\n")
	assert.Equal(t, workflow.Caps{NativeExpiry: false, EarlyEnd: workflow.EarlyEndYes}, f.k.Caps())
	key := pubKey(t)
	_, err := f.k.Grant(context.Background(), task(t, "g1", key, map[string]any{"hosts": []string{"db-1"}, "account": "deploy", "port_forwarding": true}))
	require.NoError(t, err)
	assert.Equal(t, "restrict,port-forwarding "+key+" approval:g1\n", f.read(t, "db-1", "deploy"))

	f2 := newFixture(t, false, "")
	assert.Equal(t, workflow.Caps{NativeExpiry: true, EarlyEnd: workflow.EarlyEndYes}, f2.k.Caps())
}

func TestRevokeTwiceAndFromInstalledOnly(t *testing.T) {
	modes(t, func(t *testing.T, remote bool) {
		f := newFixture(t, remote, "")
		ctx := context.Background()
		key := pubKey(t)
		f.write(t, "db-1", "deploy", "ssh-rsa AAAAkeep me\n")
		out, err := f.k.Grant(ctx, task(t, "g1", key, map[string]any{"hosts": []string{"db-1", "db-2"}, "account": "deploy"}))
		require.NoError(t, err)
		_, err = f.k.Grant(ctx, task(t, "g2", pubKey(t), map[string]any{"hosts": []string{"db-1"}, "account": "deploy"}))
		require.NoError(t, err)

		// The executor's own deadline revoke: only GrantID, Instance, Installed.
		rv := workflow.Task{GrantID: "g1", Instance: "prod-keys", Installed: out.Installed}
		require.NoError(t, f.k.Revoke(ctx, rv))
		require.NoError(t, f.k.Revoke(ctx, rv))
		assert.Equal(t, 0, countTag(f.read(t, "db-1", "deploy"), "g1"))
		assert.Equal(t, 1, countTag(f.read(t, "db-1", "deploy"), "g2"))
		assert.Contains(t, f.read(t, "db-1", "deploy"), "ssh-rsa AAAAkeep me\n")
		assert.Equal(t, "", f.read(t, "db-2", "deploy"))
	})
}

func TestRevokeWithoutInstalledSweeps(t *testing.T) {
	f := newFixture(t, false, "")
	ctx := context.Background()
	_, err := f.k.Grant(ctx, task(t, "g1", pubKey(t), map[string]any{"hosts": []string{"db-2"}, "account": "root"}))
	require.NoError(t, err)
	require.NoError(t, f.k.Revoke(ctx, workflow.Task{GrantID: "g1"}))
	assert.Equal(t, 0, countTag(f.read(t, "db-2", "root"), "g1"))
	// Nothing was created where nothing was installed.
	_, err = os.Stat(f.file("db-1", "app"))
	assert.True(t, os.IsNotExist(err))
}

func TestUpdateNarrowsHostsAndChangesAccount(t *testing.T) {
	modes(t, func(t *testing.T, remote bool) {
		f := newFixture(t, remote, "")
		ctx := context.Background()
		key := pubKey(t)
		out, err := f.k.Grant(ctx, task(t, "g1", key, map[string]any{"hosts": []string{"db-1", "db-2"}, "account": "deploy", "pty": true}))
		require.NoError(t, err)

		up := task(t, "g1", key, map[string]any{"hosts": []string{"db-1"}, "account": "deploy", "pty": false})
		up.Kind = workflow.KindUpdate
		vu := t0.Add(time.Hour)
		up.ValidUntil = &vu
		up.Installed = out.Installed
		out2, err := f.k.Update(ctx, up)
		require.NoError(t, err)
		assert.Equal(t, `restrict,expiry-time="20261217130000Z" `+key+" approval:g1\n", f.read(t, "db-1", "deploy"))
		assert.Equal(t, "", f.read(t, "db-2", "deploy"))
		assert.JSONEq(t, `{"hosts":["db-1"],"account":"deploy"}`, string(out2.Installed))

		// Account narrowed: the old account's file loses the line.
		up2 := task(t, "g1", key, map[string]any{"hosts": []string{"db-1"}, "account": "app"})
		up2.Installed = out2.Installed
		_, err = f.k.Update(ctx, up2)
		require.NoError(t, err)
		assert.Equal(t, "", f.read(t, "db-1", "deploy"))
		assert.Equal(t, 1, countTag(f.read(t, "db-1", "app"), "g1"))
	})
}

func TestReconcile(t *testing.T) {
	modes(t, func(t *testing.T, remote bool) {
		f := newFixture(t, remote, "")
		ctx := context.Background()
		_, err := f.k.Grant(ctx, task(t, "live", pubKey(t), map[string]any{"hosts": []string{"db-1"}, "account": "app"}))
		require.NoError(t, err)
		orphan := `restrict ssh-ed25519 AAAAorphan approval:orphan-id`
		f.write(t, "db-1", "app", f.read(t, "db-1", "app")+"ssh-ed25519 AAAAhuman bob@host\n"+orphan+"\n")
		f.write(t, "db-2", "root", "# comment\n"+orphan+"\n\nssh-rsa AAAAx approval-but-not-a-tag\n")

		removed, err := f.k.Reconcile(ctx, map[string]bool{"live": true})
		require.NoError(t, err)
		assert.Equal(t, []string{"orphan-id"}, removed)
		got := f.read(t, "db-1", "app")
		assert.Equal(t, 1, countTag(got, "live"))
		assert.Contains(t, got, "ssh-ed25519 AAAAhuman bob@host\n")
		assert.NotContains(t, got, "orphan")
		assert.Equal(t, "# comment\n\nssh-rsa AAAAx approval-but-not-a-tag\n", f.read(t, "db-2", "root"))

		removed, err = f.k.Reconcile(ctx, map[string]bool{"live": true})
		require.NoError(t, err)
		assert.Empty(t, removed)

		removed, err = f.k.Reconcile(ctx, map[string]bool{})
		require.NoError(t, err)
		assert.Equal(t, []string{"live"}, removed)
		assert.Equal(t, "ssh-ed25519 AAAAhuman bob@host\n", f.read(t, "db-1", "app"))
	})
}

func TestLocalLimitsArePermanent(t *testing.T) {
	f := newFixture(t, false, "")
	ctx := context.Background()
	key := pubKey(t)
	past := t0.Add(-time.Minute)
	cases := map[string]func(tk *workflow.Task){
		"unknown host": func(tk *workflow.Task) {
			tk.Scope = vals(t, map[string]any{"hosts": []string{"db-9"}, "account": "app"})
		},
		"no hosts": func(tk *workflow.Task) { tk.Scope = vals(t, map[string]any{"account": "app"}) },
		"unknown account": func(tk *workflow.Task) {
			tk.Scope = vals(t, map[string]any{"hosts": []string{"db-1"}, "account": "admin"})
		},
		"no valid_until": func(tk *workflow.Task) { tk.ValidUntil = nil },
		"past":           func(tk *workflow.Task) { tk.ValidUntil = &past },
		"bad grant id":   func(tk *workflow.Task) { tk.GrantID = "x\napproval:y" },
		"no key":         func(tk *workflow.Task) { tk.PublicKey = "" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			tk := task(t, "g1", key, map[string]any{"hosts": []string{"db-1"}, "account": "app"})
			mut(&tk)
			_, err := f.k.Grant(ctx, tk)
			require.Error(t, err)
			assert.True(t, workflow.IsPermanent(err), err)
			_, err = f.k.Update(ctx, tk)
			assert.True(t, workflow.IsPermanent(err), err)
		})
	}
	_, err := os.Stat(filepath.Join(f.root, "db-1"))
	assert.True(t, os.IsNotExist(err), "nothing written")
}

func TestKeySmuggling(t *testing.T) {
	key := pubKey(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	spk, _ := ssh.NewPublicKey(pub)
	cert := &ssh.Certificate{Key: spk, CertType: ssh.UserCert, ValidPrincipals: []string{"root"}, ValidBefore: ssh.CertTimeInfinity}
	require.NoError(t, cert.SignCert(rand.Reader, signer))
	certLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))

	bad := map[string]string{
		"command option":   `command="/bin/sh" ` + key,
		"options":          `no-pty,permitopen="*:*" ` + key,
		"embedded newline": key + " x\nssh-ed25519 AAAAevil approval:other",
		"second key":       key + "\r\n" + key,
		"certificate":      certLine,
		"garbage":          "not a key",
		"nul":              key + "\x00",
	}
	for name, s := range bad {
		_, err := ParsePublicKey(s)
		assert.Error(t, err, name)
	}
	// A comment, even one that looks like a tag or options, is dropped.
	got, err := ParsePublicKey("  " + key + ` approval:other-grant command="x"  `)
	require.NoError(t, err)
	assert.Equal(t, key, got)

	f := newFixture(t, false, "")
	_, err = f.k.Grant(context.Background(), task(t, "g1", `command="/bin/sh" `+key, map[string]any{"hosts": []string{"db-1"}, "account": "app"}))
	assert.True(t, workflow.IsPermanent(err))
	_, err = f.k.Grant(context.Background(), task(t, "g1", key+" approval:victim", map[string]any{"hosts": []string{"db-1"}, "account": "app"}))
	require.NoError(t, err)
	content := f.read(t, "db-1", "app")
	assert.Equal(t, 0, countTag(content, "victim"))
	assert.Equal(t, 1, strings.Count(content, "\n"))
}

func TestConfigValidation(t *testing.T) {
	bad := map[string]string{
		"no hosts":         "accounts: [app]\n",
		"no accounts":      "hosts: {h: {local: true}}\n",
		"both":             "hosts: {h: {local: true, ssh: a@b}}\naccounts: [app]\n",
		"neither":          "hosts: {h: {}}\naccounts: [app]\n",
		"option dest":      "hosts: {h: {ssh: \"-oProxyCommand=x\"}}\naccounts: [app]\n",
		"bad account":      "hosts: {h: {local: true}}\naccounts: [\"../etc\"]\n",
		"relative path":    "hosts: {h: {local: true}}\naccounts: [app]\nauthorized_keys: keys\n",
		"no placeholder":   "hosts: {h: {local: true}}\naccounts: [app, root]\nauthorized_keys: /x/keys\n",
		"bad from":         "hosts: {h: {local: true}}\naccounts: [app]\nfrom: 'nope'\n",
		"quote in from":    "hosts: {h: {local: true}}\naccounts: [app]\nfrom: '10.0.0.0/8\" ,command=\"x'\n",
		"bad timeout":      "hosts: {h: {local: true}}\naccounts: [app]\ntimeout: soon\n",
		"bad host path":    "hosts: {h: {local: true, authorized_keys: rel}}\naccounts: [app]\n",
		"duplicate accnts": "hosts: {h: {local: true}}\naccounts: [app, app]\n",
	}
	for name, cfg := range bad {
		_, err := workflow.New(TypeName, workflow.Env{Decode: func(v any) error { return yaml.Unmarshal([]byte(cfg), v) }})
		assert.Error(t, err, name)
	}
	_, err := workflow.New(TypeName, workflow.Env{Decode: func(v any) error {
		return yaml.Unmarshal([]byte("hosts: {h: {ssh: admin@h}}\naccounts: [app]\nfrom: 10.0.0.0/8,192.168.1.1\n"), v)
	}})
	assert.NoError(t, err)
}

func TestRemoteFailureReportsStderr(t *testing.T) {
	dir := t.TempDir()
	sh := filepath.Join(dir, "fake-ssh")
	require.NoError(t, os.WriteFile(sh, []byte("#!/bin/sh\necho 'connection refused\x1b[31m' >&2\nexit 255\n"), 0o755))
	cfg := fmt.Sprintf("hosts: {h: {ssh: a@h}}\naccounts: [app]\nauthorized_keys: %s/{account}\nssh_command: [%q]\n", dir, sh)
	k, err := New(workflow.Env{Decode: func(v any) error { return yaml.Unmarshal([]byte(cfg), v) }, Now: func() time.Time { return t0 }})
	require.NoError(t, err)
	_, err = k.Grant(context.Background(), task(t, "g1", pubKey(t), map[string]any{"hosts": []string{"h"}, "account": "app"}))
	require.Error(t, err)
	assert.False(t, workflow.IsPermanent(err))
	assert.Contains(t, err.Error(), "connection refused")
	assert.NotContains(t, err.Error(), "\x1b")
	assert.NotContains(t, err.Error(), "AAAA")
}

func TestRemoteCommandIsConstant(t *testing.T) {
	// Request data never reaches argv: the remote command is the same
	// constant for every edit.
	assert.NotContains(t, remoteCommand, "approval:g")
	assert.True(t, strings.HasPrefix(remoteCommand, "sh -c '"))
}

// An account owner can't redirect the edit with symlinks: a ~/.ssh that
// points at another account's directory, an authorized_keys or lock file
// that points elsewhere.
func TestRefusesSymlinks(t *testing.T) {
	modes(t, func(t *testing.T, remote bool) {
		ctx := context.Background()
		key := pubKey(t)
		grant := func(f *fixture) error {
			_, err := f.k.Grant(ctx, task(t, "g1", key, map[string]any{"hosts": []string{"db-1"}, "account": "app"}))
			return err
		}
		victim := func(f *fixture) string {
			f.write(t, "db-1", "root", "ssh-ed25519 AAAAroot admin@laptop\n")
			return filepath.Dir(f.file("db-1", "root"))
		}

		// ~app/.ssh -> ~root/.ssh
		f := newFixture(t, remote, "")
		target := victim(f)
		appDir := filepath.Dir(f.file("db-1", "app"))
		require.NoError(t, os.MkdirAll(filepath.Dir(appDir), 0o700))
		require.NoError(t, os.Symlink(target, appDir))
		assert.ErrorContains(t, grant(f), "symlink")
		assert.Equal(t, "ssh-ed25519 AAAAroot admin@laptop\n", f.read(t, "db-1", "root"), "root's keys untouched")

		// ~app/.ssh/authorized_keys -> ~root/.ssh/authorized_keys
		f = newFixture(t, remote, "")
		target = victim(f)
		require.NoError(t, os.MkdirAll(filepath.Dir(f.file("db-1", "app")), 0o700))
		require.NoError(t, os.Symlink(filepath.Join(target, "authorized_keys"), f.file("db-1", "app")))
		assert.ErrorContains(t, grant(f), "symlink")
		assert.Equal(t, "ssh-ed25519 AAAAroot admin@laptop\n", f.read(t, "db-1", "root"))

		// the lock file -> somewhere else
		f = newFixture(t, remote, "")
		target = victim(f)
		require.NoError(t, os.MkdirAll(filepath.Dir(f.file("db-1", "app")), 0o700))
		require.NoError(t, os.Symlink(filepath.Join(target, "planted"), f.file("db-1", "app")+".lock"))
		assert.ErrorContains(t, grant(f), "symlink")
		_, err := os.Lstat(filepath.Join(target, "planted"))
		assert.True(t, os.IsNotExist(err), "nothing created through the lock symlink")
	})
}

// rootSim makes the remote script believe it runs as root: a fake id
// (uid 0 until runuser has dropped privileges), a stat reporting root as
// owner except for paths ending with a marker, a find that reports
// paths containing a writable marker as group/world-writable, and a
// runuser that logs the account and runs the command.
type rootSim struct {
	bin, log string
}

func newRootSim(t *testing.T, notRoot, writable string) *rootSim {
	t.Helper()
	bin := t.TempDir()
	r := &rootSim{bin: bin, log: filepath.Join(bin, "runuser.log")}
	me := strconv.Itoa(os.Getuid())
	fake := map[string]string{
		"id": "#!/bin/sh\nif [ \"$1\" = -u ] && [ $# -eq 1 ] && [ -z \"${AP_ASUSER:-}\" ]; then echo 0; else echo " +
			me + "; fi\n",
		// stat [-c|-f] FMT -- PATH: root unless PATH ends with notRoot. With
		// notRoot "." only the literal cwd is the account's (a directory
		// swapped between the path check and the cd).
		// Modes are the real ones.
		"stat": "#!/bin/sh\ncase \"$2\" in %a|%Lp) exec /usr/bin/stat \"$@\" ;; esac\nfor last; do :; done\nm=" + shellQuote(notRoot) + "\n" +
			"if [ \"$m\" = . ]; then if [ \"$last\" = . ]; then echo " + me + "; else echo 0; fi; exit 0; fi\n" +
			"if [ \"$last\" = . ]; then last=$(pwd -P); fi\n" +
			"case \"$last\" in *\"$m\") [ -n \"$m\" ] && { echo " + me + "; exit 0; } ;; esac\necho 0\n",
		// find D -maxdepth 0 ! -perm -0002 ! -perm -0020 -print: prints D
		// unless it contains the writable marker.
		"find":    "#!/bin/sh\nm=" + shellQuote(writable) + "\ncase \"$1\" in *\"$m\"*) [ -n \"$m\" ] && exit 0 ;; esac\necho \"$1\"\n",
		"runuser": "#!/bin/sh\necho \"$2\" >> " + shellQuote(r.log) + "\nshift 3\nexec \"$@\"\n",
		"chown":   "#!/bin/sh\nexit 0\n", // we aren't really root
	}
	for name, script := range fake {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755))
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return r
}

// dropped reports which accounts runuser was asked to become.
func (r *rootSim) dropped(t *testing.T) string {
	b, err := os.ReadFile(r.log)
	if os.IsNotExist(err) {
		return ""
	}
	require.NoError(t, err)
	return string(b)
}

func grantDeploy(t *testing.T, f *fixture) error {
	tk := task(t, "g1", pubKey(t), map[string]any{"hosts": []string{"db-2"}, "account": "deploy"})
	_, err := f.k.Grant(context.Background(), tk)
	return err
}

// TestRemoteAsRoot: as root for another account, the script edits in
// place only where the key directory and everything above it (logical and
// physical path) is root's and writable by no one else; anywhere else it
// re-runs as the account; and it re-checks the directory it entered.
func TestRemoteAsRoot(t *testing.T) {
	t.Run("root's alone: edits in place", func(t *testing.T) {
		r := newRootSim(t, "", "")
		f := newFixture(t, true, "")
		require.NoError(t, os.MkdirAll(filepath.Dir(f.file("db-2", "deploy")), 0o700))
		require.NoError(t, grantDeploy(t, f))
		assert.Contains(t, f.read(t, "db-2", "deploy"), "approval:g1")
		assert.Empty(t, r.dropped(t), "no privilege drop needed")
	})
	t.Run("root's alone: an existing file keeps its mode", func(t *testing.T) {
		// Root's 0644 file must stay readable: sshd reads it as the account.
		newRootSim(t, "", "")
		f := newFixture(t, true, "")
		file := f.file("db-2", "deploy")
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
		require.NoError(t, os.WriteFile(file, []byte("ssh-ed25519 AAAA permanent\n"), 0o644))
		require.NoError(t, os.Chmod(file, 0o644)) // whatever the umask
		require.NoError(t, grantDeploy(t, f))
		assert.Contains(t, f.read(t, "db-2", "deploy"), "approval:g1")
		st, err := os.Stat(file)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), st.Mode().Perm())
	})
	t.Run("account's directory: runs as the account", func(t *testing.T) {
		r := newRootSim(t, ".ssh", "")
		f := newFixture(t, true, "")
		require.NoError(t, os.MkdirAll(filepath.Dir(f.file("db-2", "deploy")), 0o700))
		require.NoError(t, grantDeploy(t, f))
		assert.Contains(t, f.read(t, "db-2", "deploy"), "approval:g1")
		assert.Equal(t, "deploy\n", r.dropped(t))
	})
	t.Run("writable ancestor: runs as the account", func(t *testing.T) {
		r := newRootSim(t, "", "db-2")
		f := newFixture(t, true, "")
		require.NoError(t, os.MkdirAll(filepath.Dir(f.file("db-2", "deploy")), 0o700))
		require.NoError(t, grantDeploy(t, f))
		assert.Equal(t, "deploy\n", r.dropped(t))
	})
	t.Run("account's symlink on the path: runs as the account", func(t *testing.T) {
		// db-2/deploy is a symlink (to db-2/tgt) the account owns; every
		// real directory is root's.
		r := newRootSim(t, "/db-2/deploy", "")
		f := newFixture(t, true, "")
		tgt := filepath.Join(f.root, "db-2", "tgt")
		require.NoError(t, os.MkdirAll(filepath.Join(tgt, ".ssh"), 0o700))
		require.NoError(t, os.Symlink(tgt, filepath.Join(f.root, "db-2", "deploy")))
		require.NoError(t, grantDeploy(t, f))
		assert.Equal(t, "deploy\n", r.dropped(t), "a symlink the account owns is never trusted as root")
	})
	t.Run("root's symlink on the path: edits in place", func(t *testing.T) {
		r := newRootSim(t, "", "")
		f := newFixture(t, true, "")
		tgt := filepath.Join(f.root, "db-2", "tgt")
		require.NoError(t, os.MkdirAll(filepath.Join(tgt, ".ssh"), 0o700))
		require.NoError(t, os.Symlink(tgt, filepath.Join(f.root, "db-2", "deploy")))
		require.NoError(t, grantDeploy(t, f))
		assert.Empty(t, r.dropped(t))
		assert.Contains(t, f.read(t, "db-2", "deploy"), "approval:g1")
	})
	t.Run("directory swapped after the check: refused", func(t *testing.T) {
		r := newRootSim(t, ".", "")
		f := newFixture(t, true, "")
		require.NoError(t, os.MkdirAll(filepath.Dir(f.file("db-2", "deploy")), 0o700))
		require.ErrorContains(t, grantDeploy(t, f), "changed underfoot")
		assert.Empty(t, f.read(t, "db-2", "deploy"))
		assert.Empty(t, r.dropped(t))
	})
	t.Run("missing directory under a root parent: created root's, 0755", func(t *testing.T) {
		r := newRootSim(t, "", "")
		f := newFixture(t, true, "")
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Dir(f.file("db-2", "deploy"))), 0o700))
		require.NoError(t, grantDeploy(t, f))
		st, err := os.Stat(filepath.Dir(f.file("db-2", "deploy")))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o755), st.Mode().Perm())
		assert.Empty(t, r.dropped(t))
	})
}

// TestLocalRefusesFIFOAndOversize: a FIFO planted as the key file fails the
// edit at once instead of blocking every task on the instance, and a file
// too big to read whole is refused, not rewritten truncated.
func TestLocalRefusesFIFOAndOversize(t *testing.T) {
	f := newFixture(t, false, "")
	path := f.file("db-2", "deploy")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, syscall.Mkfifo(path, 0o600))
	done := make(chan error, 1)
	go func() { done <- grantDeploy(t, f) }()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "not a regular file")
	case <-time.After(10 * time.Second):
		t.Fatal("the edit blocked on a FIFO")
	}

	require.NoError(t, os.Remove(path))
	big := bytes.Repeat([]byte("# filler line\n"), maxKeyFile/14+2)
	require.NoError(t, os.WriteFile(path, big, 0o600))
	require.ErrorContains(t, grantDeploy(t, f), "refusing to rewrite")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, len(big), len(after), "left as it was")
}

// TestRemoteFindFailureIsUnsafe: if find can't vouch for a directory
// (missing, or failing), root doesn't edit in place.
func TestRemoteFindFailureIsUnsafe(t *testing.T) {
	r := newRootSim(t, "", "")
	require.NoError(t, os.WriteFile(filepath.Join(r.bin, "find"), []byte("#!/bin/sh\nexit 1\n"), 0o755))
	f := newFixture(t, true, "")
	require.NoError(t, os.MkdirAll(filepath.Dir(f.file("db-2", "deploy")), 0o700))
	require.NoError(t, grantDeploy(t, f))
	assert.Equal(t, "deploy\n", r.dropped(t))
}

// TestRemoteRefusesFIFO: the remote script refuses a key file that isn't a
// regular file instead of blocking on it.
func TestRemoteRefusesFIFO(t *testing.T) {
	f := newFixture(t, true, "")
	path := f.file("db-2", "deploy")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, syscall.Mkfifo(path, 0o600))
	done := make(chan error, 1)
	go func() { done <- grantDeploy(t, f) }()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "not a regular file")
	case <-time.After(20 * time.Second):
		t.Fatal("the remote edit blocked on a FIFO")
	}
}
