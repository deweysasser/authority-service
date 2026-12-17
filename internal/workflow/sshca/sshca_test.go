package sshca

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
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

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func writeCA(t *testing.T, dir string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	p := filepath.Join(dir, "ca")
	require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(blk), 0o600))
	return p
}

type fixture struct {
	ca    *CA
	clk   *clock
	cfg   string
	state string
	dir   string
}

func (f *fixture) reopen(t *testing.T) {
	t.Helper()
	ca, err := New(workflow.Env{
		Instance: "prod-ssh",
		Decode:   func(v any) error { return yaml.Unmarshal([]byte(f.cfg), v) },
		StateDir: f.state,
		Now:      f.clk.now,
	})
	require.NoError(t, err)
	f.ca = ca
}

func newFixture(t *testing.T, extra string) *fixture {
	t.Helper()
	dir := t.TempDir()
	key := writeCA(t, dir)
	cfg := fmt.Sprintf("ca_key: %q\nprincipals:\n  app: [\"{user}\"]\n  deploy: [deploy]\n  root: [root, \"{user}\"]\n", key)
	if !strings.Contains(extra, "user_pattern:") {
		cfg += "user_pattern: \"[a-z][a-z0-9_-]*\"\n"
	}
	cfg += strings.ReplaceAll(extra, "$DIR", dir)
	f := &fixture{clk: &clock{t0}, cfg: cfg, state: filepath.Join(dir, "state"), dir: dir}
	f.reopen(t)
	return f
}

func vals(t *testing.T, m map[string]any) scope.Values {
	out := scope.Values{}
	for k, v := range m {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		out[k] = b
	}
	return out
}

func userKey(t *testing.T) (ssh.PublicKey, ssh.Signer) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pk, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	s, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return pk, s
}

func task(t *testing.T, id string, pk ssh.PublicKey, sc map[string]any) workflow.Task {
	vu := t0.Add(2 * time.Hour)
	return workflow.Task{
		Kind: workflow.KindGrant, GrantID: id, RequestID: "r-" + id, Instance: "prod-ssh", Type: TypeName,
		Scope: vals(t, sc), ValidUntil: &vu, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " alice@laptop",
		Requester: workflow.Requester{Name: "alice", Kind: "human", Email: "alice@example.com"},
	}
}

func parseCert(t *testing.T, artifact string) *ssh.Certificate {
	t.Helper()
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(artifact))
	require.NoError(t, err)
	cert, ok := pk.(*ssh.Certificate)
	require.True(t, ok)
	return cert
}

func TestGrantSignsCertificate(t *testing.T) {
	f := newFixture(t, "force_command: /usr/bin/true\nsource_address: 10.0.0.0/8\n")
	assert.Equal(t, workflow.Caps{NativeExpiry: true, EarlyEnd: workflow.EarlyEndNo}, f.ca.Caps())
	pk, _ := userKey(t)
	out, err := f.ca.Grant(context.Background(), task(t, "g1", pk, map[string]any{"account": "root", "pty": true, "agent_forwarding": true, "port_forwarding": false}))
	require.NoError(t, err)
	cert := parseCert(t, out.Artifact)
	assert.Equal(t, uint32(ssh.UserCert), cert.CertType)
	assert.Equal(t, []string{"root", "alice"}, cert.ValidPrincipals)
	assert.Equal(t, "approval:r-g1:alice", cert.KeyId)
	assert.Equal(t, uint64(1), cert.Serial)
	assert.Equal(t, uint64(t0.Add(-5*time.Minute).Unix()), cert.ValidAfter)
	assert.Equal(t, uint64(t0.Add(2*time.Hour).Unix()), cert.ValidBefore)
	assert.Equal(t, map[string]string{"permit-pty": "", "permit-agent-forwarding": ""}, cert.Extensions)
	assert.Equal(t, map[string]string{"force-command": "/usr/bin/true", "source-address": "10.0.0.0/8"}, cert.CriticalOptions)
	assert.Equal(t, ssh.FingerprintSHA256(pk), ssh.FingerprintSHA256(cert.Key))
	assert.Equal(t, f.ca.signer.PublicKey().Marshal(), cert.SignatureKey.Marshal())

	var in Installed
	require.NoError(t, json.Unmarshal(out.Installed, &in))
	assert.Equal(t, Installed{Serial: 1, ValidBefore: t0.Add(2 * time.Hour).Unix(), KeyID: "approval:r-g1:alice", Principals: []string{"root", "alice"}}, in)
	assert.NotContains(t, string(out.Installed), "PRIVATE")
	assert.NotContains(t, out.Artifact, "PRIVATE")
}

func TestSerialMonotonicAcrossRestart(t *testing.T) {
	f := newFixture(t, "")
	pk, _ := userKey(t)
	ctx := context.Background()
	var serials []uint64
	for i := range 3 {
		if i == 2 {
			f.reopen(t)
		}
		out, err := f.ca.Grant(ctx, task(t, fmt.Sprintf("g%d", i), pk, map[string]any{"account": "app"}))
		require.NoError(t, err)
		serials = append(serials, parseCert(t, out.Artifact).Serial)
	}
	assert.Equal(t, []uint64{1, 2, 3}, serials)
}

func TestCertCheckerHonoursValidity(t *testing.T) {
	f := newFixture(t, "")
	pk, _ := userKey(t)
	out, err := f.ca.Grant(context.Background(), task(t, "g1", pk, map[string]any{"account": "deploy"}))
	require.NoError(t, err)
	cert := parseCert(t, out.Artifact)
	caPub := f.ca.signer.PublicKey()
	at := t0.Add(time.Hour)
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool { return bytes.Equal(auth.Marshal(), caPub.Marshal()) },
		Clock:           func() time.Time { return at },
	}
	assert.NoError(t, checker.CheckCert("deploy", cert))
	assert.Error(t, checker.CheckCert("root", cert))
	_, err = checker.Authenticate(fakeConn{"deploy"}, cert)
	assert.NoError(t, err)
	at = t0.Add(2*time.Hour + time.Second)
	assert.Error(t, checker.CheckCert("deploy", cert))
	at = t0.Add(-10 * time.Minute)
	assert.Error(t, checker.CheckCert("deploy", cert))
}

type fakeConn struct{ user string }

func (c fakeConn) User() string        { return c.user }
func (fakeConn) SessionID() []byte     { return nil }
func (fakeConn) ClientVersion() []byte { return nil }
func (fakeConn) ServerVersion() []byte { return nil }
func (fakeConn) RemoteAddr() net.Addr  { return &net.TCPAddr{} }
func (fakeConn) LocalAddr() net.Addr   { return &net.TCPAddr{} }
func (c fakeConn) String() string      { return c.user }
func (fakeConn) Close() error          { return nil }
func (fakeConn) Wait() error           { return nil }
func (fakeConn) SendRequest(string, bool, []byte) (bool, []byte, error) {
	return false, nil, nil
}

func TestLocalLimitsArePermanent(t *testing.T) {
	f := newFixture(t, "")
	pk, _ := userKey(t)
	past := t0.Add(-time.Second)
	cases := map[string]func(*workflow.Task){
		"unknown account":                        func(tk *workflow.Task) { tk.Scope = vals(t, map[string]any{"account": "admin"}) },
		"no account":                             func(tk *workflow.Task) { tk.Scope = nil },
		"no valid_until":                         func(tk *workflow.Task) { tk.ValidUntil = nil },
		"past":                                   func(tk *workflow.Task) { tk.ValidUntil = &past },
		"bad user":                               func(tk *workflow.Task) { tk.Requester.Name = "alice,root" },
		"user named root":                        func(tk *workflow.Task) { tk.Requester.Name = "root" },
		"user named like a configured principal": func(tk *workflow.Task) { tk.Requester.Name = "deploy" },
		"options":                                func(tk *workflow.Task) { tk.PublicKey = `command="sh" ` + tk.PublicKey },
		"two lines":                              func(tk *workflow.Task) { tk.PublicKey += "\n" + tk.PublicKey },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			tk := task(t, "g1", pk, map[string]any{"account": "app"})
			mut(&tk)
			_, err := f.ca.Grant(context.Background(), tk)
			require.Error(t, err)
			assert.True(t, workflow.IsPermanent(err), err)
		})
	}
	// Refusals consume no serials.
	_, err := os.Stat(filepath.Join(f.state, serialFile))
	assert.True(t, os.IsNotExist(err))
}

func TestRefusesCertificateAsKey(t *testing.T) {
	f := newFixture(t, "")
	pk, _ := userKey(t)
	out, err := f.ca.Grant(context.Background(), task(t, "g1", pk, map[string]any{"account": "app"}))
	require.NoError(t, err)
	tk := task(t, "g2", pk, map[string]any{"account": "app"})
	tk.PublicKey = out.Artifact
	_, err = f.ca.Grant(context.Background(), tk)
	assert.True(t, workflow.IsPermanent(err))
}

func TestConfigValidation(t *testing.T) {
	dir := t.TempDir()
	key := writeCA(t, dir)
	loose := filepath.Join(dir, "loose")
	b, _ := os.ReadFile(key)
	require.NoError(t, os.WriteFile(loose, b, 0o644))
	require.NoError(t, os.Chmod(loose, 0o644))
	junk := filepath.Join(dir, "junk")
	require.NoError(t, os.WriteFile(junk, []byte("nope"), 0o600))
	cases := map[string]string{
		"no key":                      "principals: {app: [x]}\n",
		"missing key":                 fmt.Sprintf("ca_key: %q\nprincipals: {app: [x]}\n", filepath.Join(dir, "none")),
		"junk key":                    fmt.Sprintf("ca_key: %q\nprincipals: {app: [x]}\n", junk),
		"no principals":               fmt.Sprintf("ca_key: %q\n", key),
		"bad principal":               fmt.Sprintf("ca_key: %q\nprincipals: {app: [\"a,b\"]}\n", key),
		"bad source":                  fmt.Sprintf("ca_key: %q\nprincipals: {app: [x]}\nsource_address: nope\n", key),
		"krl no path":                 fmt.Sprintf("ca_key: %q\nprincipals: {app: [x]}\nkrl: {publish: [x]}\n", key),
		"bad user_pattern":            fmt.Sprintf("ca_key: %q\nprincipals: {app: [x]}\nuser_pattern: \"[\"\n", key),
		"{user} without user_pattern": fmt.Sprintf("ca_key: %q\nprincipals: {app: [\"{user}\"]}\n", key),
	}
	if runtime.GOOS != "windows" {
		cases["group readable"] = fmt.Sprintf("ca_key: %q\nprincipals: {app: [x]}\n", loose)
	}
	for name, cfg := range cases {
		_, err := workflow.New(TypeName, workflow.Env{StateDir: t.TempDir(), Decode: func(v any) error { return yaml.Unmarshal([]byte(cfg), v) }})
		if assert.Error(t, err, name) {
			assert.NotContains(t, err.Error(), "PRIVATE KEY", name)
		}
	}
}

func TestRevokeWithoutKRLAndReconcileLedger(t *testing.T) {
	f := newFixture(t, "")
	pk, _ := userKey(t)
	ctx := context.Background()
	out, err := f.ca.Grant(ctx, task(t, "g1", pk, map[string]any{"account": "app"}))
	require.NoError(t, err)
	rv := workflow.Task{GrantID: "g1", Instance: "prod-ssh", Installed: out.Installed}
	require.NoError(t, f.ca.Revoke(ctx, rv))
	require.NoError(t, f.ca.Revoke(ctx, rv))

	_, err = f.ca.Grant(ctx, task(t, "g2", pk, map[string]any{"account": "app"}))
	require.NoError(t, err)
	// Without a KRL nothing can be removed, so nothing is reported.
	removed, err := f.ca.Reconcile(ctx, map[string]bool{})
	require.NoError(t, err)
	assert.Empty(t, removed)
	// Expired entries are pruned.
	f.clk.t = t0.Add(3 * time.Hour)
	_, err = f.ca.Reconcile(ctx, map[string]bool{})
	require.NoError(t, err)
	led, err := f.ca.loadLedger()
	require.NoError(t, err)
	assert.Empty(t, led)
}

func krlFixture(t *testing.T) *fixture {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not in PATH")
	}
	extra := "krl:\n  path: $DIR/krl/prod-ssh.krl\n"
	if runtime.GOOS != "windows" {
		extra += "  publish: [\"sh\", \"-c\", \"cp \\\"$1\\\" \\\"$2\\\"\", \"publish\", \"{krl}\", \"$DIR/published.krl\"]\n"
	}
	f := newFixture(t, extra)
	assert.Equal(t, workflow.EarlyEndKRL, f.ca.Caps().EarlyEnd)
	return f
}

// revokedInKRL asks ssh-keygen whether the certificate is in the KRL.
func revokedInKRL(t *testing.T, krl, artifact string) bool {
	t.Helper()
	p := filepath.Join(t.TempDir(), "id-cert.pub")
	require.NoError(t, os.WriteFile(p, []byte(artifact), 0o644))
	out, err := exec.Command("ssh-keygen", "-Q", "-f", krl, p).CombinedOutput()
	if err == nil {
		assert.Contains(t, string(out), "ok")
		return false
	}
	assert.Contains(t, string(out), "REVOKED")
	return true
}

func TestKRLRevoke(t *testing.T) {
	f := krlFixture(t)
	ctx := context.Background()
	pk, _ := userKey(t)
	out1, err := f.ca.Grant(ctx, task(t, "g1", pk, map[string]any{"account": "app"}))
	require.NoError(t, err)
	out2, err := f.ca.Grant(ctx, task(t, "g2", pk, map[string]any{"account": "app"}))
	require.NoError(t, err)

	krl := filepath.Join(f.dir, "krl", "prod-ssh.krl")
	// Deadline-style revoke: only GrantID and Installed.
	rv := workflow.Task{GrantID: "g1", Instance: "prod-ssh", Installed: out1.Installed}
	require.NoError(t, f.ca.Revoke(ctx, rv))
	require.NoError(t, f.ca.Revoke(ctx, rv))
	assert.True(t, revokedInKRL(t, krl, out1.Artifact))
	assert.False(t, revokedInKRL(t, krl, out2.Artifact))
	if runtime.GOOS != "windows" {
		pub, err := os.ReadFile(filepath.Join(f.dir, "published.krl"))
		require.NoError(t, err)
		local, _ := os.ReadFile(krl)
		assert.Equal(t, local, pub)
	}

	// Expired serials leave the revoked set.
	f.clk.t = t0.Add(3 * time.Hour)
	require.NoError(t, f.ca.Revoke(ctx, workflow.Task{GrantID: "g2", Installed: out2.Installed}))
	var set []revoked
	require.NoError(t, loadJSON(filepath.Join(f.state, revokedFile), &set))
	assert.Empty(t, set)
}

func TestKRLUpdateAndRepeatGrantRevokeOldSerial(t *testing.T) {
	f := krlFixture(t)
	ctx := context.Background()
	pk, _ := userKey(t)
	krl := filepath.Join(f.dir, "krl", "prod-ssh.krl")

	tk := task(t, "g1", pk, map[string]any{"account": "root", "pty": true})
	out1, err := f.ca.Grant(ctx, tk)
	require.NoError(t, err)
	// A repeated grant issues a new certificate and revokes the first.
	out2, err := f.ca.Grant(ctx, tk)
	require.NoError(t, err)
	assert.True(t, revokedInKRL(t, krl, out1.Artifact))
	assert.False(t, revokedInKRL(t, krl, out2.Artifact))

	up := task(t, "g1", pk, map[string]any{"account": "app"})
	up.Kind = workflow.KindUpdate
	up.Installed = out2.Installed
	out3, err := f.ca.Update(ctx, up)
	require.NoError(t, err)
	c3 := parseCert(t, out3.Artifact)
	assert.Equal(t, []string{"alice"}, c3.ValidPrincipals)
	assert.Empty(t, c3.Extensions)
	assert.Equal(t, uint64(3), c3.Serial)
	assert.True(t, revokedInKRL(t, krl, out2.Artifact))
	assert.False(t, revokedInKRL(t, krl, out3.Artifact))
}

func TestKRLReconcile(t *testing.T) {
	f := krlFixture(t)
	ctx := context.Background()
	pk, _ := userKey(t)
	krl := filepath.Join(f.dir, "krl", "prod-ssh.krl")
	live, err := f.ca.Grant(ctx, task(t, "live", pk, map[string]any{"account": "app"}))
	require.NoError(t, err)
	orphan, err := f.ca.Grant(ctx, task(t, "orphan-id", pk, map[string]any{"account": "app"}))
	require.NoError(t, err)

	removed, err := f.ca.Reconcile(ctx, map[string]bool{"live": true})
	require.NoError(t, err)
	assert.Equal(t, []string{"orphan-id"}, removed)
	assert.True(t, revokedInKRL(t, krl, orphan.Artifact))
	assert.False(t, revokedInKRL(t, krl, live.Artifact))

	removed, err = f.ca.Reconcile(ctx, map[string]bool{"live": true})
	require.NoError(t, err)
	assert.Empty(t, removed)
}

// TestUserPatternIsAnchored: user_pattern must match the whole name, even
// with alternation.
func TestUserPatternIsAnchored(t *testing.T) {
	f := newFixture(t, "user_pattern: \"ab|cd\"\n")
	pk, _ := userKey(t)
	for name, ok := range map[string]bool{"ab": true, "cd": true, "abx": false, "xcd": false, "abcd": false} {
		tk := task(t, "g-"+name, pk, map[string]any{"account": "app"})
		tk.Requester.Name = name
		_, err := f.ca.Grant(context.Background(), tk)
		assert.Equal(t, ok, err == nil, "%s: %v", name, err)
	}
}

// TestUserPatternAndReserved: with user_pattern set, {user} is only a name
// matching it; reserved adds names it may never be.
func TestUserPatternAndReserved(t *testing.T) {
	f := newFixture(t, "user_pattern: \"[a-z]+-u\"\nreserved: [svc-u]\n")
	pk, _ := userKey(t)
	for name, ok := range map[string]bool{"alice": false, "alice-u": true, "svc-u": false, "postgres": false} {
		tk := task(t, "g-"+name, pk, map[string]any{"account": "app"})
		tk.Requester.Name = name
		_, err := f.ca.Grant(context.Background(), tk)
		if ok {
			assert.NoError(t, err, name)
		} else {
			assert.True(t, workflow.IsPermanent(err), "%s: %v", name, err)
		}
	}
}
