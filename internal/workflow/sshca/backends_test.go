package sshca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"github.com/deweysasser/authority-service/internal/workflow"
)

const vaultToken = "hvs.s3cr3t-vault-token"

// misbehave lets a fake CA issue something other than what was asked.
type misbehave func(c *ssh.Certificate, other ssh.PublicKey)

// fakeCA is the signing half shared by the fake Vault and step-ca.
type fakeCA struct {
	mu     sync.Mutex
	signer ssh.Signer
	clk    *clock
	serial uint64
	bad    misbehave
	status int // respond with this status instead, if non-zero
}

func newFakeCA(t *testing.T, clk *clock) *fakeCA {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	s, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return &fakeCA{signer: s, clk: clk, serial: 0xfeed0000}
}

func (f *fakeCA) issue(t *testing.T, cert *ssh.Certificate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.serial++
	cert.Serial = f.serial
	cert.CertType = ssh.UserCert
	signer := f.signer
	if f.bad != nil {
		other, _ := userKey(t)
		f.bad(cert, other)
		if cert.SignatureKey != nil { // asked to sign with another CA
			_, p, _ := ed25519.GenerateKey(rand.Reader)
			signer, _ = ssh.NewSignerFromKey(p)
			cert.SignatureKey = nil
		}
	}
	require.NoError(t, cert.SignCert(rand.Reader, signer))
}

func tlsServer(t *testing.T, h http.Handler) (*httptest.Server, string) {
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	p := filepath.Join(t.TempDir(), "root.pem")
	require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644))
	return srv, p
}

func writeSecret(t *testing.T, dir, name, content string) string {
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

func writeCAPub(t *testing.T, dir string, pk ssh.PublicKey) string {
	p := filepath.Join(dir, "ca.pub")
	require.NoError(t, os.WriteFile(p, ssh.MarshalAuthorizedKey(pk), 0o644))
	return p
}

// --- fake Vault ---

type fakeVault struct {
	*fakeCA
	t    *testing.T
	last map[string]any
}

func (v *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := v.t
	if r.URL.Path != "/v1/ssh-client-signer/sign/approval" || r.Method != http.MethodPost {
		http.Error(w, `{"errors":["no handler"]}`, http.StatusNotFound)
		return
	}
	if r.Header.Get("X-Vault-Token") != vaultToken {
		http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
		return
	}
	if v.status != 0 {
		// A careless server echoing the token back.
		http.Error(w, `{"errors":["nope `+vaultToken+`"]}`, v.status)
		return
	}
	var body struct {
		PublicKey       string            `json:"public_key"`
		ValidPrincipals string            `json:"valid_principals"`
		CertType        string            `json:"cert_type"`
		KeyID           string            `json:"key_id"`
		TTL             string            `json:"ttl"`
		Extensions      map[string]string `json:"extensions"`
		CriticalOptions map[string]string `json:"critical_options"`
	}
	raw := map[string]any{}
	b, _ := io.ReadAll(r.Body)
	require.NoError(t, json.Unmarshal(b, &body))
	require.NoError(t, json.Unmarshal(b, &raw))
	v.mu.Lock()
	v.last = raw
	v.mu.Unlock()
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(body.PublicKey))
	require.NoError(t, err)
	secs, err := strconv.Atoi(strings.TrimSuffix(body.TTL, "s"))
	require.NoError(t, err)
	require.Equal(t, "user", body.CertType)
	now := v.clk.now()
	cert := &ssh.Certificate{
		Key:             pk,
		KeyId:           body.KeyID,
		ValidPrincipals: strings.Split(body.ValidPrincipals, ","),
		ValidAfter:      uint64(now.Add(-30 * time.Second).Unix()),
		ValidBefore:     uint64(now.Add(time.Duration(secs) * time.Second).Unix()),
		Permissions:     ssh.Permissions{CriticalOptions: body.CriticalOptions, Extensions: body.Extensions},
	}
	v.issue(t, cert)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
		"serial_number": strconv.FormatUint(cert.Serial, 16),
		"signed_key":    string(ssh.MarshalAuthorizedKey(cert)),
	}})
}

type extFixture struct {
	*fixture
	fake *fakeCA
}

func vaultFixture(t *testing.T, extra string) (*extFixture, *fakeVault) {
	t.Helper()
	clk := &clock{t0}
	fca := newFakeCA(t, clk)
	fv := &fakeVault{fakeCA: fca, t: t}
	srv, root := tlsServer(t, fv)
	dir := t.TempDir()
	tok := writeSecret(t, dir, "vault.token", vaultToken+"\n")
	cfg := fmt.Sprintf(`backend: vault
vault:
  url: %s
  token_file: %q
  mount: ssh-client-signer
  role: approval
  ca_file: %q
principals:
  app: ["{user}"]
  root: [root, "{user}"]
user_pattern: "[a-z][a-z0-9_-]*"
`, srv.URL, tok, root)
	cfg += strings.ReplaceAll(strings.ReplaceAll(extra, "$DIR", dir), "$CAPUB", writeCAPub(t, dir, fca.signer.PublicKey()))
	f := &fixture{clk: clk, cfg: cfg, state: filepath.Join(dir, "state"), dir: dir}
	f.reopen(t)
	return &extFixture{fixture: f, fake: fca}, fv
}

func TestVaultSigns(t *testing.T) {
	f, fv := vaultFixture(t, "force_command: /usr/bin/true\nca_public_key: $CAPUB\n")
	pk, _ := userKey(t)
	out, err := f.ca.Grant(context.Background(), task(t, "g1", pk, map[string]any{"account": "root", "pty": true}))
	require.NoError(t, err)
	cert := parseCert(t, out.Artifact)
	assert.Equal(t, uint64(0xfeed0001), cert.Serial)
	assert.Equal(t, []string{"root", "alice"}, cert.ValidPrincipals)
	assert.Equal(t, uint64(t0.Add(2*time.Hour).Unix()), cert.ValidBefore)
	assert.Equal(t, map[string]string{"permit-pty": ""}, cert.Extensions)

	assert.Equal(t, "root,alice", fv.last["valid_principals"])
	assert.Equal(t, "7200s", fv.last["ttl"])
	assert.Equal(t, "approval:r-g1:alice", fv.last["key_id"])
	assert.Equal(t, map[string]any{"force-command": "/usr/bin/true"}, fv.last["critical_options"])

	var in Installed
	require.NoError(t, json.Unmarshal(out.Installed, &in))
	assert.Equal(t, Installed{Serial: 0xfeed0001, ValidBefore: t0.Add(2 * time.Hour).Unix(), KeyID: "approval:r-g1:alice", Principals: []string{"root", "alice"}}, in)
	led, err := f.ca.loadLedger()
	require.NoError(t, err)
	assert.Equal(t, []ledgerEntry{{GrantID: "g1", Serial: 0xfeed0001, ValidBefore: t0.Add(2 * time.Hour).Unix()}}, led)
	// No local serial counter for an external CA.
	_, err = os.Stat(filepath.Join(f.state, serialFile))
	assert.True(t, os.IsNotExist(err))
}

// refusals are the ways a CA can hand back more than was asked.
var refusals = map[string]misbehave{
	"wider principals": func(c *ssh.Certificate, _ ssh.PublicKey) { c.ValidPrincipals = append(c.ValidPrincipals, "root") },
	"longer validity":  func(c *ssh.Certificate, _ ssh.PublicKey) { c.ValidBefore += 3600 },
	"forever":          func(c *ssh.Certificate, _ ssh.PublicKey) { c.ValidBefore = ssh.CertTimeInfinity },
	"extra extension": func(c *ssh.Certificate, _ ssh.PublicKey) {
		c.Extensions = map[string]string{"permit-port-forwarding": ""}
	},
	"dropped force-command": func(c *ssh.Certificate, _ ssh.PublicKey) { c.CriticalOptions = nil },
	"other key":             func(c *ssh.Certificate, other ssh.PublicKey) { c.Key = other },
	"host cert":             func(c *ssh.Certificate, _ ssh.PublicKey) { c.CertType = ssh.HostCert },
	"other CA":              func(c *ssh.Certificate, other ssh.PublicKey) { c.SignatureKey = other },
}

func TestVaultRefusals(t *testing.T) {
	for name, bad := range refusals {
		t.Run(name, func(t *testing.T) {
			f, fv := vaultFixture(t, "force_command: /usr/bin/true\nca_public_key: $CAPUB\n")
			fv.bad = bad
			pk, _ := userKey(t)
			out, err := f.ca.Grant(context.Background(), task(t, "g1", pk, map[string]any{"account": "app"}))
			require.Error(t, err)
			assert.True(t, workflow.IsPermanent(err), err)
			assert.Empty(t, out.Artifact)
			led, err := f.ca.loadLedger()
			require.NoError(t, err)
			assert.Empty(t, led)
		})
	}
}

func TestVaultErrors(t *testing.T) {
	f, fv := vaultFixture(t, "")
	pk, _ := userKey(t)
	fv.status = http.StatusBadRequest
	_, err := f.ca.Grant(context.Background(), task(t, "g1", pk, map[string]any{"account": "app"}))
	require.Error(t, err)
	assert.True(t, workflow.IsPermanent(err))
	assert.NotContains(t, err.Error(), vaultToken)
	fv.status = http.StatusServiceUnavailable
	_, err = f.ca.Grant(context.Background(), task(t, "g1", pk, map[string]any{"account": "app"}))
	require.Error(t, err)
	assert.False(t, workflow.IsPermanent(err))
	assert.Contains(t, err.Error(), "HTTP 503")
	assert.NotContains(t, err.Error(), vaultToken)
}

func TestVaultKRL(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not in PATH")
	}
	f, _ := vaultFixture(t, "ca_public_key: $CAPUB\nkrl:\n  path: $DIR/krl/prod.krl\n")
	assert.Equal(t, workflow.EarlyEndKRL, f.ca.Caps().EarlyEnd)
	ctx := context.Background()
	pk, _ := userKey(t)
	out1, err := f.ca.Grant(ctx, task(t, "g1", pk, map[string]any{"account": "app"}))
	require.NoError(t, err)
	out2, err := f.ca.Grant(ctx, task(t, "g2", pk, map[string]any{"account": "app"}))
	require.NoError(t, err)
	require.NoError(t, f.ca.Revoke(ctx, workflow.Task{GrantID: "g1", Installed: out1.Installed}))
	krl := filepath.Join(f.dir, "krl", "prod.krl")
	assert.True(t, revokedInKRL(t, krl, out1.Artifact))
	assert.False(t, revokedInKRL(t, krl, out2.Artifact))
}

// --- fake step-ca ---

type fakeStepCA struct {
	*fakeCA
	t    *testing.T
	prov string
	pub  jose.JSONWebKey
	aud  string
	jtis map[string]bool
}

func stepErr(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "message": msg})
}

func (s *fakeStepCA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := s.t
	if r.URL.Path != "/1.0/ssh/sign" || r.Method != http.MethodPost {
		stepErr(w, http.StatusNotFound, "not found")
		return
	}
	if s.status != 0 {
		stepErr(w, s.status, "refused")
		return
	}
	var body struct {
		PublicKey    []byte   `json:"publicKey"`
		OTT          string   `json:"ott"`
		CertType     string   `json:"certType"`
		KeyID        string   `json:"keyID"`
		Principals   []string `json:"principals"`
		ValidAfter   string   `json:"validAfter"`
		ValidBefore  string   `json:"validBefore"`
		TemplateData struct {
			Extensions      map[string]string `json:"extensions"`
			CriticalOptions map[string]string `json:"criticalOptions"`
		} `json:"templateData"`
	}
	b, _ := io.ReadAll(r.Body)
	require.NoError(t, json.Unmarshal(b, &body))

	tok, err := jwt.ParseSigned(body.OTT, []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA, jose.RS256})
	if err != nil {
		stepErr(w, http.StatusUnauthorized, "bad token")
		return
	}
	if len(tok.Headers) != 1 || tok.Headers[0].KeyID != s.pub.KeyID {
		stepErr(w, http.StatusUnauthorized, "bad kid")
		return
	}
	var claims stepClaims
	if err := tok.Claims(s.pub.Key, &claims); err != nil {
		stepErr(w, http.StatusUnauthorized, "bad signature")
		return
	}
	now := s.clk.now()
	if err := claims.ValidateWithLeeway(jwt.Expected{Issuer: s.prov, AnyAudience: jwt.Audience{s.aud}, Time: now}, time.Minute); err != nil {
		stepErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	if claims.Expiry.Time().Sub(claims.IssuedAt.Time()) > 5*time.Minute || claims.ID == "" || s.jtis[claims.ID] {
		stepErr(w, http.StatusUnauthorized, "token lifetime or jti")
		return
	}
	s.jtis[claims.ID] = true
	o := claims.Step.SSH
	if o.CertType != body.CertType || o.KeyID != body.KeyID || strings.Join(o.Principals, ",") != strings.Join(body.Principals, ",") ||
		o.ValidAfter != body.ValidAfter || o.ValidBefore != body.ValidBefore || claims.Subject != body.KeyID {
		stepErr(w, http.StatusForbidden, "request doesn't match token")
		return
	}
	pk, err := ssh.ParsePublicKey(body.PublicKey)
	require.NoError(t, err)
	va, err := time.Parse(time.RFC3339, body.ValidAfter)
	require.NoError(t, err)
	vb, err := time.Parse(time.RFC3339, body.ValidBefore)
	require.NoError(t, err)
	cert := &ssh.Certificate{
		Key: pk, KeyId: body.KeyID, ValidPrincipals: body.Principals,
		ValidAfter: uint64(va.Unix()), ValidBefore: uint64(vb.Unix()),
		Permissions: ssh.Permissions{CriticalOptions: body.TemplateData.CriticalOptions, Extensions: body.TemplateData.Extensions},
	}
	s.issue(t, cert)
	_ = json.NewEncoder(w).Encode(map[string]any{"crt": base64.StdEncoding.EncodeToString(cert.Marshal())})
}

// provisionerKey writes a private JWK (encrypted with password if given)
// and returns its public half with the kid step-ca would expect.
func provisionerKey(t *testing.T, dir string, priv crypto.Signer, kid, password string) (string, jose.JSONWebKey) {
	jwk := jose.JSONWebKey{Key: priv, KeyID: kid}
	b, err := json.Marshal(jwk)
	require.NoError(t, err)
	pub := jwk.Public()
	if pub.KeyID == "" {
		tp, err := pub.Thumbprint(crypto.SHA256)
		require.NoError(t, err)
		pub.KeyID = base64.RawURLEncoding.EncodeToString(tp)
	}
	if password == "" {
		return writeSecret(t, dir, "prov.jwk", string(b)), pub
	}
	enc, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.PBES2_HS256_A128KW, Key: []byte(password)}, nil)
	require.NoError(t, err)
	obj, err := enc.Encrypt(b)
	require.NoError(t, err)
	ser := obj.FullSerialize()
	return writeSecret(t, dir, "prov.jwe", ser), pub
}

func stepFixture(t *testing.T, priv crypto.Signer, kid, password, extra string) (*extFixture, *fakeStepCA) {
	t.Helper()
	clk := &clock{t0}
	fca := newFakeCA(t, clk)
	dir := t.TempDir()
	keyFile, pub := provisionerKey(t, dir, priv, kid, password)
	fs := &fakeStepCA{fakeCA: fca, t: t, prov: "approval", pub: pub, jtis: map[string]bool{}}
	srv, root := tlsServer(t, fs)
	fs.aud = srv.URL + "/1.0/ssh/sign"
	cfg := fmt.Sprintf(`backend: step-ca
step_ca:
  url: %s/
  root_file: %q
  provisioner: approval
  provisioner_key_file: %q
`, srv.URL, root, keyFile)
	if password != "" {
		cfg += fmt.Sprintf("  provisioner_password_file: %q\n", writeSecret(t, dir, "pw", password+"\n"))
	}
	cfg += "principals:\n  app: [\"{user}\"]\n  root: [root, \"{user}\"]\nuser_pattern: \"[a-z][a-z0-9_-]*\"\n"
	cfg += strings.ReplaceAll(extra, "$CAPUB", writeCAPub(t, dir, fca.signer.PublicKey()))
	f := &fixture{clk: clk, cfg: cfg, state: filepath.Join(dir, "state"), dir: dir}
	f.reopen(t)
	return &extFixture{fixture: f, fake: fca}, fs
}

func TestStepCASigns(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	cases := map[string]struct {
		key     crypto.Signer
		kid, pw string
	}{
		"ES256 thumbprint kid": {key: ec},
		"EdDSA explicit kid":   {key: ed, kid: "my-kid"},
		"encrypted JWE":        {key: ec, pw: "correct horse"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f, _ := stepFixture(t, c.key, c.kid, c.pw, "source_address: 10.0.0.0/8\nca_public_key: $CAPUB\n")
			pk, _ := userKey(t)
			ctx := context.Background()
			out, err := f.ca.Grant(ctx, task(t, "g1", pk, map[string]any{"account": "root", "agent_forwarding": true}))
			require.NoError(t, err)
			cert := parseCert(t, out.Artifact)
			assert.Equal(t, uint64(0xfeed0001), cert.Serial)
			assert.Equal(t, []string{"root", "alice"}, cert.ValidPrincipals)
			assert.Equal(t, uint64(t0.Add(-ClockSkew).Unix()), cert.ValidAfter)
			assert.Equal(t, uint64(t0.Add(2*time.Hour).Unix()), cert.ValidBefore)
			assert.Equal(t, map[string]string{"permit-agent-forwarding": ""}, cert.Extensions)
			assert.Equal(t, map[string]string{"source-address": "10.0.0.0/8"}, cert.CriticalOptions)
			var in Installed
			require.NoError(t, json.Unmarshal(out.Installed, &in))
			assert.Equal(t, uint64(0xfeed0001), in.Serial)

			// A repeat gets a fresh token (new jti) and a new serial.
			out2, err := f.ca.Grant(ctx, task(t, "g1", pk, map[string]any{"account": "app"}))
			require.NoError(t, err)
			assert.Equal(t, uint64(0xfeed0002), parseCert(t, out2.Artifact).Serial)
		})
	}
}

func TestStepCARefusals(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for name, bad := range refusals {
		t.Run(name, func(t *testing.T) {
			f, fs := stepFixture(t, ec, "", "", "force_command: /bin/true\nca_public_key: $CAPUB\n")
			fs.bad = bad
			pk, _ := userKey(t)
			out, err := f.ca.Grant(context.Background(), task(t, "g1", pk, map[string]any{"account": "app"}))
			require.Error(t, err)
			assert.True(t, workflow.IsPermanent(err), err)
			assert.Empty(t, out.Artifact)
		})
	}
}

func TestStepCAWrongProvisionerKey(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	f, fs := stepFixture(t, ec, "", "", "")
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	fs.pub.Key = other.Public() // the CA trusts a different key
	pk, _ := userKey(t)
	_, err = f.ca.Grant(context.Background(), task(t, "g1", pk, map[string]any{"account": "app"}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 401")
	assert.False(t, workflow.IsPermanent(err))

	fs.pub.Key = ec.Public()
	fs.status = http.StatusForbidden
	_, err = f.ca.Grant(context.Background(), task(t, "g1", pk, map[string]any{"account": "app"}))
	assert.True(t, workflow.IsPermanent(err))
}

func TestBackendConfigValidation(t *testing.T) {
	dir := t.TempDir()
	key := writeCA(t, dir)
	tok := writeSecret(t, dir, "tok", vaultToken)
	loose := filepath.Join(dir, "loose")
	require.NoError(t, os.WriteFile(loose, []byte(vaultToken), 0o644))
	require.NoError(t, os.Chmod(loose, 0o644))
	other, _ := userKey(t)
	otherPub := writeCAPub(t, dir, other)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	encKey, _ := provisionerKey(t, dir, ec, "", "pw")
	pubOnly := writeSecret(t, dir, "pub.jwk", func() string {
		b, _ := json.Marshal(jose.JSONWebKey{Key: ec.Public()})
		return string(b)
	}())
	pr := "principals: {app: [x]}\n"
	vault := func(url, tf string) string {
		return fmt.Sprintf("backend: vault\nvault: {url: %q, token_file: %q, mount: ssh, role: r}\n", url, tf) + pr
	}
	cases := map[string]string{
		"unknown backend":      "backend: hsm\n" + pr,
		"vault no section":     "backend: vault\n" + pr,
		"vault http":           vault("http://vault:8200", tok),
		"vault no token":       vault("https://vault:8200", filepath.Join(dir, "none")),
		"vault bad mount":      fmt.Sprintf("backend: vault\nvault: {url: https://v, token_file: %q, mount: \"../sys\", role: r}\n", tok) + pr,
		"vault with ca_key":    fmt.Sprintf("ca_key: %q\n", key) + vault("https://vault:8200", tok),
		"krl without ca pub":   vault("https://vault:8200", tok) + "krl: {path: /tmp/x.krl}\n",
		"vault section w/file": fmt.Sprintf("ca_key: %q\nvault: {url: https://v}\n", key) + pr,
		"ca pub mismatch":      fmt.Sprintf("ca_key: %q\nca_public_key: %q\n", key, otherPub) + pr,
		"step no section":      "backend: step-ca\n" + pr,
		"step encrypted no pw": fmt.Sprintf("backend: step-ca\nstep_ca: {url: https://ca, provisioner: p, provisioner_key_file: %q}\n", encKey) + pr,
		"step wrong pw": fmt.Sprintf("backend: step-ca\nstep_ca: {url: https://ca, provisioner: p, provisioner_key_file: %q, provisioner_password_file: %q}\n",
			encKey, writeSecret(t, dir, "badpw", "nope")) + pr,
		"step public key":   fmt.Sprintf("backend: step-ca\nstep_ca: {url: https://ca, provisioner: p, provisioner_key_file: %q}\n", pubOnly) + pr,
		"step no provision": fmt.Sprintf("backend: step-ca\nstep_ca: {url: https://ca, provisioner_key_file: %q}\n", pubOnly) + pr,
	}
	if runtime.GOOS != "windows" {
		cases["vault loose token"] = vault("https://vault:8200", loose)
	}
	for name, cfg := range cases {
		_, err := workflow.New(TypeName, workflow.Env{StateDir: t.TempDir(), Decode: func(v any) error { return yaml.Unmarshal([]byte(cfg), v) }})
		if assert.Error(t, err, name) {
			assert.NotContains(t, err.Error(), vaultToken, name)
			assert.NotContains(t, err.Error(), `"d"`, name)
		}
	}
	ok := vault("https://vault:8200", tok)
	_, err = workflow.New(TypeName, workflow.Env{StateDir: t.TempDir(), Decode: func(v any) error { return yaml.Unmarshal([]byte(ok), v) }})
	assert.NoError(t, err)
}
