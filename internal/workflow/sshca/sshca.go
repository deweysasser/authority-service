// Package sshca implements the "ssh-ca" workflow type (spec §9.5): it signs
// the requester's public key into a short-lived OpenSSH user certificate,
// and ends certificates early through a key revocation list (KRL) when one
// is configured.
//
// Grant always issues a fresh certificate with a new serial, even when the
// task is a repeat of one already carried out (a retried lease): a
// certificate already handed out can't be recalled, so idempotency here
// means "the grant ends up with exactly one live certificate". Every
// earlier serial for the grant (from Task.Installed and from the issued
// ledger) is revoked through the KRL when one is configured; without a KRL
// they stay valid until their own valid_before.
//
// Signing goes through a backend: the default "file" signs with a local
// OpenSSH key and a local serial counter; "vault" (Vault's SSH secrets
// engine) and "step-ca" (a JWK provisioner) delegate to an external CA,
// which assigns the serial. Every certificate, whichever backend made it,
// is checked against what was asked for before it is handed out
// (checkCert): wider principals, a later valid_before, extra extensions, a
// dropped critical option, another key or another CA are refused.
package sshca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/deweysasser/authority-service/internal/workflow"
)

// TypeName is the registered workflow type.
const TypeName = "ssh-ca"

// ClockSkew is how far before now a certificate becomes valid.
const ClockSkew = 5 * time.Minute

// KRLConfig enables early end.
type KRLConfig struct {
	Path    string   `yaml:"path"`    // where the KRL is written
	Publish []string `yaml:"publish"` // argv run after each change; {krl} is replaced by Path
}

// Config is the instance's type-specific configuration.
type Config struct {
	Backend       string              `yaml:"backend"`        // file (default) | vault | step-ca
	CAKey         string              `yaml:"ca_key"`         // file backend: OpenSSH private key file, unencrypted, mode 0400/0600
	CAPublicKey   string              `yaml:"ca_public_key"`  // CA public key file; required for krl with an external backend
	Vault         *VaultConfig        `yaml:"vault"`          // backend: vault
	StepCA        *StepCAConfig       `yaml:"step_ca"`        // backend: step-ca
	Principals    map[string][]string `yaml:"principals"`     // account level -> principals; "{user}" = requester name
	UserPattern   string              `yaml:"user_pattern"`   // {user} must match this (anchored); required with {user}, e.g. "u-[a-z]+"
	Reserved      []string            `yaml:"reserved"`       // more names {user} may never be, beyond the built-in system accounts
	ForceCommand  string              `yaml:"force_command"`  // optional force-command critical option
	SourceAddress string              `yaml:"source_address"` // optional source-address critical option (CIDR list)
	KRL           *KRLConfig          `yaml:"krl"`
	SSHKeygen     string              `yaml:"ssh_keygen"` // default "ssh-keygen"
	Timeout       string              `yaml:"timeout"`    // for ssh-keygen and publish; default 60s
}

// Installed is the non-secret record of an issued certificate.
type Installed struct {
	Serial      uint64   `json:"serial"`
	ValidBefore int64    `json:"valid_before"` // unix seconds
	KeyID       string   `json:"key_id"`
	Principals  []string `json:"principals,omitempty"`
}

var (
	userRE      = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	principalRE = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)
)

func init() {
	workflow.Register(TypeName, func(env workflow.Env) (workflow.Type, error) { return New(env) })
}

// CA is a configured ssh-ca instance.
type CA struct {
	instance string
	cfg      Config
	signer   ssh.Signer    // file backend only
	caPub    ssh.PublicKey // nil for an external backend without ca_public_key
	backend  backend
	state    string
	now      func() time.Time
	timeout  time.Duration
	userRE   *regexp.Regexp // user_pattern, anchored; nil if unset
	mu       sync.Mutex
}

// New builds an instance from env, loading and checking the CA key.
func New(env workflow.Env) (*CA, error) {
	var cfg Config
	if env.Decode != nil {
		if err := env.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("%s: config: %w", TypeName, err)
		}
	}
	c := &CA{instance: env.Instance, cfg: cfg, state: env.StateDir, now: env.Now, timeout: 60 * time.Second}
	if c.now == nil {
		c.now = time.Now
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s %s: %w", TypeName, env.Instance, err)
	}
	return c, nil
}

func (c *CA) validate() error {
	cfg := &c.cfg
	if c.state == "" {
		return errors.New("no state directory")
	}
	if err := os.MkdirAll(c.state, 0o700); err != nil {
		return err
	}
	if cfg.Timeout != "" {
		d, err := time.ParseDuration(cfg.Timeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("timeout: bad duration %q", cfg.Timeout)
		}
		c.timeout = d
	}
	if err := c.setupBackend(); err != nil {
		return err
	}
	if cfg.UserPattern != "" {
		re, err := regexp.Compile(`^(?:` + cfg.UserPattern + `)$`)
		if err != nil {
			return fmt.Errorf("user_pattern: %w", err)
		}
		c.userRE = re
	}
	if len(cfg.Principals) == 0 {
		return errors.New("principals: at least one account is required")
	}
	for acct, ps := range cfg.Principals {
		if acct == "" || len(ps) == 0 {
			return fmt.Errorf("principals: account %q needs principals", acct)
		}
		for _, p := range ps {
			if p != "{user}" && !principalRE.MatchString(p) {
				return fmt.Errorf("principals: %s: bad principal %q", acct, p)
			}
			if p == "{user}" && cfg.UserPattern == "" {
				// A requester name becomes a login principal: only names of
				// a shape no system or service account has.
				return fmt.Errorf("principals: %s: {user} needs user_pattern (e.g. \"u-[a-z]+\")", acct)
			}
		}
	}
	if strings.ContainsAny(cfg.ForceCommand, "\x00\r\n") {
		return errors.New("force_command: bad characters")
	}
	if cfg.SourceAddress != "" {
		for _, p := range strings.Split(cfg.SourceAddress, ",") {
			p = strings.TrimSpace(p)
			if _, _, err := net.ParseCIDR(p); err != nil && net.ParseIP(p) == nil {
				return fmt.Errorf("source_address: %q is not a CIDR or address", p)
			}
		}
	}
	if cfg.SSHKeygen == "" {
		cfg.SSHKeygen = "ssh-keygen"
	}
	if k := cfg.KRL; k != nil {
		if k.Path == "" {
			return errors.New("krl.path is required")
		}
		if len(k.Publish) > 0 && k.Publish[0] == "" {
			return errors.New("krl.publish: empty command")
		}
		if c.caPub == nil {
			return fmt.Errorf("krl with backend %s needs ca_public_key", cfg.Backend)
		}
	}
	return nil
}

// setupBackend builds the signing backend and loads the CA public key.
func (c *CA) setupBackend() error {
	cfg := &c.cfg
	if cfg.Backend == "" {
		cfg.Backend = BackendFile
	}
	if cfg.Backend != BackendFile && cfg.CAKey != "" {
		return fmt.Errorf("ca_key is only for backend %s", BackendFile)
	}
	if cfg.Backend != BackendVault && cfg.Vault != nil {
		return fmt.Errorf("vault is only for backend %s", BackendVault)
	}
	if cfg.Backend != BackendStepCA && cfg.StepCA != nil {
		return fmt.Errorf("step_ca is only for backend %s", BackendStepCA)
	}
	switch cfg.Backend {
	case BackendFile:
		signer, err := loadCAKey(cfg.CAKey)
		if err != nil {
			return err
		}
		c.signer = signer
		c.caPub = signer.PublicKey()
		c.backend = &fileBackend{ca: c, signer: signer}
	case BackendVault:
		b, err := newVault(cfg.Vault, c.timeout)
		if err != nil {
			return err
		}
		c.backend = b
	case BackendStepCA:
		b, err := newStepCA(cfg.StepCA, c.timeout, c.now)
		if err != nil {
			return err
		}
		c.backend = b
	default:
		return fmt.Errorf("backend: unknown %q (file, vault or step-ca)", cfg.Backend)
	}
	if cfg.CAPublicKey != "" {
		b, err := os.ReadFile(cfg.CAPublicKey)
		if err != nil {
			return fmt.Errorf("ca_public_key: %w", err)
		}
		pk, _, _, _, err := ssh.ParseAuthorizedKey(b)
		if err != nil {
			return fmt.Errorf("ca_public_key %s: not an OpenSSH public key", cfg.CAPublicKey)
		}
		if _, ok := pk.(*ssh.Certificate); ok {
			return fmt.Errorf("ca_public_key %s: a certificate, not a key", cfg.CAPublicKey)
		}
		if c.caPub != nil && !bytes.Equal(c.caPub.Marshal(), pk.Marshal()) {
			return errors.New("ca_public_key does not match ca_key")
		}
		c.caPub = pk
	}
	return nil
}

// loadCAKey loads and checks the file backend's private key.
func loadCAKey(path string) (ssh.Signer, error) {
	if path == "" {
		return nil, errors.New("ca_key is required")
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("ca_key: %w", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("ca_key %s is mode %04o: must not be group or world accessible", path, st.Mode().Perm())
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("ca_key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		// Don't wrap: the error must not echo key material.
		var pp *ssh.PassphraseMissingError
		if errors.As(err, &pp) {
			return nil, errors.New("ca_key is encrypted; an unencrypted key is required")
		}
		return nil, errors.New("ca_key: not a valid OpenSSH private key")
	}
	return signer, nil
}

// Caps implements workflow.Type.
func (c *CA) Caps() workflow.Caps {
	ee := workflow.EarlyEndNo
	if c.cfg.KRL != nil {
		ee = workflow.EarlyEndKRL
	}
	return workflow.Caps{NativeExpiry: true, EarlyEnd: ee}
}

// PublicKey is the CA's public key, in authorized_keys format ("" for an
// external backend without ca_public_key).
func (c *CA) PublicKey() string {
	if c.caPub == nil {
		return ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.caPub)))
}

func (c *CA) principals(t workflow.Task) ([]string, error) {
	acct := workflow.String(t.Scope, "account")
	if acct == "" && len(c.cfg.Principals) == 1 {
		for a := range c.cfg.Principals {
			acct = a
		}
	}
	tmpl, ok := c.cfg.Principals[acct]
	if !ok {
		return nil, workflow.Permanentf("account %q is not configured for this instance", acct)
	}
	var out []string
	for _, p := range tmpl {
		if p == "{user}" {
			if !userRE.MatchString(t.Requester.Name) {
				return nil, workflow.Permanentf("requester name %q can't be used as a principal", t.Requester.Name)
			}
			if c.userRE != nil && !c.userRE.MatchString(t.Requester.Name) {
				return nil, workflow.Permanentf("requester name %q doesn't match this instance's user_pattern", t.Requester.Name)
			}
			if c.reservedPrincipal(t.Requester.Name) {
				// A requester named "root" (or "deploy") must not get that
				// principal through a lower level's {user}.
				return nil, workflow.Permanentf("requester name %q is a reserved principal", t.Requester.Name)
			}
			p = t.Requester.Name
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// reservedPrincipal reports whether name is a principal some level grants
// literally, or a system account.
func (c *CA) reservedPrincipal(name string) bool {
	switch name {
	case "root", "admin", "administrator", "toor", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
		"news", "uucp", "proxy", "www-data", "backup", "list", "irc", "nobody", "systemd-network", "systemd-resolve",
		"messagebus", "sshd", "syslog", "ubuntu", "ec2-user", "centos", "debian", "admin1", "operator", "git",
		"postgres", "mysql", "redis", "nginx", "apache", "docker", "ansible", "vagrant", "jenkins", "deploy":
		return true
	}
	if slices.Contains(c.cfg.Reserved, name) {
		return true
	}
	for _, ps := range c.cfg.Principals {
		if slices.Contains(ps, name) {
			return true
		}
	}
	return false
}

func parsePublicKey(s string) (ssh.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("no public key")
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return nil, errors.New("public key must be a single line")
	}
	pk, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return nil, fmt.Errorf("public key: %v", err)
	}
	if len(opts) > 0 || len(strings.TrimSpace(string(rest))) > 0 {
		return nil, errors.New("public key must be one plain key without options")
	}
	if _, ok := pk.(*ssh.Certificate); ok {
		return nil, errors.New("public key must be a plain key, not a certificate")
	}
	return pk, nil
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// issue signs a new certificate for t, checks it, and records it in the
// ledger.
func (c *CA) issue(ctx context.Context, t workflow.Task) (workflow.Outcome, uint64, error) {
	if t.GrantID == "" || strings.ContainsAny(t.GrantID, " \t\r\n") {
		return workflow.Outcome{}, 0, workflow.Permanentf("bad grant id %q", t.GrantID)
	}
	now := c.now()
	if t.ValidUntil == nil {
		return workflow.Outcome{}, 0, workflow.Permanentf("grant has no valid_until")
	}
	if !t.ValidUntil.After(now) {
		return workflow.Outcome{}, 0, workflow.Permanentf("valid_until %s is in the past", t.ValidUntil.UTC().Format(time.RFC3339))
	}
	pk, err := parsePublicKey(t.PublicKey)
	if err != nil {
		return workflow.Outcome{}, 0, workflow.Permanent(err)
	}
	principals, err := c.principals(t)
	if err != nil {
		return workflow.Outcome{}, 0, err
	}
	perms := ssh.Permissions{CriticalOptions: map[string]string{}, Extensions: map[string]string{}}
	if c.cfg.ForceCommand != "" {
		perms.CriticalOptions["force-command"] = c.cfg.ForceCommand
	}
	if c.cfg.SourceAddress != "" {
		perms.CriticalOptions["source-address"] = c.cfg.SourceAddress
	}
	for flag, ext := range map[string]string{
		"pty":              "permit-pty",
		"port_forwarding":  "permit-port-forwarding",
		"agent_forwarding": "permit-agent-forwarding",
	} {
		if workflow.Flag(t.Scope, flag) {
			perms.Extensions[ext] = ""
		}
	}
	keyID := clean(fmt.Sprintf("approval:%s:%s", t.RequestID, t.Requester.Name))
	req := signRequest{
		Now:             now,
		Key:             pk,
		KeyID:           keyID,
		Principals:      principals,
		ValidAfter:      now.Add(-ClockSkew),
		ValidBefore:     *t.ValidUntil,
		CriticalOptions: perms.CriticalOptions,
		Extensions:      perms.Extensions,
	}
	cert, err := c.backend.sign(ctx, req)
	if err != nil {
		return workflow.Outcome{}, 0, err
	}
	if err := checkCert(cert, req, c.caPub, now); err != nil {
		err = workflow.Permanentf("%s CA returned a certificate that was not handed out: %v", c.cfg.Backend, err)
		// Never handed out, but it exists: put it in the KRL too.
		if c.cfg.KRL != nil && cert != nil && cert.Serial != 0 {
			if kerr := c.revokeSerials(ctx, []revoked{{Serial: cert.Serial, ValidBefore: int64(min(cert.ValidBefore, 1<<62))}}); kerr != nil {
				err = errors.Join(err, kerr)
			}
		}
		return workflow.Outcome{}, 0, err
	}
	serial := cert.Serial
	validBefore := int64(cert.ValidBefore)
	if err := c.addLedger(ledgerEntry{GrantID: t.GrantID, Serial: serial, ValidBefore: validBefore}); err != nil {
		return workflow.Outcome{}, 0, err
	}
	in, _ := json.Marshal(Installed{Serial: serial, ValidBefore: validBefore, KeyID: cert.KeyId, Principals: cert.ValidPrincipals})
	until := time.Unix(validBefore, 0)
	return workflow.Outcome{
		Installed: in,
		Artifact:  string(ssh.MarshalAuthorizedKey(cert)),
		Details: fmt.Sprintf("certificate serial %d for %s, valid until %s", serial,
			strings.Join(cert.ValidPrincipals, ","), until.UTC().Format(time.RFC3339)),
	}, serial, nil
}

// replace issues a new certificate and revokes every other one the grant
// holds.
func (c *CA) replace(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out, serial, err := c.issue(ctx, t)
	if err != nil {
		return workflow.Outcome{}, err
	}
	if err := c.revokeGrant(ctx, t.GrantID, t.Installed, serial); err != nil {
		return workflow.Outcome{}, fmt.Errorf("revoking earlier certificate: %w", err)
	}
	return out, nil
}

// Grant implements workflow.Type. See the package doc on idempotency.
func (c *CA) Grant(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	return c.replace(ctx, t)
}

// Update implements workflow.Type: a new certificate with a new serial;
// the old serial is revoked through the KRL when configured.
func (c *CA) Update(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	return c.replace(ctx, t)
}

// Revoke implements workflow.Type. It works from Installed and the ledger.
// Without a KRL it is a successful no-op: the certificate expires at its
// valid_before.
func (c *CA) Revoke(ctx context.Context, t workflow.Task) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.revokeGrant(ctx, t.GrantID, t.Installed, 0)
}

// revokeGrant revokes the serial in installed and every ledger serial of
// grantID except keep, and drops them from the ledger.
func (c *CA) revokeGrant(ctx context.Context, grantID string, installed json.RawMessage, keep uint64) error {
	led, err := c.loadLedger()
	if err != nil {
		return err
	}
	var serials []revoked
	var rest []ledgerEntry
	for _, e := range led {
		if e.GrantID == grantID && e.Serial != keep {
			serials = append(serials, revoked{Serial: e.Serial, ValidBefore: e.ValidBefore})
		} else {
			rest = append(rest, e)
		}
	}
	var in Installed
	if len(installed) > 0 && json.Unmarshal(installed, &in) == nil && in.Serial != 0 && in.Serial != keep {
		if !slices.ContainsFunc(serials, func(r revoked) bool { return r.Serial == in.Serial }) {
			serials = append(serials, revoked{Serial: in.Serial, ValidBefore: in.ValidBefore})
		}
	}
	if len(serials) == 0 {
		return nil
	}
	if c.cfg.KRL != nil {
		if err := c.revokeSerials(ctx, serials); err != nil {
			return err
		}
	}
	return c.saveLedger(rest)
}

// Reconcile implements workflow.Type. Certificates can't be listed on
// hosts, so it works from the ledger of issued certificates: unexpired
// entries whose grant isn't active are revoked through the KRL (when
// configured; otherwise they are left to expire and not reported), and
// expired entries are pruned.
func (c *CA) Reconcile(ctx context.Context, active map[string]bool) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	led, err := c.loadLedger()
	if err != nil {
		return nil, err
	}
	now := c.now().Unix()
	var keep []ledgerEntry
	var serials []revoked
	ids := map[string]bool{}
	for _, e := range led {
		switch {
		case e.ValidBefore <= now:
			// expired natively
		case active[e.GrantID] || c.cfg.KRL == nil:
			keep = append(keep, e)
		default:
			serials = append(serials, revoked{Serial: e.Serial, ValidBefore: e.ValidBefore})
			ids[e.GrantID] = true
		}
	}
	if len(serials) > 0 {
		if err := c.revokeSerials(ctx, serials); err != nil {
			return nil, err
		}
	}
	if len(keep) != len(led) {
		if err := c.saveLedger(keep); err != nil {
			return nil, err
		}
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	slices.Sort(out)
	return out, nil
}
