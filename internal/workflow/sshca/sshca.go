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
package sshca

import (
	"context"
	"crypto/rand"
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

	"github.com/deweysasser/approval-service/internal/workflow"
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
	CAKey         string              `yaml:"ca_key"`         // OpenSSH private key file, unencrypted, mode 0400/0600
	Principals    map[string][]string `yaml:"principals"`     // account level -> principals; "{user}" = requester name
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
	signer   ssh.Signer
	state    string
	now      func() time.Time
	timeout  time.Duration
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
	if cfg.CAKey == "" {
		return errors.New("ca_key is required")
	}
	st, err := os.Stat(cfg.CAKey)
	if err != nil {
		return fmt.Errorf("ca_key: %w", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("ca_key %s is mode %04o: must not be group or world accessible", cfg.CAKey, st.Mode().Perm())
	}
	pem, err := os.ReadFile(cfg.CAKey)
	if err != nil {
		return fmt.Errorf("ca_key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		// Don't wrap: the error must not echo key material.
		var pp *ssh.PassphraseMissingError
		if errors.As(err, &pp) {
			return errors.New("ca_key is encrypted; an unencrypted key is required")
		}
		return errors.New("ca_key: not a valid OpenSSH private key")
	}
	c.signer = signer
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
	if cfg.Timeout != "" {
		d, err := time.ParseDuration(cfg.Timeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("timeout: bad duration %q", cfg.Timeout)
		}
		c.timeout = d
	}
	if k := cfg.KRL; k != nil {
		if k.Path == "" {
			return errors.New("krl.path is required")
		}
		if len(k.Publish) > 0 && k.Publish[0] == "" {
			return errors.New("krl.publish: empty command")
		}
	}
	return nil
}

// Caps implements workflow.Type.
func (c *CA) Caps() workflow.Caps {
	ee := workflow.EarlyEndNo
	if c.cfg.KRL != nil {
		ee = workflow.EarlyEndKRL
	}
	return workflow.Caps{NativeExpiry: true, EarlyEnd: ee}
}

// PublicKey is the CA's public key, in authorized_keys format.
func (c *CA) PublicKey() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.signer.PublicKey())))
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
	case "root", "admin", "administrator", "toor", "daemon", "bin", "sys", "nobody":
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

// issue signs a new certificate for t and records it in the ledger.
func (c *CA) issue(t workflow.Task) (workflow.Outcome, uint64, error) {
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
	serial, err := c.nextSerial()
	if err != nil {
		return workflow.Outcome{}, 0, err
	}
	keyID := clean(fmt.Sprintf("approval:%s:%s", t.RequestID, t.Requester.Name))
	cert := &ssh.Certificate{
		Key:             pk,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           keyID,
		ValidPrincipals: principals,
		ValidAfter:      uint64(now.Add(-ClockSkew).Unix()),
		ValidBefore:     uint64(t.ValidUntil.Unix()),
		Permissions:     perms,
	}
	if err := cert.SignCert(rand.Reader, c.signer); err != nil {
		return workflow.Outcome{}, 0, fmt.Errorf("sign: %w", err)
	}
	if err := c.addLedger(ledgerEntry{GrantID: t.GrantID, Serial: serial, ValidBefore: t.ValidUntil.Unix()}); err != nil {
		return workflow.Outcome{}, 0, err
	}
	in, _ := json.Marshal(Installed{Serial: serial, ValidBefore: t.ValidUntil.Unix(), KeyID: keyID, Principals: principals})
	return workflow.Outcome{
		Installed: in,
		Artifact:  string(ssh.MarshalAuthorizedKey(cert)),
		Details: fmt.Sprintf("certificate serial %d for %s, valid until %s", serial,
			strings.Join(principals, ","), t.ValidUntil.UTC().Format(time.RFC3339)),
	}, serial, nil
}

// replace issues a new certificate and revokes every other one the grant
// holds.
func (c *CA) replace(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out, serial, err := c.issue(t)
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
