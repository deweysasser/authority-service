// Package sshkeys implements the "ssh-authorized-keys" workflow type
// (spec §9.5): it installs the requester's public key in a mapped
// account's authorized_keys on the granted hosts, tagged with the grant,
// and removes it again.
//
// Hosts are edited either on this machine (local: true) or through one
// ssh invocation per file edit, which runs a fixed POSIX sh script on the
// host. Everything derived from the request (grant ids, the key line) is
// sent on the script's stdin, never on its command line.
package sshkeys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/deweysasser/authority-service/internal/workflow"
)

// TypeName is the registered workflow type.
const TypeName = "ssh-authorized-keys"

// DefaultAuthorizedKeys is the default path template.
const DefaultAuthorizedKeys = "/home/{account}/.ssh/authorized_keys"

// DefaultTimeout bounds one remote edit.
const DefaultTimeout = 60 * time.Second

// HostConfig says how to reach one host: exactly one of Local or SSH.
type HostConfig struct {
	Local bool   `yaml:"local"`
	SSH   string `yaml:"ssh"` // ssh destination, e.g. deploy-admin@db-2.internal
	// AuthorizedKeys overrides the instance's path template for this host.
	AuthorizedKeys string `yaml:"authorized_keys"`
}

// Config is the instance's type-specific configuration.
type Config struct {
	Hosts          map[string]HostConfig `yaml:"hosts"`
	Accounts       []string              `yaml:"accounts"`        // the ladder; scope "account" picks one
	AuthorizedKeys string                `yaml:"authorized_keys"` // path template with {account}
	SSHCommand     []string              `yaml:"ssh_command"`     // argv prefix; destination and remote command appended
	NativeExpiry   *bool                 `yaml:"native_expiry"`   // default true
	From           string                `yaml:"from"`            // optional CIDR list for from="..."
	Timeout        string                `yaml:"timeout"`         // per remote edit; default 60s
	// Mode is "file" (default: edit authorized_keys) or "command" (serve
	// keys to the hosts' AuthorizedKeysCommand helper; see command.go).
	Mode    string         `yaml:"mode"`
	Command *CommandConfig `yaml:"command"`
}

// Installed is the non-secret record of a grant.
type Installed struct {
	Hosts   []string `json:"hosts"`
	Account string   `json:"account"`
}

var (
	accountRE = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	grantIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	// idTokenRE is what can appear as a tag id in a file (one field).
	idTokenRE = regexp.MustCompile(`^[^\s]{1,256}$`)
)

func init() {
	workflow.Register(TypeName, func(env workflow.Env) (workflow.Type, error) { return New(env) })
}

// Keys is a configured ssh-authorized-keys instance.
type Keys struct {
	instance string
	cfg      Config
	native   bool
	timeout  time.Duration
	now      func() time.Time
	hosts    []string // sorted names
	stateDir string
	mu       sync.Mutex
}

// New builds an instance from env, validating its config strictly.
func New(env workflow.Env) (*Keys, error) {
	var cfg Config
	if env.Decode != nil {
		if err := env.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("%s: config: %w", TypeName, err)
		}
	}
	k := &Keys{instance: env.Instance, cfg: cfg, native: true, timeout: DefaultTimeout, now: env.Now, stateDir: env.StateDir}
	if k.now == nil {
		k.now = time.Now
	}
	if err := k.validate(); err != nil {
		return nil, fmt.Errorf("%s %s: %w", TypeName, env.Instance, err)
	}
	return k, nil
}

func (k *Keys) validate() error {
	c := &k.cfg
	if len(c.Hosts) == 0 {
		return errors.New("no hosts configured")
	}
	switch c.Mode {
	case "", ModeFile:
		c.Mode = ModeFile
	case ModeCommand:
		if err := k.validateCommand(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("mode %q: want file or command", c.Mode)
	}
	for name, h := range c.Hosts {
		if c.Mode == ModeCommand {
			if name == "" || strings.ContainsAny(name, " \t\r\n") {
				return fmt.Errorf("bad host name %q", name)
			}
			k.hosts = append(k.hosts, name)
			continue
		}
		if name == "" || strings.ContainsAny(name, " \t\r\n") {
			return fmt.Errorf("bad host name %q", name)
		}
		switch {
		case h.Local && h.SSH != "":
			return fmt.Errorf("host %s: set only one of local and ssh", name)
		case !h.Local && h.SSH == "":
			return fmt.Errorf("host %s: set local or ssh", name)
		case h.SSH != "" && (strings.HasPrefix(h.SSH, "-") || strings.ContainsAny(h.SSH, " \t\r\n'\"\\")):
			return fmt.Errorf("host %s: bad ssh destination %q", name, h.SSH)
		}
		k.hosts = append(k.hosts, name)
	}
	slices.Sort(k.hosts)
	if len(c.Accounts) == 0 {
		return errors.New("no accounts configured")
	}
	seen := map[string]bool{}
	for _, a := range c.Accounts {
		if !accountRE.MatchString(a) {
			return fmt.Errorf("bad account name %q", a)
		}
		if seen[a] {
			return fmt.Errorf("duplicate account %q", a)
		}
		seen[a] = true
	}
	if c.AuthorizedKeys == "" {
		c.AuthorizedKeys = DefaultAuthorizedKeys
	}
	if err := checkTemplate(c.AuthorizedKeys, len(c.Accounts)); err != nil {
		return err
	}
	for name, h := range c.Hosts {
		if h.AuthorizedKeys != "" {
			if err := checkTemplate(h.AuthorizedKeys, len(c.Accounts)); err != nil {
				return fmt.Errorf("host %s: %w", name, err)
			}
		}
	}
	if len(c.SSHCommand) == 0 {
		c.SSHCommand = []string{"ssh", "-o", "BatchMode=yes"}
	}
	if c.NativeExpiry != nil {
		k.native = *c.NativeExpiry
	}
	if c.From != "" {
		for _, p := range strings.Split(c.From, ",") {
			if _, _, err := net.ParseCIDR(strings.TrimSpace(p)); err != nil {
				if net.ParseIP(strings.TrimSpace(p)) == nil {
					return fmt.Errorf("from: %q is not a CIDR or address", p)
				}
			}
		}
		if strings.ContainsAny(c.From, "\" \t\r\n") {
			return errors.New("from: no quotes or spaces")
		}
	}
	if c.Timeout != "" {
		d, err := time.ParseDuration(c.Timeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("timeout: bad duration %q", c.Timeout)
		}
		k.timeout = d
	}
	return nil
}

// Caps implements workflow.Type.
func (k *Keys) Caps() workflow.Caps {
	return workflow.Caps{NativeExpiry: k.native, EarlyEnd: workflow.EarlyEndYes}
}

func (k *Keys) path(host, account string) string {
	tmpl := k.cfg.AuthorizedKeys
	if h := k.cfg.Hosts[host]; h.AuthorizedKeys != "" {
		tmpl = h.AuthorizedKeys
	}
	return strings.ReplaceAll(tmpl, "{account}", account)
}

func checkTemplate(tmpl string, accounts int) error {
	if !strings.HasPrefix(tmpl, "/") && !filepath.IsAbs(tmpl) {
		return fmt.Errorf("authorized_keys %q must be absolute", tmpl)
	}
	if strings.ContainsAny(tmpl, "\r\n\x00") {
		return errors.New("authorized_keys: bad path")
	}
	if accounts > 1 && !strings.Contains(tmpl, "{account}") {
		return errors.New("authorized_keys must contain {account} when there are several accounts")
	}
	return nil
}

func (k *Keys) editor(host string) (editor, bool) {
	h, ok := k.cfg.Hosts[host]
	if !ok {
		return nil, false
	}
	if h.Local {
		return localEditor{}, true
	}
	return &remoteEditor{argv: k.cfg.SSHCommand, dest: h.SSH, timeout: k.timeout}, true
}

// plan is a validated grant or update task.
type plan struct {
	hosts   []string
	account string
	line    string
}

func (k *Keys) plan(t workflow.Task) (plan, error) {
	var p plan
	if !grantIDRE.MatchString(t.GrantID) {
		return p, workflow.Permanentf("bad grant id %q", t.GrantID)
	}
	if t.ValidUntil == nil {
		return p, workflow.Permanentf("grant has no valid_until")
	}
	if !t.ValidUntil.After(k.now()) {
		return p, workflow.Permanentf("valid_until %s is in the past", t.ValidUntil.UTC().Format(time.RFC3339))
	}
	hosts := workflow.Strings(t.Scope, "hosts")
	if len(hosts) == 0 {
		return p, workflow.Permanentf("scope names no hosts")
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		if _, ok := k.cfg.Hosts[h]; !ok {
			return p, workflow.Permanentf("host %q is not configured for this instance", h)
		}
		if !seen[h] {
			seen[h] = true
			p.hosts = append(p.hosts, h)
		}
	}
	slices.Sort(p.hosts)
	p.account = workflow.String(t.Scope, "account")
	if p.account == "" && len(k.cfg.Accounts) == 1 {
		p.account = k.cfg.Accounts[0]
	}
	if !slices.Contains(k.cfg.Accounts, p.account) {
		return p, workflow.Permanentf("account %q is not configured for this instance", p.account)
	}
	key, err := ParsePublicKey(t.PublicKey)
	if err != nil {
		return p, workflow.Permanent(err)
	}
	opts := []string{"restrict"}
	if k.native {
		opts = append(opts, `expiry-time="`+t.ValidUntil.UTC().Format("20060102150405")+`Z"`)
	}
	if workflow.Flag(t.Scope, "pty") {
		opts = append(opts, "pty")
	}
	if workflow.Flag(t.Scope, "port_forwarding") {
		opts = append(opts, "port-forwarding")
	}
	if k.cfg.From != "" {
		opts = append(opts, `from="`+k.cfg.From+`"`)
	}
	p.line = strings.Join(opts, ",") + " " + key + " " + workflow.Tag(t.GrantID)
	return p, nil
}

// ParsePublicKey validates a requester's public key and returns it as
// "type base64" only: options, comments, extra lines and certificates
// are refused.
func ParsePublicKey(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("no public key")
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", errors.New("public key must be a single line")
	}
	pk, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return "", fmt.Errorf("public key: %v", err)
	}
	if len(opts) > 0 {
		return "", errors.New("public key must not carry authorized_keys options")
	}
	if len(strings.TrimSpace(string(rest))) > 0 {
		return "", errors.New("public key must be a single key")
	}
	if _, ok := pk.(*ssh.Certificate); ok {
		return "", errors.New("public key must be a plain key, not a certificate")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))), nil
}

func (p plan) installed() json.RawMessage {
	b, _ := json.Marshal(Installed{Hosts: p.hosts, Account: p.account})
	return b
}

func (p plan) details() string {
	return fmt.Sprintf("key installed for %s on %s", p.account, strings.Join(p.hosts, ", "))
}

// install puts p's line on every host in p, replacing any line already
// tagged with the grant.
func (k *Keys) install(ctx context.Context, grantID string, p plan) error {
	for _, h := range p.hosts {
		ed, _ := k.editor(h)
		if _, err := ed.edit(ctx, editReq{
			mode: modeDrop, path: k.path(h, p.account), owner: p.account,
			ids: []string{grantID}, add: []string{p.line},
		}); err != nil {
			return fmt.Errorf("host %s: %w", h, err)
		}
	}
	return nil
}

// Grant implements workflow.Type.
func (k *Keys) Grant(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	p, err := k.plan(t)
	if err != nil {
		return workflow.Outcome{}, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cfg.Mode == ModeCommand {
		if err := k.commandPut(t.GrantID, p, *t.ValidUntil); err != nil {
			return workflow.Outcome{}, err
		}
		return workflow.Outcome{Installed: p.installed(), Details: p.details()}, nil
	}
	if err := k.install(ctx, t.GrantID, p); err != nil {
		return workflow.Outcome{}, err
	}
	return workflow.Outcome{Installed: p.installed(), Details: p.details()}, nil
}

// Update implements workflow.Type: the new line goes on the hosts still in
// scope, and the grant's lines come off every other host (and the previous
// account's file if the account changed).
func (k *Keys) Update(ctx context.Context, t workflow.Task) (workflow.Outcome, error) {
	p, err := k.plan(t)
	if err != nil {
		return workflow.Outcome{}, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cfg.Mode == ModeCommand {
		if err := k.commandPut(t.GrantID, p, *t.ValidUntil); err != nil {
			return workflow.Outcome{}, err
		}
		return workflow.Outcome{Installed: p.installed(), Details: p.details()}, nil
	}
	if err := k.install(ctx, t.GrantID, p); err != nil {
		return workflow.Outcome{}, err
	}
	keep := map[[2]string]bool{}
	for _, h := range p.hosts {
		keep[[2]string{h, p.account}] = true
	}
	var errs []error
	for _, ha := range k.previous(t.Installed) {
		if keep[ha] {
			continue
		}
		if _, err := k.remove(ctx, ha[0], ha[1], t.GrantID); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return workflow.Outcome{}, err
	}
	return workflow.Outcome{Installed: p.installed(), Details: p.details()}, nil
}

// previous returns the (host, account) pairs a grant may have lines on:
// from its Installed record, or every configured pair when there is none.
// Hosts no longer configured are skipped (they can't be reached).
func (k *Keys) previous(raw json.RawMessage) [][2]string {
	var in Installed
	if len(raw) > 0 && json.Unmarshal(raw, &in) == nil && len(in.Hosts) > 0 && slices.Contains(k.cfg.Accounts, in.Account) {
		var out [][2]string
		for _, h := range in.Hosts {
			if _, ok := k.cfg.Hosts[h]; ok {
				out = append(out, [2]string{h, in.Account})
			}
		}
		return out
	}
	var out [][2]string
	for _, h := range k.hosts {
		for _, a := range k.cfg.Accounts {
			out = append(out, [2]string{h, a})
		}
	}
	return out
}

func (k *Keys) remove(ctx context.Context, host, account, grantID string) ([]string, error) {
	ed, ok := k.editor(host)
	if !ok {
		return nil, nil
	}
	rm, err := ed.edit(ctx, editReq{mode: modeDrop, path: k.path(host, account), owner: account, ids: []string{grantID}})
	if err != nil {
		return nil, fmt.Errorf("host %s account %s: %w", host, account, err)
	}
	return rm, nil
}

// Revoke implements workflow.Type. It needs only GrantID and Installed;
// without Installed it sweeps every configured host and account.
func (k *Keys) Revoke(ctx context.Context, t workflow.Task) error {
	if !grantIDRE.MatchString(t.GrantID) {
		return workflow.Permanentf("bad grant id %q", t.GrantID)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cfg.Mode == ModeCommand {
		_, err := k.commandDrop(func(id string) bool { return id == t.GrantID })
		return err
	}
	var errs []error
	for _, ha := range k.previous(t.Installed) {
		if _, err := k.remove(ctx, ha[0], ha[1], t.GrantID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Reconcile implements workflow.Type: on every configured host and account
// file it removes lines tagged approval:<id> whose id is not active.
// Untagged lines are never touched. It carries on past unreachable hosts
// and reports what it removed along with the joined errors.
func (k *Keys) Reconcile(ctx context.Context, active map[string]bool) ([]string, error) {
	var keep []string
	for id, ok := range active {
		if ok && idTokenRE.MatchString(id) {
			keep = append(keep, id)
		}
	}
	slices.Sort(keep)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cfg.Mode == ModeCommand {
		return k.commandDrop(func(id string) bool { return !active[id] })
	}
	removed := map[string]bool{}
	var errs []error
	for _, h := range k.hosts {
		ed, _ := k.editor(h)
		for _, a := range k.cfg.Accounts {
			rm, err := ed.edit(ctx, editReq{mode: modeKeep, path: k.path(h, a), owner: a, ids: keep})
			if err != nil {
				errs = append(errs, fmt.Errorf("host %s account %s: %w", h, a, err))
				continue
			}
			for _, id := range rm {
				removed[id] = true
			}
		}
	}
	out := make([]string, 0, len(removed))
	for id := range removed {
		out = append(out, id)
	}
	slices.Sort(out)
	return out, errors.Join(errs...)
}
