package sshkeys

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Mode command (spec §9.5 variant): hosts run `approval authorized-keys`
// as sshd's AuthorizedKeysCommand, which asks this executor for the
// account's current keys. Nothing is edited on hosts; a grant is gone the
// moment it is revoked or its valid_until passes, but logins depend on the
// executor being reachable.
const (
	ModeFile    = "file"
	ModeCommand = "command"
)

// CommandConfig is the key server for command mode.
type CommandConfig struct {
	Listen    string `yaml:"listen"`     // e.g. "10.0.0.5:7441"
	TokenFile string `yaml:"token_file"` // bearer token the hosts' helper sends
	TLSCert   string `yaml:"tls_cert"`   // optional; strongly recommended off-host
	TLSKey    string `yaml:"tls_key"`
}

// keyEntry is one grant's key in command mode.
type keyEntry struct {
	Hosts      []string  `json:"hosts"`
	Account    string    `json:"account"`
	Line       string    `json:"line"`
	ValidUntil time.Time `json:"valid_until"`
}

func (k *Keys) validateCommand() error {
	c := k.cfg.Command
	if c == nil || c.Listen == "" || c.TokenFile == "" {
		return errors.New("mode command needs command.listen and command.token_file")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("command: set both tls_cert and tls_key, or neither")
	}
	if k.stateDir == "" {
		return errors.New("mode command needs a state directory")
	}
	for name, h := range k.cfg.Hosts {
		if h.Local || h.SSH != "" || h.AuthorizedKeys != "" {
			return fmt.Errorf("host %s: mode command takes only host names (no local, ssh or authorized_keys)", name)
		}
	}
	return nil
}

func (k *Keys) storePath() string { return filepath.Join(k.stateDir, "keys.json") }

// loadKeys reads the key store. Callers hold k.mu.
func (k *Keys) loadKeys() (map[string]keyEntry, error) {
	b, err := os.ReadFile(k.storePath())
	if errors.Is(err, os.ErrNotExist) {
		return map[string]keyEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]keyEntry{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", k.storePath(), err)
	}
	return m, nil
}

// saveKeys writes the key store atomically. Callers hold k.mu.
func (k *Keys) saveKeys(m map[string]keyEntry) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(k.stateDir, ".keys-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), k.storePath())
}

// commandPut records (or replaces) a grant's key. Callers hold k.mu.
func (k *Keys) commandPut(grantID string, p plan, until time.Time) error {
	m, err := k.loadKeys()
	if err != nil {
		return err
	}
	m[grantID] = keyEntry{Hosts: p.hosts, Account: p.account, Line: p.line, ValidUntil: until}
	return k.saveKeys(m)
}

// commandDrop removes grants for which drop is true and returns their ids.
// Callers hold k.mu.
func (k *Keys) commandDrop(drop func(id string) bool) ([]string, error) {
	m, err := k.loadKeys()
	if err != nil {
		return nil, err
	}
	var out []string
	for id := range m {
		if drop(id) {
			delete(m, id)
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	slices.Sort(out)
	return out, k.saveKeys(m)
}

// Lines returns the authorized_keys lines currently valid for an account
// on a host.
func (k *Keys) Lines(host, account string) ([]string, error) {
	k.mu.Lock()
	m, err := k.loadKeys()
	k.mu.Unlock()
	if err != nil {
		return nil, err
	}
	now := k.now()
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var out []string
	for _, id := range ids {
		e := m[id]
		if e.Account == account && slices.Contains(e.Hosts, host) && e.ValidUntil.After(now) {
			out = append(out, e.Line)
		}
	}
	return out, nil
}

// Serve implements workflow.Server: the key endpoint hosts' helpers call.
func (k *Keys) Serve(ctx context.Context) error {
	if k.cfg.Mode != ModeCommand {
		<-ctx.Done()
		return nil
	}
	c := k.cfg.Command
	srv := &http.Server{Addr: c.Listen, Handler: k.Handler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: time.Minute}
	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if c.TLSCert != "" {
		err = srv.ServeTLS(ln, c.TLSCert, c.TLSKey)
	} else {
		err = srv.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Handler serves GET /authorized-keys?host=H&account=A with the bearer
// token from command.token_file (re-read per request, so it can rotate).
func (k *Keys) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /authorized-keys", func(w http.ResponseWriter, r *http.Request) {
		want, err := readToken(k.cfg.Command.TokenFile)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		host, account := r.URL.Query().Get("host"), r.URL.Query().Get("account")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if _, ok := k.cfg.Hosts[host]; !ok || !slices.Contains(k.cfg.Accounts, account) {
			return // nothing for unknown hosts or accounts
		}
		lines, err := k.Lines(host, account)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		for _, l := range lines {
			_, _ = fmt.Fprintln(w, l)
		}
	})
	return mux
}

// readToken reads a token file, refusing group/world-readable files.
func readToken(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		return "", fmt.Errorf("%s: must not be readable by group or others", path)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- operator-configured path
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if len(tok) < 16 {
		return "", fmt.Errorf("%s: token too short", path)
	}
	return tok, nil
}
