package sshca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// State files in StateDir.
const (
	serialFile  = "serial"       // last issued serial, decimal
	ledgerFile  = "issued.json"  // []ledgerEntry
	revokedFile = "revoked.json" // []revoked: serials in the KRL
	caPubFile   = "ca.pub"
	krlSpecFile = "krl.spec"
	lockName    = ".lock"
)

// ledgerEntry is one issued certificate.
type ledgerEntry struct {
	GrantID     string `json:"grant_id"`
	Serial      uint64 `json:"serial"`
	ValidBefore int64  `json:"valid_before"`
}

// revoked is a serial in the KRL, kept until it expires natively.
type revoked struct {
	Serial      uint64 `json:"serial"`
	ValidBefore int64  `json:"valid_before"`
}

func (c *CA) statePath(name string) string { return filepath.Join(c.state, name) }

// writeAtomic writes data to path via a temp file, fsync and rename.
func writeAtomic(path string, data []byte, mode fs.FileMode) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// nextSerial increments and persists the CA's serial counter. The new
// value is durable before it is used, so serials are monotonic across
// restarts (a crash may skip one, never repeat one).
func (c *CA) nextSerial() (uint64, error) {
	unlock, err := lockFile(c.statePath(lockName))
	if err != nil {
		return 0, fmt.Errorf("lock state: %w", err)
	}
	defer unlock()
	var last uint64
	b, err := os.ReadFile(c.statePath(serialFile))
	switch {
	case err == nil:
		last, err = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("serial counter %s is corrupt", c.statePath(serialFile))
		}
	case errors.Is(err, fs.ErrNotExist):
	default:
		return 0, err
	}
	next := last + 1
	if err := writeAtomic(c.statePath(serialFile), []byte(strconv.FormatUint(next, 10)+"\n"), 0o600); err != nil {
		return 0, fmt.Errorf("serial counter: %w", err)
	}
	return next, nil
}

func loadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func saveJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'), 0o600)
}

func (c *CA) loadLedger() ([]ledgerEntry, error) {
	var l []ledgerEntry
	return l, loadJSON(c.statePath(ledgerFile), &l)
}

func (c *CA) saveLedger(l []ledgerEntry) error {
	if l == nil {
		l = []ledgerEntry{}
	}
	return saveJSON(c.statePath(ledgerFile), l)
}

func (c *CA) addLedger(e ledgerEntry) error {
	l, err := c.loadLedger()
	if err != nil {
		return err
	}
	return c.saveLedger(append(l, e))
}

// revokeSerials adds serials to the revoked set, drops expired ones,
// regenerates the KRL and publishes it.
func (c *CA) revokeSerials(ctx context.Context, add []revoked) error {
	var set []revoked
	if err := loadJSON(c.statePath(revokedFile), &set); err != nil {
		return err
	}
	now := c.now().Unix()
	for _, r := range add {
		if !slices.ContainsFunc(set, func(x revoked) bool { return x.Serial == r.Serial }) {
			set = append(set, r)
		}
	}
	set = slices.DeleteFunc(set, func(r revoked) bool { return r.ValidBefore != 0 && r.ValidBefore <= now })
	slices.SortFunc(set, func(a, b revoked) int {
		switch {
		case a.Serial < b.Serial:
			return -1
		case a.Serial > b.Serial:
			return 1
		}
		return 0
	})
	if set == nil {
		set = []revoked{}
	}
	if err := saveJSON(c.statePath(revokedFile), set); err != nil {
		return err
	}
	return c.writeKRL(ctx, set)
}

// writeKRL regenerates the KRL from set with ssh-keygen and publishes it.
func (c *CA) writeKRL(ctx context.Context, set []revoked) error {
	k := c.cfg.KRL
	if err := writeAtomic(c.statePath(caPubFile), []byte(c.PublicKey()+"\n"), 0o644); err != nil {
		return err
	}
	var spec bytes.Buffer
	for _, r := range set {
		fmt.Fprintf(&spec, "serial: %d\n", r.Serial)
	}
	if err := writeAtomic(c.statePath(krlSpecFile), spec.Bytes(), 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(k.Path), 0o755); err != nil {
		return err
	}
	// ssh-keygen writes the new KRL beside the old one; rename makes the
	// switch atomic for hosts reading it.
	tmp := k.Path + ".new"
	_ = os.Remove(tmp)
	if err := c.run(ctx, []string{c.cfg.SSHKeygen, "-k", "-f", tmp, "-s", c.statePath(caPubFile), c.statePath(krlSpecFile)}); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("generate KRL: %w", err)
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, k.Path); err != nil {
		return err
	}
	if len(k.Publish) > 0 {
		argv := make([]string, len(k.Publish))
		for i, a := range k.Publish {
			argv[i] = strings.ReplaceAll(a, "{krl}", k.Path)
		}
		if err := c.run(ctx, argv); err != nil {
			return fmt.Errorf("publish KRL: %w", err)
		}
	}
	return nil
}

func (c *CA) run(ctx context.Context, argv []string) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	cmd.Stdout = &errb
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s: timed out", filepath.Base(argv[0]))
		}
		b := errb.Bytes()
		if len(b) > 1024 {
			b = b[len(b)-1024:]
		}
		return fmt.Errorf("%s: %v: %s", filepath.Base(argv[0]), err, clean(strings.TrimSpace(string(b))))
	}
	return nil
}
