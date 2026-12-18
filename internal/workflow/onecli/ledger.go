package onecli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// ledgerFile in StateDir holds the ledger: grant id -> what it holds.
const ledgerFile = "grants.json"

// ledger is what each grant this instance installed holds. It lets
// Reconcile know which access rows active grants cover (OneCLI has no
// tags) and keeps a shared row alive while another grant still covers it.
type ledger map[string]Installed

func (l ledger) hasSession(session string) bool {
	for _, e := range l {
		if e.Session == session {
			return true
		}
	}
	return false
}

func (l ledger) hasService(session, service string) bool {
	for _, e := range l {
		if e.Session == session && slices.Contains(e.Services, service) {
			return true
		}
	}
	return false
}

// coveredElsewhere reports whether a grant other than grantID holds
// service on session.
func (l ledger) coveredElsewhere(grantID, session, service string) bool {
	for id, e := range l {
		if id != grantID && e.Session == session && slices.Contains(e.Services, service) {
			return true
		}
	}
	return false
}

func (o *OneCLI) ledgerPath() string { return filepath.Join(o.state, ledgerFile) }

func (o *OneCLI) loadLedger() (ledger, error) {
	l := ledger{}
	b, err := os.ReadFile(o.ledgerPath())
	if errors.Is(err, fs.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", o.ledgerPath(), err)
	}
	if l == nil {
		l = ledger{}
	}
	return l, nil
}

func (o *OneCLI) saveLedger(l ledger) error {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(o.state, 0o700); err != nil {
		return err
	}
	return writeAtomic(o.ledgerPath(), append(b, '\n'), 0o600)
}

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
