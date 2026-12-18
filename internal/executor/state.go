package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

func instanceDir(stateDir, name string) string { return filepath.Join(stateDir, "instances", name) }

// LocalGrant is what the executor remembers about a grant it installed, so
// it can revoke at the deadline without the server (spec §9.2, layer 2).
type LocalGrant struct {
	Instance   string          `json:"instance"`
	RequestID  string          `json:"request_id"`
	ValidUntil time.Time       `json:"valid_until"`
	Installed  json.RawMessage `json:"installed,omitempty"`
}

// State is the executor's persistent state: one JSON file.
type State struct {
	mu     sync.Mutex
	path   string
	Grants map[string]LocalGrant `json:"grants"`
}

// LoadState opens (or starts) the state file in dir.
func LoadState(dir string) (*State, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &State{path: filepath.Join(dir, "state.json"), Grants: map[string]LocalGrant{}}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, err
	}
	if s.Grants == nil {
		s.Grants = map[string]LocalGrant{}
	}
	return s, nil
}

func (s *State) saveLocked() error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".state-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

// Put records an installed grant.
func (s *State) Put(id string, g LocalGrant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Grants[id] = g
	return s.saveLocked()
}

// Delete forgets a grant.
func (s *State) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.Grants[id]; !ok {
		return nil
	}
	delete(s.Grants, id)
	return s.saveLocked()
}

// Get returns a grant.
func (s *State) Get(id string) (LocalGrant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.Grants[id]
	return g, ok
}

// Due returns grants whose deadline has passed.
func (s *State) Due(now time.Time) map[string]LocalGrant {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]LocalGrant{}
	for id, g := range s.Grants {
		if !g.ValidUntil.After(now) {
			out[id] = g
		}
	}
	return out
}

// Snapshot copies the grants.
func (s *State) Snapshot() map[string]LocalGrant {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]LocalGrant, len(s.Grants))
	for k, v := range s.Grants {
		out[k] = v
	}
	return out
}
