package sshkeys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Edit modes.
const (
	// modeDrop removes lines tagged with any of the ids.
	modeDrop = "drop"
	// modeKeep removes lines tagged approval:<id> for any id NOT in ids.
	modeKeep = "keep"
)

const tagPrefix = "approval:"

// editReq is one edit of one authorized_keys file: filter its tagged
// lines, then append add.
type editReq struct {
	mode  string
	path  string
	owner string // the account, for ownership of files created as root
	ids   []string
	add   []string
}

// editor applies an editReq to a file and returns the grant ids of the
// lines it removed (with repeats).
type editor interface {
	edit(ctx context.Context, r editReq) ([]string, error)
}

// lineTag returns the grant id a line is tagged with: its last
// whitespace-separated field, when that starts with "approval:".
func lineTag(line string) (string, bool) {
	f := strings.Fields(line)
	if len(f) == 0 {
		return "", false
	}
	last := f[len(f)-1]
	if !strings.HasPrefix(last, tagPrefix) {
		return "", false
	}
	return last[len(tagPrefix):], true
}

// filter applies r's mode to content and appends r.add. changed reports
// whether the result differs in substance (a line removed or added).
func filter(content []byte, r editReq) (out []byte, removed []string, changed bool) {
	ids := map[string]bool{}
	for _, id := range r.ids {
		ids[id] = true
	}
	var buf bytes.Buffer
	text := string(content)
	text = strings.TrimSuffix(text, "\n")
	if len(content) > 0 {
		for _, line := range strings.Split(text, "\n") {
			if id, ok := lineTag(line); ok {
				hit := ids[id]
				if (r.mode == modeDrop && hit) || (r.mode == modeKeep && !hit) {
					removed = append(removed, id)
					continue
				}
			}
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	for _, l := range r.add {
		buf.WriteString(l)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), removed, len(removed) > 0 || len(r.add) > 0
}

// localEditor edits files on this machine: flock on <file>.lock, write a
// temp file in the same directory, fsync, atomic rename.
type localEditor struct{}

func (localEditor) edit(_ context.Context, r editReq) ([]string, error) {
	dir := filepath.Dir(r.path)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		if len(r.add) == 0 {
			return nil, nil
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, err
		}
		chownNew(dir, r.owner)
	} else if err != nil {
		return nil, err
	}

	unlock, err := lockFile(r.path + ".lock")
	if err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	defer unlock()

	content, err := os.ReadFile(r.path)
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if !exists && len(r.add) == 0 {
		return nil, nil
	}
	out, removed, changed := filter(content, r)
	if !changed {
		return removed, nil
	}
	mode := fs.FileMode(0o600)
	var st fs.FileInfo
	if exists {
		if st, err = os.Stat(r.path); err != nil {
			return nil, err
		}
		mode = st.Mode().Perm()
	}
	if err := writeAtomic(r.path, out, mode, st, r.owner); err != nil {
		return nil, err
	}
	return removed, nil
}

func writeAtomic(path string, data []byte, mode fs.FileMode, old fs.FileInfo, owner string) (err error) {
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
	if old != nil {
		chownLike(f, old)
	} else {
		chownNew(tmp, owner)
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
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
