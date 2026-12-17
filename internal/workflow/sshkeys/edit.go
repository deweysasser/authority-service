package sshkeys

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
//
// The executor usually runs as root while the account owns the directory,
// so the directory and files may be symlinks planted to redirect the edit
// (~/.ssh -> /root/.ssh). The directory must not be a symlink, and every
// operation goes through an os.Root opened on it, checked to be the same
// directory that was inspected: nothing can escape it.
type localEditor struct{}

var errSymlink = errors.New("refusing to follow a symlink")

func openKeyDir(dir string) (*os.Root, error) {
	before, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if before.Mode()&fs.ModeSymlink != 0 || !before.IsDir() {
		return nil, fmt.Errorf("%s: %w (or not a directory)", dir, errSymlink)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		_ = root.Close()
		return nil, fmt.Errorf("%s changed while opening it", dir)
	}
	return root, nil
}

// maxKeyFile bounds a key file we read and rewrite whole.
const maxKeyFile = 16 << 20

// rootsAlone reports whether the opened directory r, reached by path, is
// root's alone all the way up: the path is checked, and r must still be
// the directory the path names (so a swap after opening is caught).
func rootsAlone(r *os.Root, path string) bool {
	if !safeTree(path) {
		return false
	}
	opened, err1 := r.Stat(".")
	named, err2 := os.Stat(path)
	return err1 == nil && err2 == nil && os.SameFile(opened, named)
}

// makeKeyDir creates the last level of dir (e.g. ~/.ssh) inside its
// opened parent, so nothing is created or re-moded through a symlink. As
// root for another account the parent must exist and be the account's or
// root's.
func makeKeyDir(dir, owner string) error {
	parent, name := filepath.Dir(dir), filepath.Base(dir)
	if _, err := os.Lstat(parent); errors.Is(err, fs.ErrNotExist) {
		if asRootFor(owner) {
			return fmt.Errorf("%s does not exist", parent)
		}
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
	}
	pr, err := openKeyDir(parent)
	if err != nil {
		return err
	}
	defer func() { _ = pr.Close() }()
	if asRootFor(owner) {
		st, err := pr.Stat(".")
		if err != nil {
			return err
		}
		if !ownedByAccount(st, owner) && !rootsAlone(pr, parent) {
			return fmt.Errorf("%s is neither %s's nor root's alone", parent, owner)
		}
	}
	if err := pr.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := pr.Chmod(name, 0o700); err != nil {
		return err
	}
	return chownIn(pr, name, owner)
}

func (localEditor) edit(ctx context.Context, r editReq) ([]string, error) {
	dir, base := filepath.Dir(r.path), filepath.Base(r.path)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if len(r.add) == 0 {
			return nil, nil
		}
		if err := makeKeyDir(dir, r.owner); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	root, err := openKeyDir(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	if st, err := root.Stat("."); err != nil || !(ownedByAccount(st, r.owner) || rootsAlone(root, dir)) {
		// Running as root for another account: only that account's own
		// directory, or one that is root's alone all the way up (so the
		// account can't have pointed the path at root's), is edited.
		// Inside, os.Root never follows a symlink out of the directory.
		return nil, fmt.Errorf("%s is not owned by %s", dir, r.owner)
	}

	for _, n := range []string{base, base + ".lock"} {
		if st, err := root.Lstat(n); err == nil && st.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, n), errSymlink)
		}
	}
	lf, err := root.OpenFile(base+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	defer func() { _ = lf.Close() }()
	unlock, err := lockFD(ctx, lf)
	if err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	defer unlock()

	var content []byte
	var st fs.FileInfo
	f, err := root.OpenFile(base, os.O_RDONLY|openNonblock, 0)
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if exists {
		st, err = f.Stat()
		if err == nil && !st.Mode().IsRegular() {
			err = fmt.Errorf("%s is not a regular file", r.path)
		}
		if err == nil {
			content, err = io.ReadAll(io.LimitReader(f, maxKeyFile+1))
			if err == nil && len(content) > maxKeyFile {
				err = fmt.Errorf("%s is over %d bytes; refusing to rewrite it", r.path, maxKeyFile)
			}
		}
		_ = f.Close()
		if err != nil {
			return nil, err
		}
	}
	if !exists && len(r.add) == 0 {
		return nil, nil
	}
	out, removed, changed := filter(content, r)
	if !changed {
		return removed, nil
	}
	mode := fs.FileMode(0o600)
	if exists {
		mode = st.Mode().Perm()
	}
	if err := writeAtomic(root, base, out, mode, st, r.owner); err != nil {
		return nil, err
	}
	return removed, nil
}

func writeAtomic(root *os.Root, base string, data []byte, mode fs.FileMode, old fs.FileInfo, owner string) (err error) {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := "." + base + ".tmp-" + hex.EncodeToString(rnd[:])
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = root.Remove(tmp)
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
		err = chownLike(f, old)
	} else {
		err = chownFile(f, owner)
	}
	if err != nil {
		// A key file root keeps is one sshd won't read for the account.
		_ = f.Close()
		return fmt.Errorf("chown: %w", err)
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = root.Rename(tmp, base); err != nil {
		return err
	}
	if d, err := root.Open("."); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
