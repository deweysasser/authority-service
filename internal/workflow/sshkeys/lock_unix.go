//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package sshkeys

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// lockWait bounds how long an edit waits for another holder of the lock
// (the remote script's flock -w matches): well under the ssh timeout, so a
// held lock fails the task rather than the connection.
const lockWait = 20 * time.Second

// lockFD takes an exclusive flock on an open file and returns its release.
// It gives up after lockWait or when ctx ends, so a lock held forever (by
// the account owner, say) fails the task instead of stalling the instance.
func lockFD(ctx context.Context, f *os.File) (func(), error) {
	deadline := time.Now().Add(lockWait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%s is locked by someone else", f.Name())
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// openNonblock keeps opening a FIFO planted in place of a key file from
// blocking forever.
const openNonblock = syscall.O_NONBLOCK

// ownedByAccount reports whether fi belongs to account. Not running as
// root, everything we can write is ours to write; as root, an account
// that can't be looked up owns nothing.
func ownedByAccount(fi fs.FileInfo, account string) bool {
	if os.Geteuid() != 0 {
		return true
	}
	u, err := user.Lookup(account)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && strconv.FormatUint(uint64(st.Uid), 10) == u.Uid
}

// ownedByRoot reports whether fi is owned by root.
func ownedByRoot(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// rootOnly reports whether fi is a root-owned directory no one else may
// write.
func rootOnly(fi fs.FileInfo) bool {
	return fi.IsDir() && ownedByRoot(fi) && fi.Mode().Perm()&0o022 == 0
}

// safeTree reports whether dir and every directory above it are root's
// alone, along the path as written (a symlink on it must be root's) and
// the physical path it resolves to, so no one else can have redirected
// any part of it.
func safeTree(dir string) bool {
	walk := func(p string, links bool) bool {
		for {
			fi, err := os.Lstat(p)
			if err != nil {
				return false
			}
			if fi.Mode()&fs.ModeSymlink != 0 {
				if !links || !ownedByRoot(fi) {
					return false
				}
			} else if !rootOnly(fi) {
				return false
			}
			up := filepath.Dir(p)
			if up == p {
				return true
			}
			p = up
		}
	}
	real, err := filepath.EvalSymlinks(dir)
	return err == nil && walk(filepath.Clean(dir), true) && walk(real, false)
}

// asRootFor reports whether edits for account run with root's privileges
// on someone else's behalf.
func asRootFor(account string) bool {
	return os.Geteuid() == 0 && account != "root"
}

// chownLike gives f the owner of old, when running as root.
func chownLike(f *os.File, old fs.FileInfo) error {
	if os.Geteuid() != 0 {
		return nil
	}
	if st, ok := old.Sys().(*syscall.Stat_t); ok {
		return f.Chown(int(st.Uid), int(st.Gid))
	}
	return nil
}

// chownFile gives a newly created file to account, when running as root.
func chownFile(f *os.File, account string) error {
	if !asRootFor(account) {
		return nil
	}
	uid, gid, ok := accountIDs(account)
	if !ok {
		return fmt.Errorf("unknown account %q", account)
	}
	return f.Chown(uid, gid)
}

// chownIn gives a newly created name in root to account, when running as
// root, without following symlinks.
func chownIn(root *os.Root, name, account string) error {
	if !asRootFor(account) {
		return nil
	}
	uid, gid, ok := accountIDs(account)
	if !ok {
		return fmt.Errorf("unknown account %q", account)
	}
	return root.Lchown(name, uid, gid)
}

func accountIDs(account string) (int, int, bool) {
	if os.Geteuid() != 0 || account == "" {
		return 0, 0, false
	}
	u, err := user.Lookup(account)
	if err != nil {
		return 0, 0, false
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	return uid, gid, err1 == nil && err2 == nil
}
