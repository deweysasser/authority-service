//go:build unix

package sshkeys

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"syscall"
	"time"
)

// lockWait bounds how long an edit waits for another holder of the lock.
const lockWait = 60 * time.Second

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

// ownedByAccount reports whether fi belongs to account; true unless running
// as root on behalf of another account.
func ownedByAccount(fi fs.FileInfo, account string) bool {
	uid, _, ok := accountIDs(account)
	if !ok || uid == 0 {
		return true
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

// ownedByRoot reports whether fi is owned by root.
func ownedByRoot(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// asRootFor reports whether edits for account run with root's privileges.
func asRootFor(account string) bool {
	uid, _, ok := accountIDs(account)
	return ok && uid != 0
}

// chownLike gives f the owner of old, when running as root.
func chownLike(f *os.File, old fs.FileInfo) {
	if os.Geteuid() != 0 {
		return
	}
	if st, ok := old.Sys().(*syscall.Stat_t); ok {
		_ = f.Chown(int(st.Uid), int(st.Gid))
	}
}

// chownFile gives a newly created file to account, when running as root.
func chownFile(f *os.File, account string) {
	if uid, gid, ok := accountIDs(account); ok {
		_ = f.Chown(uid, gid)
	}
}

// chownIn gives a newly created name in root to account, when running as
// root, without following symlinks.
func chownIn(root *os.Root, name, account string) error {
	if uid, gid, ok := accountIDs(account); ok {
		return root.Lchown(name, uid, gid)
	}
	return nil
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
