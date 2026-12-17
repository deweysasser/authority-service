//go:build unix

package sshkeys

import (
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// lockFD takes an exclusive flock on an open file and returns its release.
func lockFD(f *os.File) (func(), error) {
	var err error
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }, nil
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

// chownNew gives a newly created path to account, when running as root.
func chownNew(path, account string) {
	if uid, gid, ok := accountIDs(account); ok {
		_ = os.Lchown(path, uid, gid)
	}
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
