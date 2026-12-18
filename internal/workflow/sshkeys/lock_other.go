//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package sshkeys

import (
	"context"
	"io/fs"
	"os"
)

// lockFD is a no-op where flock is unavailable.
func lockFD(context.Context, *os.File) (func(), error) { return func() {}, nil }

func ownedByAccount(fs.FileInfo, string) bool { return true }

func asRootFor(string) bool { return false }

func ownedByRoot(fs.FileInfo) bool { return false }

func chownIn(*os.Root, string, string) error { return nil }

const openNonblock = 0

func chownFile(*os.File, string) error { return nil }

func chownLike(*os.File, fs.FileInfo) error { return nil }

func safeTree(string) bool { return false }
