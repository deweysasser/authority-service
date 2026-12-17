//go:build !unix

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

func chownFile(*os.File, string) {}

func chownLike(*os.File, fs.FileInfo) {}
