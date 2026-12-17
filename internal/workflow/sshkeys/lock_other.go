//go:build !unix

package sshkeys

import (
	"io/fs"
	"os"
)

// lockFD is a no-op where flock is unavailable.
func lockFD(*os.File) (func(), error) { return func() {}, nil }

func chownFile(*os.File, string) {}

func chownLike(*os.File, fs.FileInfo) {}

func chownNew(string, string) {}
