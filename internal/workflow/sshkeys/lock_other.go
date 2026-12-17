//go:build !unix

package sshkeys

import (
	"io/fs"
	"os"
)

// lockFile is a no-op where flock is unavailable.
func lockFile(string) (func(), error) { return func() {}, nil }

func chownLike(*os.File, fs.FileInfo) {}

func chownNew(string, string) {}
