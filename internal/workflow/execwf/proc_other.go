//go:build !unix

package execwf

import "os/exec"

func setProcessGroup(*exec.Cmd) {}
