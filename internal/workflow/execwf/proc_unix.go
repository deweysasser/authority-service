//go:build unix

package execwf

import (
	"os/exec"
	"syscall"
)

// setProcessGroup runs cmd in its own process group and makes
// cancellation kill the whole group, so a timed-out command's children
// don't outlive it.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
