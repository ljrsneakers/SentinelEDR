//go:build linux

package firewall

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// isolateFirewallCommand puts the trusted CLI and any helpers it starts in a
// dedicated process group. Context cancellation must retire the whole command
// tree rather than only the direct child while descendants retain pipe FDs.
func isolateFirewallCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
