//go:build linux

package toolupgrade

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const maintenanceHealthTimeout = 5 * time.Second

type CLIHealthChecker struct{}

func (CLIHealthChecker) Check(ctx context.Context, path string) error {
	if ctx == nil || !safeAbsolute(path) {
		return ErrToolUpgradeFailed
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
		return ErrToolUpgradeFailed
	}
	healthCtx, cancel := context.WithTimeout(ctx, maintenanceHealthTimeout)
	defer cancel()
	cmd := exec.CommandContext(healthCtx, path, "-self-test")
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=/", "LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = time.Second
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
	if err := cmd.Run(); err != nil || healthCtx.Err() != nil {
		return ErrToolUpgradeFailed
	}
	return nil
}
