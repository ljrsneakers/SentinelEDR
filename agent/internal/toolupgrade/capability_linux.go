//go:build linux

package toolupgrade

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

type DaemonCapabilityChecker struct{}

func (DaemonCapabilityChecker) Check(ctx context.Context, path string) error {
	if ctx == nil || !safeAbsolute(path) {
		return ErrToolUpgradeFailed
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return ErrToolUpgradeFailed
	}
	checkCtx, cancel := context.WithTimeout(ctx, maintenanceHealthTimeout)
	defer cancel()
	var output bytes.Buffer
	cmd := exec.CommandContext(checkCtx, path, "-maintenance-cli-capability")
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=/", "LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdin = nil
	cmd.Stdout = &boundedCapabilityWriter{buffer: &output, remaining: 64}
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
	if err := cmd.Run(); err != nil || checkCtx.Err() != nil || output.String() != DaemonCapabilityV1+"\n" {
		return ErrToolUpgradeFailed
	}
	return nil
}

type boundedCapabilityWriter struct {
	buffer    *bytes.Buffer
	remaining int
}

func (w *boundedCapabilityWriter) Write(value []byte) (int, error) {
	if len(value) > w.remaining {
		return 0, ErrToolUpgradeFailed
	}
	w.remaining -= len(value)
	return w.buffer.Write(value)
}
