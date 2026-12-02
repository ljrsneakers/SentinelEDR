//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sentineledr/agent/internal/toolupgrade"
)

type systemdAgentStopped struct{}

func (systemdAgentStopped) Check(ctx context.Context) error {
	if ctx == nil {
		return toolupgrade.ErrToolUpgradeFailed
	}
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var output bytes.Buffer
	cmd := exec.CommandContext(checkCtx, "/usr/bin/systemctl", "show", "--property=ActiveState", "--value",
		"security-agent.service")
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=/", "LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdin = nil
	cmd.Stdout = &output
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
	if err := cmd.Run(); err != nil || checkCtx.Err() != nil || output.String() != "inactive\n" {
		return toolupgrade.ErrToolUpgradeFailed
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return toolupgrade.ErrToolUpgradeFailed
	}
	for _, entry := range entries {
		if _, err := strconv.ParseUint(entry.Name(), 10, 32); err != nil {
			continue
		}
		target, err := os.Readlink("/proc/" + entry.Name() + "/exe")
		if err == nil && strings.TrimSuffix(target, " (deleted)") == agentBinaryPath {
			return toolupgrade.ErrToolUpgradeFailed
		}
	}
	return nil
}
