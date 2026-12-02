//go:build linux

package pkginventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const (
	rpmExecutable    = "/usr/bin/rpm"
	rpmQueryTimeout  = 30 * time.Second
	maxRPMQueryBytes = 64 << 20
)

func defaultRPMQuery(root string) RPMQueryFunc {
	if root != "/" {
		return nil
	}
	return queryRPM
}

func queryRPM(ctx context.Context, maxPackages int) ([]Package, bool, error) {
	return queryRPMExecutable(ctx, rpmExecutable, maxPackages)
}

func queryRPMExecutable(ctx context.Context, executable string, maxPackages int) ([]Package, bool, error) {
	if err := validateRPMExecutable(executable); err != nil {
		return nil, false, err
	}
	queryCtx, cancel := context.WithTimeout(ctx, rpmQueryTimeout)
	defer cancel()
	cmd := exec.CommandContext(queryCtx, executable, "--noplugins", "-qa", "--queryformat", rpmQueryFormat)
	cmd.Env = []string{"HOME=/", "LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin"}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(nil)
	cmd.Stderr = io.Discard
	if syscall.Geteuid() == 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
			Uid: 65534, Gid: 65534, NoSetGroups: true,
		}}
	}
	var output cappedBuffer
	output.max = maxRPMQueryBytes
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		if errors.Is(queryCtx.Err(), context.DeadlineExceeded) {
			return nil, false, errors.New("rpm query timed out")
		}
		if errors.Is(output.err, errRPMOutputLimit) {
			return nil, false, errRPMOutputLimit
		}
		return nil, false, fmt.Errorf("rpm query failed: %w", err)
	}
	return parseRPMQuery(bytes.NewReader(output.Bytes()), maxPackages)
}

func validateRPMExecutable(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat trusted rpm executable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&0o022 != 0 {
		return errors.New("rpm executable is not a non-writable regular file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return errors.New("rpm executable is not owned by root")
	}
	return nil
}

var errRPMOutputLimit = errors.New("rpm query output exceeds safety limit")

type cappedBuffer struct {
	bytes.Buffer
	max int
	err error
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - b.Len()
	if remaining <= 0 || len(p) > remaining {
		if remaining > 0 {
			_, _ = b.Buffer.Write(p[:remaining])
		}
		b.err = errRPMOutputLimit
		return max(remaining, 0), b.err
	}
	return b.Buffer.Write(p)
}
