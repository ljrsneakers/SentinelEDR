//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/response/hostaction"
)

const processHelperEnvironment = "SENTINELEDR_HOSTPROCESSCTL_HELPER"

func TestHostProcessHelper(t *testing.T) {
	if os.Getenv(processHelperEnvironment) != "1" {
		return
	}
	for {
		time.Sleep(time.Hour)
	}
}

func TestRunDryRunAndApprovedExecuteWithPersistentReplay(t *testing.T) {
	child := startProcessHelper(t)
	request := processRequestForPID(t, child.Process.Pid, false)
	requestPath, stateDir := writeProcessRequest(t, request)

	base := []string{
		"-request-file", requestPath,
		"-state-dir", stateDir,
		"-allow-root-process-termination",
	}
	var output bytes.Buffer
	if code := run(base, &output); code != 0 || output.String() != "status=ready replayed=0\n" {
		t.Fatalf("dry-run result: code=%d output=%q", code, output.String())
	}
	assertProcessAlive(t, child)

	output.Reset()
	withoutApproval := append([]string{"-mode", "execute"}, base...)
	if code := run(withoutApproval, &output); code != 2 || output.String() != "status=approval_required\n" {
		t.Fatalf("missing approval result: code=%d output=%q", code, output.String())
	}
	assertProcessAlive(t, child)

	output.Reset()
	approved := append([]string{
		"-mode", "execute",
		"-approve-process-termination",
		"-confirm-request-id", request.RequestID,
	}, base...)
	if code := run(approved, &output); code != 0 || output.String() != "status=succeeded replayed=0\n" {
		t.Fatalf("execute result: code=%d output=%q", code, output.String())
	}
	waitForProcessExit(t, child)

	output.Reset()
	if code := run(approved, &output); code != 0 || output.String() != "status=succeeded replayed=1\n" {
		t.Fatalf("replay result: code=%d output=%q", code, output.String())
	}
	if strings.Contains(output.String(), request.RequestID) || strings.Contains(output.String(), request.SourceEventID) {
		t.Fatalf("output exposed request identity: %q", output.String())
	}
}

func TestRunRequiresIndependentEscalationApprovalBeforeOpeningExecutor(t *testing.T) {
	child := startProcessHelper(t)
	request := processRequestForPID(t, child.Process.Pid, true)
	requestPath, stateDir := writeProcessRequest(t, request)
	args := []string{
		"-mode", "execute",
		"-request-file", requestPath,
		"-state-dir", stateDir,
		"-approve-process-termination",
		"-confirm-request-id", request.RequestID,
		"-allow-root-process-termination",
		"-allow-kill-escalation",
	}
	var output bytes.Buffer
	if code := run(args, &output); code != 2 || output.String() != "status=escalation_approval_required\n" {
		t.Fatalf("escalation approval result: code=%d output=%q", code, output.String())
	}
	assertProcessAlive(t, child)
}

func startProcessHelper(t *testing.T) *exec.Cmd {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestHostProcessHelper$")
	command.Env = append(os.Environ(), processHelperEnvironment+"=1")
	if err := command.Start(); err != nil {
		t.Fatal("helper start failed")
	}
	t.Cleanup(func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	})
	return command
}

func processRequestForPID(t *testing.T, pid int, escalate bool) hostaction.ProcessRequest {
	t.Helper()
	statBytes, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		t.Fatal("process stat unavailable")
	}
	closing := strings.LastIndexByte(string(statBytes), ')')
	if closing < 0 {
		t.Fatal("process stat invalid")
	}
	fields := strings.Fields(string(statBytes)[closing+1:])
	if len(fields) <= 19 {
		t.Fatal("process stat incomplete")
	}
	startTicks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		t.Fatal("process start ticks invalid")
	}
	statusBytes, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		t.Fatal("process status unavailable")
	}
	var uid uint64
	uidFound := false
	for _, line := range strings.Split(string(statusBytes), "\n") {
		parts := strings.Fields(line)
		if len(parts) >= 2 && parts[0] == "Uid:" {
			uid, err = strconv.ParseUint(parts[1], 10, 32)
			uidFound = err == nil
			break
		}
	}
	if !uidFound {
		t.Fatal("process uid unavailable")
	}
	executable, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil {
		t.Fatal("process executable unavailable")
	}
	executableStat, ok := executable.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("process executable identity unavailable")
	}
	bootBytes, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal("boot identity unavailable")
	}
	return hostaction.ProcessRequest{
		RequestID:                "377a0000-0000-4000-8000-000000000001",
		SourceEventID:            "377a0000-0000-4000-8000-000000000002",
		Action:                   hostaction.ActionTerminateProcess,
		BootID:                   strings.TrimSpace(string(bootBytes)),
		PID:                      pid,
		ExpectedStartTicks:       startTicks,
		ExpectedExecutableDevice: uint64(executableStat.Dev),
		ExpectedExecutableInode:  executableStat.Ino,
		ExpectedUID:              uint32(uid),
		Escalate:                 escalate,
	}
}

func writeProcessRequest(t *testing.T, request hostaction.ProcessRequest) (string, string) {
	t.Helper()
	root := t.TempDir()
	requestPath := filepath.Join(root, "request.json")
	requestBytes, err := json.Marshal(request)
	if err != nil {
		t.Fatal("request encode failed")
	}
	if err := os.WriteFile(requestPath, requestBytes, 0o600); err != nil {
		t.Fatal("request write failed")
	}
	stateDir := filepath.Join(root, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal("state directory creation failed")
	}
	return requestPath, stateDir
}

func assertProcessAlive(t *testing.T, command *exec.Cmd) {
	t.Helper()
	if err := command.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatal("helper exited unexpectedly")
	}
}

func waitForProcessExit(t *testing.T, command *exec.Cmd) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("helper did not exit in time")
	}
}
