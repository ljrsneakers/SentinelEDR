//go:build linux

package hostaction

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const processHelperModeEnv = "SENTINELEDR_PROCESS_HELPER_MODE"

func TestProcessFixtureHelper(t *testing.T) {
	mode := os.Getenv(processHelperModeEnv)
	if mode == "" {
		return
	}
	marker := os.Getenv("SENTINELEDR_PROCESS_HELPER_MARKER")
	switch mode {
	case "ignore-term":
		signals := make(chan os.Signal, 4)
		signal.Notify(signals, syscall.SIGTERM)
		defer signal.Stop(signals)
		_, _ = fmt.Fprintln(os.Stdout, "ready")
		for range signals {
			file, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
			if err == nil {
				_, _ = file.WriteString("term\n")
				_ = file.Close()
			}
		}
	case "term-exit":
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGTERM)
		defer signal.Stop(signals)
		_, _ = fmt.Fprintln(os.Stdout, "ready")
		<-signals
		file, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err == nil {
			_, _ = file.WriteString("term\n")
			_ = file.Close()
		}
	case "exec-swap":
		_, _ = fmt.Fprintln(os.Stdout, "ready")
		for {
			if _, err := os.Stat(marker); err == nil {
				_ = unix.Exec("/bin/sleep", []string{"sleep", "60"}, []string{"PATH=/usr/bin:/bin"})
				os.Exit(97)
			}
			time.Sleep(10 * time.Millisecond)
		}
	default:
		_, _ = fmt.Fprintln(os.Stdout, "ready")
		for {
			time.Sleep(time.Hour)
		}
	}
}

type processFixture struct {
	cmd      *exec.Cmd
	marker   string
	request  ProcessRequest
	config   ProcessExecutorConfig
	stateDir string
}

func newProcessFixture(t *testing.T, mode string, grace time.Duration) processFixture {
	t.Helper()
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(filepath.Dir(stateDir), "signal-marker")
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessFixtureHelper$")
	cmd.Env = append(os.Environ(), processHelperModeEnv+"="+mode, "SENTINELEDR_PROCESS_HELPER_MARKER="+marker)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ready" {
		t.Fatalf("helper readiness failed")
	}
	procFD, err := openPinnedDirectory("/proc")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(procFD) }()
	bootID, err := readBootID(procFD)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := readProcessIdentity(procFD, cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	request := ProcessRequest{
		RequestID: testRequestID, SourceEventID: testEventID, Action: ActionTerminateProcess,
		BootID: bootID, PID: identity.pid, ExpectedStartTicks: identity.startTicks,
		ExpectedExecutableDevice: identity.exeDevice, ExpectedExecutableInode: identity.exeInode,
		ExpectedUID: identity.uid,
	}
	policy := Policy{
		ProcessTerminationEnabled: true, AgentPID: os.Getpid(),
		AllowRootProcessTermination: identity.uid == 0, ProtectedPIDs: map[int]struct{}{},
	}
	return processFixture{
		cmd: cmd, marker: marker, request: request, stateDir: stateDir,
		config: ProcessExecutorConfig{
			Policy: policy, ProcRoot: "/proc", StateDir: stateDir,
			GracePeriod: grace, RequireDescendant: true,
		},
	}
}

func openProcessFixtureExecutor(t *testing.T, fixture processFixture) *ProcessExecutor {
	t.Helper()
	executor, err := OpenProcessExecutor(fixture.config)
	if err != nil {
		t.Fatalf("OpenProcessExecutor() error = %v", err)
	}
	return executor
}

func TestProductionProcessExecutorRequiresExactNonAgentCgroup(t *testing.T) {
	fixture := newProcessFixture(t, "wait", time.Second)
	fixture.config.RequireDescendant = false
	fixture.config.CgroupRoot = "/sys/fs/cgroup"
	fixture.config.AllowedCgroups = []string{"/sentineledr-test.slice/allowed.scope"}
	cgroupFD, err := openPinnedDirectory(fixture.config.CgroupRoot)
	if err != nil || !isCgroup2Filesystem(cgroupFD) {
		if cgroupFD >= 0 {
			_ = unix.Close(cgroupFD)
		}
		t.Skip("production process policy requires cgroup v2")
	}
	_ = unix.Close(cgroupFD)
	executor := openProcessFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.DryRun(fixture.request); result.Outcome != OutcomeStaleOrUnsafe {
		t.Fatalf("unauthorized cgroup DryRun() = %#v", result)
	}
	if err := fixture.cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatal("unauthorized-cgroup dry run touched target")
	}
}

func TestProductionProcessExecutorRejectsAgentAndProtectedCgroups(t *testing.T) {
	fixture := newProcessFixture(t, "wait", time.Second)
	fixture.config.RequireDescendant = false
	fixture.config.CgroupRoot = "/sys/fs/cgroup"
	procFD, err := openPinnedDirectory("/proc")
	if err != nil {
		t.Fatal(err)
	}
	agentCgroup, err := readProcessCgroup(procFD, os.Getpid())
	_ = unix.Close(procFD)
	if err != nil {
		t.Skip("production process policy requires unified cgroup v2 membership")
	}
	for _, allowed := range []string{agentCgroup, "/system.slice/sshd.service"} {
		fixture.config.AllowedCgroups = []string{allowed}
		fixture.config.ProtectedCgroups = nil
		if executor, err := OpenProcessExecutor(fixture.config); err == nil || executor != nil {
			if executor != nil {
				_ = executor.Close()
			}
			t.Fatalf("unsafe production cgroup %q was accepted", allowed)
		}
	}
	fixture.config.AllowedCgroups = []string{"/system.slice/php-fpm.service"}
	fixture.config.ProtectedCgroups = []string{"/system.slice/php-fpm.service"}
	if executor, err := OpenProcessExecutor(fixture.config); err == nil || executor != nil {
		if executor != nil {
			_ = executor.Close()
		}
		t.Fatal("overlapping local allowed/protected cgroup was accepted")
	}
}

func TestProcessCgroupParserRejectsLegacyAndAmbiguousMembership(t *testing.T) {
	for _, value := range []string{
		"0::/system.slice/app.service\n",
		"0::/system.slice/app.service",
		"0::/\n",
	} {
		line := strings.TrimSuffix(value, "\n")
		path := strings.TrimPrefix(line, "0::")
		if !validCgroupPath(path) {
			t.Fatalf("valid cgroup path rejected: %q", path)
		}
	}
	for _, value := range []string{"", "system.slice/app.service", "/a/../b", "/a\\b", "/a\nb"} {
		if validCgroupPath(value) {
			t.Fatalf("unsafe cgroup path accepted: %q", value)
		}
	}
	if !builtInProtectedCgroup("/system.slice/sshd.service") ||
		builtInProtectedCgroup("/system.slice/php-fpm.service") {
		t.Fatal("built-in cgroup protection mismatch")
	}
}

func TestProcessExecutorDryRunTerminateAndPersistentReplay(t *testing.T) {
	fixture := newProcessFixture(t, "wait", 2*time.Second)
	executor := openProcessFixtureExecutor(t, fixture)
	if result := executor.DryRun(fixture.request); result.Outcome != OutcomeReady || result.Replayed {
		t.Fatalf("DryRun() = %#v", result)
	}
	if err := fixture.cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("dry-run signaled target")
	}
	if result := executor.Execute(fixture.request); result.Outcome != OutcomeSucceeded || result.Replayed {
		t.Fatalf("Execute() = %#v", result)
	}
	_, _ = fixture.cmd.Process.Wait()
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	executor = openProcessFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.request); result.Outcome != OutcomeSucceeded || !result.Replayed {
		t.Fatalf("replayed Execute() = %#v", result)
	}
}

func TestProcessExecutorSIGTERMTimeoutDoesNotResend(t *testing.T) {
	fixture := newProcessFixture(t, "ignore-term", 150*time.Millisecond)
	executor := openProcessFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.request); result.Outcome != OutcomeFailed || result.Replayed {
		t.Fatalf("Execute() = %#v", result)
	}
	if got := signalMarkerCount(t, fixture.marker); got != 1 {
		t.Fatalf("SIGTERM count = %d", got)
	}
	if result := executor.Execute(fixture.request); result.Outcome != OutcomeFailed || !result.Replayed {
		t.Fatalf("replayed Execute() = %#v", result)
	}
	time.Sleep(50 * time.Millisecond)
	if got := signalMarkerCount(t, fixture.marker); got != 1 {
		t.Fatalf("replay sent another SIGTERM: %d", got)
	}
}

func TestProcessExecutorSIGKILLRequiresBothGates(t *testing.T) {
	t.Run("policy gate", func(t *testing.T) {
		fixture := newProcessFixture(t, "ignore-term", 100*time.Millisecond)
		fixture.request.Escalate = true
		executor := openProcessFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		if result := executor.Execute(fixture.request); result.Outcome != OutcomeRejected {
			t.Fatalf("Execute() = %#v", result)
		}
		if got := signalMarkerCount(t, fixture.marker); got != 0 {
			t.Fatalf("rejected escalation sent signal")
		}
	})

	t.Run("request and policy gates", func(t *testing.T) {
		fixture := newProcessFixture(t, "ignore-term", 150*time.Millisecond)
		fixture.request.Escalate = true
		fixture.config.Policy.AllowKillEscalation = true
		executor := openProcessFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		if result := executor.Execute(fixture.request); result.Outcome != OutcomeSucceeded {
			t.Fatalf("Execute() = %#v", result)
		}
		_, _ = fixture.cmd.Process.Wait()
		if got := signalMarkerCount(t, fixture.marker); got != 1 {
			t.Fatalf("SIGTERM count = %d", got)
		}
	})
}

func TestProcessExecutorRejectsIdentityDriftAndExitRace(t *testing.T) {
	tests := []struct {
		name string
		edit func(*ProcessRequest)
	}{
		{name: "boot", edit: func(req *ProcessRequest) { req.BootID = testBootID }},
		{name: "start ticks", edit: func(req *ProcessRequest) { req.ExpectedStartTicks++ }},
		{name: "uid", edit: func(req *ProcessRequest) { req.ExpectedUID++ }},
		{name: "executable", edit: func(req *ProcessRequest) { req.ExpectedExecutableInode++ }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newProcessFixture(t, "wait", 500*time.Millisecond)
			tc.edit(&fixture.request)
			fixture.config.Policy.AllowRootProcessTermination = true
			executor := openProcessFixtureExecutor(t, fixture)
			defer func() { _ = executor.Close() }()
			if result := executor.Execute(fixture.request); result.Outcome != OutcomeStaleOrUnsafe {
				t.Fatalf("Execute() = %#v", result)
			}
			if err := fixture.cmd.Process.Signal(syscall.Signal(0)); err != nil {
				t.Fatalf("drifted target was signaled")
			}
		})
	}

	t.Run("exited before pidfd", func(t *testing.T) {
		fixture := newProcessFixture(t, "wait", 500*time.Millisecond)
		_ = fixture.cmd.Process.Kill()
		_, _ = fixture.cmd.Process.Wait()
		executor := openProcessFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		if result := executor.Execute(fixture.request); result.Outcome != OutcomeStaleOrUnsafe {
			t.Fatalf("Execute() = %#v", result)
		}
	})
}

func TestProcessExecutorRejectsExecSwap(t *testing.T) {
	fixture := newProcessFixture(t, "exec-swap", 500*time.Millisecond)
	if err := os.WriteFile(fixture.marker, []byte("swap"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		procFD, err := openPinnedDirectory("/proc")
		if err != nil {
			t.Fatal(err)
		}
		identity, identityErr := readProcessIdentity(procFD, fixture.request.PID)
		_ = unix.Close(procFD)
		if identityErr == nil && (identity.exeDevice != fixture.request.ExpectedExecutableDevice ||
			identity.exeInode != fixture.request.ExpectedExecutableInode) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("helper did not exec")
		}
		time.Sleep(10 * time.Millisecond)
	}
	executor := openProcessFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.request); result.Outcome != OutcomeStaleOrUnsafe {
		t.Fatalf("Execute() = %#v", result)
	}
	if err := fixture.cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("exec-swapped target was signaled")
	}
}

func TestProcessExecutorCommittedCrashWindowNeverResends(t *testing.T) {
	fixture := newProcessFixture(t, "ignore-term", 100*time.Millisecond)
	executor := openProcessFixtureExecutor(t, fixture)
	fingerprint := processRequestFingerprint(fixture.request)
	if err := executor.ledger.put(fixture.request.RequestID, processLedgerRecord{
		Version: 1, Fingerprint: fingerprint, State: processLedgerCommitted, UpdatedUnix: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	executor = openProcessFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.request); result.Outcome != OutcomeExecutionUnknown || !result.Replayed {
		t.Fatalf("Execute() = %#v", result)
	}
	time.Sleep(50 * time.Millisecond)
	if got := signalMarkerCount(t, fixture.marker); got != 0 {
		t.Fatalf("committed replay sent signal: %d", got)
	}
	if err := fixture.cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("committed replay changed target")
	}
	collision := fixture.request
	collision.ExpectedStartTicks++
	if result := executor.Execute(collision); result.Outcome != OutcomeRejected {
		t.Fatalf("collision Execute() = %#v", result)
	}
}

func TestProcessExecutorRejectsUnsafeLocalAuthorityAndProtectedTargets(t *testing.T) {
	fixture := newProcessFixture(t, "wait", 500*time.Millisecond)
	unsafe := fixture.config
	unsafe.ProcRoot = filepath.Dir(fixture.stateDir)
	if executor, err := OpenProcessExecutor(unsafe); err == nil || executor != nil {
		t.Fatalf("non-proc OpenProcessExecutor() = %#v, %v", executor, err)
	}

	protected := fixture.config
	protected.Policy.ProtectedPIDs = map[int]struct{}{fixture.request.PID: {}}
	executor := openProcessFixtureExecutor(t, processFixture{config: protected})
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.request); result.Outcome != OutcomeRejected {
		t.Fatalf("protected Execute() = %#v", result)
	}
	if err := fixture.cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("protected target was signaled")
	}
}

func signalMarkerCount(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(data), "term\n")
}
