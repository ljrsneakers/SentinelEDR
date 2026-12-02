//go:build linux

package hostaction

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	destructiveFixtureApprovalEnv   = "SENTINELEDR_HOST_RESPONSE_DESTRUCTIVE_FIXTURE"
	destructiveFixtureApprovalValue = "M4.382a-temporary-quarantine-restore-and-child-only"
)

// TestM4382aDestructiveFixture is intentionally excluded from ordinary test
// runs. It may only quarantine and restore a testing.TempDir file and signal
// the helper process created by this test. Production switches remain off.
func TestM4382aDestructiveFixture(t *testing.T) {
	if os.Getenv(destructiveFixtureApprovalEnv) != destructiveFixtureApprovalValue {
		t.Skip("explicit destructive fixture approval is absent")
	}
	if os.Geteuid() != 0 {
		t.Fatal("fixture requires root only to create an isolated cgroup")
	}

	t.Run("temporary file quarantine and restore", testM4382aTemporaryFileQuarantineAndRestore)
	t.Run("exact production cgroup process termination", testM4382aProductionCgroupTermination)
}

func testM4382aTemporaryFileQuarantineAndRestore(t *testing.T) {
	content := []byte("M4.382a disposable quarantine and restore fixture")
	fixture := newFileFixture(t, content)
	fixture.cfg.Policy.FileRestoreEnabled = true
	executor := openFixtureExecutor(t, fixture)

	if result := executor.DryRun(fixture.req); result.Outcome != OutcomeReady || result.Replayed {
		t.Fatalf("DryRun() = %#v", result)
	}
	if got, err := os.ReadFile(fixture.filePath); err != nil || !bytes.Equal(got, content) {
		t.Fatal("dry-run changed the temporary source")
	}
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded || result.Replayed {
		t.Fatalf("Execute() = %#v", result)
	}
	if _, err := os.Lstat(fixture.filePath); !os.IsNotExist(err) {
		t.Fatal("temporary source still exists after quarantine")
	}
	ciphertext, err := os.ReadFile(filepath.Join(fixture.vault, objectName(fixture.req)))
	if err != nil || bytes.Contains(ciphertext, content) || bytes.Equal(ciphertext, content) {
		t.Fatal("quarantine object is missing or contains plaintext")
	}
	if err := executor.Close(); err != nil {
		t.Fatal("file executor close failed")
	}

	executor = openFixtureExecutor(t, fixture)
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded || !result.Replayed {
		t.Fatalf("replayed Execute() = %#v", result)
	}
	restore := validRestoreFileRequest()
	restore.RequestID = testQuarantineRequestID
	restore.QuarantineRequestID = fixture.req.RequestID
	if result := executor.RestoreDryRun(restore); result.Outcome != OutcomeReady || result.Replayed {
		t.Fatalf("RestoreDryRun() = %#v", result)
	}
	if result := executor.Restore(restore); result.Outcome != OutcomeSucceeded || result.Replayed {
		t.Fatalf("Restore() = %#v", result)
	}
	if got, err := os.ReadFile(fixture.filePath); err != nil || !bytes.Equal(got, content) {
		t.Fatal("restored temporary file content mismatch")
	}
	info, err := os.Lstat(fixture.filePath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatal("restored temporary file is not a safe 0600 regular file")
	}
	if _, err := os.Stat(filepath.Join(fixture.vault, objectName(fixture.req))); err != nil {
		t.Fatal("restore removed the quarantine object")
	}
	if err := executor.Close(); err != nil {
		t.Fatal("restored file executor close failed")
	}

	executor = openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Restore(restore); result.Outcome != OutcomeSucceeded || !result.Replayed {
		t.Fatalf("replayed Restore() = %#v", result)
	}
}

func testM4382aProductionCgroupTermination(t *testing.T) {
	cgroupRoot := "/sys/fs/cgroup"
	cgroupFD, err := openPinnedDirectory(cgroupRoot)
	if err != nil || !isCgroup2Filesystem(cgroupFD) {
		if cgroupFD >= 0 {
			_ = unix.Close(cgroupFD)
		}
		t.Fatal("fixture requires a writable cgroup v2 mount")
	}
	_ = unix.Close(cgroupFD)

	cgroupName := fmt.Sprintf("sentineledr-m4382a-%d-%d", os.Getpid(), time.Now().UnixNano())
	cgroupPath := "/" + cgroupName
	cgroupDir := filepath.Join(cgroupRoot, cgroupName)
	if err := os.Mkdir(cgroupDir, 0o700); err != nil {
		t.Fatal("fixture cgroup creation failed")
	}
	t.Cleanup(func() {
		if err := os.Remove(cgroupDir); err != nil && !os.IsNotExist(err) {
			t.Errorf("fixture cgroup cleanup failed")
		}
	})

	fixture := newProcessFixture(t, "term-exit", 2*time.Second)
	if err := os.WriteFile(
		filepath.Join(cgroupDir, "cgroup.procs"),
		[]byte(strconv.Itoa(fixture.cmd.Process.Pid)),
		0o600,
	); err != nil {
		t.Fatal("fixture child cgroup assignment failed")
	}
	procFD, err := openPinnedDirectory("/proc")
	if err != nil {
		t.Fatal("fixture procfs unavailable")
	}
	actualCgroup, err := readProcessCgroup(procFD, fixture.cmd.Process.Pid)
	_ = unix.Close(procFD)
	if err != nil || actualCgroup != cgroupPath {
		t.Fatal("fixture child did not enter the exact isolated cgroup")
	}

	fixture.config.RequireDescendant = false
	fixture.config.CgroupRoot = cgroupRoot
	fixture.config.AllowedCgroups = []string{cgroupPath + "-not-the-target"}
	executor := openProcessFixtureExecutor(t, fixture)
	if result := executor.DryRun(fixture.request); result.Outcome != OutcomeStaleOrUnsafe {
		t.Fatalf("wrong-cgroup DryRun() = %#v", result)
	}
	if err := fixture.cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatal("wrong-cgroup dry run changed the fixture child")
	}
	if err := executor.Close(); err != nil {
		t.Fatal("wrong-cgroup executor close failed")
	}

	fixture.config.AllowedCgroups = []string{cgroupPath}
	executor = openProcessFixtureExecutor(t, fixture)
	if result := executor.DryRun(fixture.request); result.Outcome != OutcomeReady || result.Replayed {
		t.Fatalf("exact-cgroup DryRun() = %#v", result)
	}
	if result := executor.Execute(fixture.request); result.Outcome != OutcomeSucceeded || result.Replayed {
		t.Fatalf("exact-cgroup Execute() = %#v", result)
	}
	_, _ = fixture.cmd.Process.Wait()
	if got := signalMarkerCount(t, fixture.marker); got != 1 {
		t.Fatalf("fixture SIGTERM count = %d", got)
	}
	if err := executor.Close(); err != nil {
		t.Fatal("process executor close failed")
	}

	executor = openProcessFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.request); result.Outcome != OutcomeSucceeded || !result.Replayed {
		t.Fatalf("replayed Execute() = %#v", result)
	}
	if got := signalMarkerCount(t, fixture.marker); got != 1 {
		t.Fatalf("replay resent SIGTERM: %d", got)
	}
}
