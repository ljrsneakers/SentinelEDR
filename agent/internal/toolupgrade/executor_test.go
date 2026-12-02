package toolupgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type executorFetcher struct {
	body  []byte
	calls int
	err   error
}

func (f *executorFetcher) FetchMaintenanceRelease(_ context.Context, _ string, _ int64,
	consume func(io.Reader) error) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	return consume(bytes.NewReader(f.body))
}

type executorChecker struct {
	calls int
	err   error
	panic bool
	path  string
}

func (c *executorChecker) Check(_ context.Context, path string) error {
	c.calls++
	c.path = path
	if c.panic {
		panic("sensitive health failure")
	}
	return c.err
}

func TestExecutorStagesActivatesChecksAndCommits(t *testing.T) {
	manager, release, candidate := executorFixture(t)
	fetcher := &executorFetcher{body: candidate}
	checker := &executorChecker{}
	executor := &Executor{Manager: manager, Fetcher: fetcher, Checker: checker}
	command := Command{JobID: testJobOne, Release: release}

	if ack := executor.Run(context.Background(), command); ack.Status != StatusStaged || fetcher.calls != 1 {
		t.Fatalf("stage ack=%+v fetches=%d", ack, fetcher.calls)
	}
	if ack := executor.Run(context.Background(), command); ack.Status != StatusActivated || checker.calls != 0 {
		t.Fatalf("activate ack=%+v checks=%d", ack, checker.calls)
	}
	if ack := executor.Run(context.Background(), command); ack.Status != StatusSucceeded || checker.calls != 1 {
		t.Fatalf("commit ack=%+v checks=%d", ack, checker.calls)
	}
	if checker.path != manager.ToolPath {
		t.Fatalf("health path=%q", checker.path)
	}
	if ack := executor.Run(context.Background(), command); ack.Status != StatusSucceeded || fetcher.calls != 1 || checker.calls != 1 {
		t.Fatalf("replay ack=%+v fetches=%d checks=%d", ack, fetcher.calls, checker.calls)
	}
	previous := filepath.Join(manager.Root, previousFile)
	if err := os.WriteFile(previous, []byte("stale-known-good-copy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if ack := executor.Run(context.Background(), command); ack.Status != StatusSucceeded {
		t.Fatalf("cleanup replay ack=%+v", ack)
	}
	if _, err := os.Lstat(previous); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cleanup replay retained previous: %v", err)
	}
}

func TestExecutorHealthFailureRollsBackWithoutLeakingError(t *testing.T) {
	for _, panicHealth := range []bool{false, true} {
		manager, release, candidate := executorFixture(t)
		fetcher := &executorFetcher{body: candidate}
		checker := &executorChecker{err: errors.New("sensitive health response"), panic: panicHealth}
		executor := &Executor{Manager: manager, Fetcher: fetcher, Checker: checker}
		command := Command{JobID: testJobOne, Release: release}
		if ack := executor.Run(context.Background(), command); ack.Status != StatusStaged {
			t.Fatalf("stage ack=%+v", ack)
		}
		if ack := executor.Run(context.Background(), command); ack.Status != StatusActivated {
			t.Fatalf("activate ack=%+v", ack)
		}
		if ack := executor.Run(context.Background(), command); ack.Status != StatusRolledBack {
			t.Fatalf("rollback ack=%+v", ack)
		}
	}
}

func TestExecutorRollbackFailureIsExecutionUnknown(t *testing.T) {
	manager, release, candidate := executorFixture(t)
	fetcher := &executorFetcher{body: candidate}
	checker := &executorChecker{err: errors.New("health failed")}
	executor := &Executor{Manager: manager, Fetcher: fetcher, Checker: checker}
	command := Command{JobID: testJobOne, Release: release}
	if ack := executor.Run(context.Background(), command); ack.Status != StatusStaged {
		t.Fatalf("stage ack=%+v", ack)
	}
	if ack := executor.Run(context.Background(), command); ack.Status != StatusActivated {
		t.Fatalf("activate ack=%+v", ack)
	}
	if err := os.Remove(filepath.Join(manager.Root, previousFile)); err != nil {
		t.Fatal(err)
	}
	if ack := executor.Run(context.Background(), command); ack.Status != StatusExecutionUnknown {
		t.Fatalf("unknown ack=%+v", ack)
	}
}

func TestExecutorWithRealMaintenanceCLI(t *testing.T) {
	candidatePath := os.Getenv("SENTINELEDR_TEST_MAINTENANCE_CLI")
	if candidatePath == "" {
		t.Skip("real maintenance CLI artifact not supplied")
	}
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("real maintenance CLI integration requires supported Linux")
	}
	candidate, err := os.ReadFile(candidatePath)
	if err != nil {
		t.Fatal(err)
	}
	executableRoot := os.Getenv("SENTINELEDR_TEST_EXECUTABLE_ROOT")
	if executableRoot == "" {
		executableRoot = t.TempDir()
	} else {
		executableRoot, err = os.MkdirTemp(executableRoot, "maintenance-exec-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(executableRoot) })
	}
	root := filepath.Join(executableRoot, "tool-update")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	toolDirectory := filepath.Join(executableRoot, "bin")
	if err := os.Mkdir(toolDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	toolPath := filepath.Join(toolDirectory, "security-agent-quarantinekeyctl")
	oldBody, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toolPath, oldBody, 0o700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKeyPath := filepath.Join(t.TempDir(), "release-signing.pub")
	if err := os.WriteFile(publicKeyPath,
		[]byte(PublicKeySchemaV1+" "+base64.RawStdEncoding.EncodeToString(public)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	release := signedTestRelease(t, private, "maintenance-real-cli", "m4.404a", candidate)
	executor := &Executor{Manager: Manager{Root: root, ToolPath: toolPath,
		PublicKeyPath: publicKeyPath, Architecture: runtime.GOARCH, Version: "m4.403a"},
		Fetcher: &executorFetcher{body: candidate}, Checker: CLIHealthChecker{}}
	command := Command{JobID: testJobOne, Release: release}
	for index, expected := range []string{StatusStaged, StatusActivated, StatusSucceeded} {
		if ack := executor.Run(context.Background(), command); ack.Status != expected {
			t.Fatalf("phase %d ack=%+v, want %s", index+1, ack, expected)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, previousFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("committed real CLI retained previous: %v", err)
	}
}

func executorFixture(t *testing.T) (Manager, Release, []byte) {
	t.Helper()
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("ELF maintenance executor test")
	}
	root := filepath.Join(t.TempDir(), "tool-update")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	toolPath := filepath.Join(t.TempDir(), "security-agent-quarantinekeyctl")
	oldBody, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toolPath, oldBody, 0o700); err != nil {
		t.Fatal(err)
	}
	candidate, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "release-signing.pub")
	if err := os.WriteFile(keyPath,
		[]byte(PublicKeySchemaV1+" "+base64.RawStdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	release := signedTestRelease(t, private, "maintenance-release", "m4.404a", candidate)
	return Manager{Root: root, ToolPath: toolPath, PublicKeyPath: keyPath,
		Architecture: runtime.GOARCH, Version: "m4.403a"}, release, candidate
}
