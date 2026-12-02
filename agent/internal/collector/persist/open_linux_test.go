//go:build linux

package persist

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// runWithWatchdog runs fn in a goroutine and fails the test if it does not
// return within 5s, turning a blocking-open hang into a fast deterministic
// failure instead of relying on the whole-suite timeout. fn must not call
// t.Fatal (that would Goexit the wrong goroutine); use t.Error inside fn.
func runWithWatchdog(t *testing.T, name string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		fn()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked on a writer-less FIFO (missing O_NONBLOCK regular-file guard)", name)
	}
}

// mkfifoAt creates a writer-less FIFO at <dir>/<rel>, creating parent dirs.
func mkfifoAt(t *testing.T, dir, rel string) string {
	t.Helper()
	full := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(full, 0o644); err != nil {
		t.Fatalf("mkfifo %s: %v", full, err)
	}
	return full
}

// TestPersistOpenRegularFileRejectsFIFOWithoutBlocking is the load-bearing
// proof: a plain blocking open of a writer-less FIFO hangs forever and, because
// persist's Run calls scan synchronously, wedges the collector goroutine. The
// O_NONBLOCK guard must return promptly with an error instead.
func TestPersistOpenRegularFileRejectsFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "ld.so.preload")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	runWithWatchdog(t, "persistOpenRegularFile", func() {
		f, err := persistOpenRegularFile(fifo)
		if err == nil {
			_ = f.Close()
			t.Error("expected an error opening a FIFO, got nil")
		}
	})
}

// TestPersistOpenRegularFileFollowsSymlinkToRegular guards against a naive
// O_NOFOLLOW "fix": these config paths are legitimately symlinks on some
// distros and the prior code followed a symlink to a regular file, so the
// hardened open must keep doing so.
func TestPersistOpenRegularFileFollowsSymlinkToRegular(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real-passwd")
	if err := os.WriteFile(target, []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "passwd")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	f, err := persistOpenRegularFile(link)
	if err != nil {
		t.Fatalf("expected symlinked regular file to open, got %v", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("expected a regular file, got info=%v err=%v", info, err)
	}
}

// TestPersistOpenRegularFileRejectsDirectory confirms the post-open fstat
// rejects a non-regular target that opens without blocking.
func TestPersistOpenRegularFileRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	if f, err := persistOpenRegularFile(dir); err == nil {
		_ = f.Close()
		t.Fatal("expected an error opening a directory, got nil")
	}
}

// TestCheckAccountsFIFOPasswdDoesNotBlock exercises the full acctReadFile path:
// a FIFO planted at /etc/passwd (and /etc/shadow) must be skipped, not block.
func TestCheckAccountsFIFOPasswdDoesNotBlock(t *testing.T) {
	root := t.TempDir()
	mkfifoAt(t, root, "etc/passwd")
	mkfifoAt(t, root, "etc/shadow")
	runWithWatchdog(t, "checkAccounts", func() {
		_ = checkAccounts(root)
	})
}

// TestCheckPreloadFIFODoesNotBlock exercises the full preReadFile path: a FIFO
// planted at /etc/ld.so.preload (and /etc/environment) must be skipped.
func TestCheckPreloadFIFODoesNotBlock(t *testing.T) {
	root := t.TempDir()
	mkfifoAt(t, root, "etc/ld.so.preload")
	mkfifoAt(t, root, "etc/environment")
	runWithWatchdog(t, "checkPreload", func() {
		_ = checkPreload(root)
	})
}

// TestCheckStartupFIFODoesNotBlock exercises the full startScanFile path: a
// FIFO planted at a boot/login-shell init path must be skipped, not block.
func TestCheckStartupFIFODoesNotBlock(t *testing.T) {
	root := t.TempDir()
	mkfifoAt(t, root, "etc/rc.local")
	mkfifoAt(t, root, "etc/profile")
	runWithWatchdog(t, "checkStartup", func() {
		_ = checkStartup(root)
	})
}
