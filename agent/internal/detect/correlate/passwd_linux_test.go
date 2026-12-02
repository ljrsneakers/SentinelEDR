//go:build linux

package correlate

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

// TestCorrelateOpenRegularFileRejectsFIFOWithoutBlocking is the load-bearing
// proof for fix (a): a plain blocking open of a writer-less FIFO hangs forever;
// the O_NONBLOCK + fstat-regular guard must return promptly with an error.
func TestCorrelateOpenRegularFileRejectsFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "passwd")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	runWithWatchdog(t, "correlateOpenRegularFile", func() {
		f, err := correlateOpenRegularFile(fifo)
		if err == nil {
			_ = f.Close()
			t.Error("expected an error opening a FIFO, got nil")
		}
	})
}

// TestPasswdLookupFIFODoesNotWedgeConsumer exercises the full lookup path: a
// FIFO planted at the resolver's path must degrade to (0,false) promptly rather
// than block forever while holding p.mu on the pipeline's single consumer
// goroutine (which would silently stall the entire agent event pipeline).
// Falsification: change the resolver's open back to os.ReadFile and this hangs
// until the watchdog fires.
func TestPasswdLookupFIFODoesNotWedgeConsumer(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "passwd")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	p := &passwdResolver{
		path: fifo,
		stat: func(s string) (int64, error) {
			fi, err := os.Stat(s)
			if err != nil {
				return 0, err
			}
			return fi.ModTime().UnixNano(), nil
		},
		open: passwdReadFile,
	}
	runWithWatchdog(t, "passwdResolver.lookup", func() {
		if uid, ok := p.lookup("root"); ok {
			t.Errorf("a FIFO at the passwd path must not resolve any user, got uid=%d", uid)
		}
	})
}

// TestCorrelateOpenRegularFileFollowsSymlinkToRegular guards against a naive
// O_NOFOLLOW "fix": /etc/passwd is legitimately a symlink on some layouts and
// the prior os.ReadFile followed it, so the hardened open must keep doing so.
func TestCorrelateOpenRegularFileFollowsSymlinkToRegular(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real-passwd")
	if err := os.WriteFile(target, []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "passwd")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	f, err := correlateOpenRegularFile(link)
	if err != nil {
		t.Fatalf("expected symlinked regular file to open, got %v", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("expected a regular file, got info=%v err=%v", info, err)
	}
}
