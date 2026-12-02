//go:build linux

package tailer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// runWithWatchdog runs fn and fails the test if it does not return within d.
// It turns a blocking open(2) on a writer-less FIFO into a test failure instead
// of an indefinite hang.
func runWithWatchdog(t *testing.T, d time.Duration, name string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		fn()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s blocked longer than %s (a plain blocking open on a writer-less FIFO would hang here)", name, d)
	}
}

func mkfifo(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("mkfifo %s: %v", path, err)
	}
	return path
}

// A writer-less FIFO planted at the log path must be rejected promptly, never
// block. This is the helper-level guard behind the whole-collector protection.
func TestOpenRegularFileRejectsFIFOWithoutBlocking(t *testing.T) {
	fifo := mkfifo(t, t.TempDir(), "access.log")
	runWithWatchdog(t, 5*time.Second, "openRegularFile(FIFO)", func() {
		f, err := openRegularFile(fifo)
		if err == nil {
			_ = f.Close()
			t.Errorf("openRegularFile(FIFO) succeeded, want a non-regular-file rejection")
		}
	})
}

// A log path that is a symlink to a real file is still followed (no O_NOFOLLOW):
// rotation tooling legitimately points the live log name at a dated file.
func TestOpenRegularFileFollowsSymlinkToRegular(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.log")
	if err := os.WriteFile(real, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "access.log")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	f, err := openRegularFile(link)
	if err != nil {
		t.Fatalf("openRegularFile(symlink->regular) error = %v, want nil", err)
	}
	_ = f.Close()
}

// A directory at the log path is rejected, not opened as a stream.
func TestOpenRegularFileRejectsDirectory(t *testing.T) {
	f, err := openRegularFile(t.TempDir())
	if err == nil {
		_ = f.Close()
		t.Fatalf("openRegularFile(dir) succeeded, want rejection")
	}
}

// End to end: a FIFO at the tailer path must not wedge Run. ctx cancellation
// must return promptly. With the old plain os.Open, Run blocks forever inside
// the initial open() and never observes ctx.Done — the watchdog would fire.
func TestRunOnFIFOPathDoesNotBlock(t *testing.T) {
	fifo := mkfifo(t, t.TempDir(), "access.log")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- (&Tailer{Path: fifo, Poll: testPoll, FromEnd: true}).Run(ctx, func(string) {})
	}()
	// Let the tailer spin on its ctx-interruptible retry loop, then cancel.
	time.Sleep(3 * testPoll)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context cancellation", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tailer on a FIFO path did not stop after cancellation (blocking open hang)")
	}
}
