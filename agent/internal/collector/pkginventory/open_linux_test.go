//go:build linux

package pkginventory

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestReadBoundedRejectsFIFOWithoutBlocking proves the collector never wedges on
// a special file planted at an inventory path. Without the O_NONBLOCK +
// regular-file guard, the blocking open of a writer-less FIFO hangs forever and
// Run (which calls scan synchronously) can never make progress or shut down. The
// watchdog turns that hang into a fast, deterministic test failure.
func TestReadBoundedRejectsFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "os-release")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readBounded(fifo, maxOSReleaseBytes)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error opening a FIFO as os-release, got nil")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readBounded blocked on a writer-less FIFO (missing O_NONBLOCK regular-file guard)")
	}
}

// TestReadBoundedFollowsSymlinkToRegularFile guards the systemd case: os-release
// is commonly a symlink to /usr/lib/os-release, so the hardened open must still
// follow symlinks to a regular target. A naive O_NOFOLLOW "fix" would break
// every systemd host and is caught here.
func TestReadBoundedFollowsSymlinkToRegularFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real-os-release")
	if err := os.WriteFile(target, []byte("ID=debian\nVERSION_ID=\"12\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "os-release")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	b, err := readBounded(link, maxOSReleaseBytes)
	if err != nil {
		t.Fatalf("expected symlinked regular file to read, got %v", err)
	}
	if !strings.Contains(string(b), "ID=debian") {
		t.Fatalf("unexpected content: %q", b)
	}
}

// TestReadBoundedRejectsDirectory confirms the post-open fstat rejects a
// non-regular target that opens without blocking.
func TestReadBoundedRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	if _, err := readBounded(dir, maxOSReleaseBytes); err == nil {
		t.Fatal("expected an error opening a directory, got nil")
	}
}
