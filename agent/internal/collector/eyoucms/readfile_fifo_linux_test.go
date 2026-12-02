//go:build linux

package eyoucms

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestReadFileLimitedFIFODoesNotBlock is the M4.422a regression guard for the
// blocking-open denial of service (EY-C). The EyouCMS upload/cache/plugin
// directories the checkers scan are attacker-writable in the very scenario this
// collector defends (a file-upload or plugin bug), so a planted named pipe
// (`mkfifo x.php`) must never stall the scan. Opening a FIFO O_RDONLY without
// O_NONBLOCK blocks forever waiting for a writer; because Run is single-goroutine
// and the open is uninterruptible, that hangs every future EyouCMS scan. The safe
// opener (eyOpenRegularFile) adds O_NONBLOCK plus an fstat regular-file gate, so the
// bounded reader returns promptly with ok=false (skip). Without the fix the read
// goroutine never returns and this test times out.
func TestReadFileLimitedFIFODoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "x.php")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo unsupported here: %v", err)
	}

	done := make(chan bool, 1)
	go func() {
		_, ok := readFileLimited(fifo, eyMaxFileRead)
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("a FIFO was read as a regular file (ok=true); the regular-file gate is missing")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("readFileLimited blocked on a FIFO — the blocking-open DoS is present")
	}
}

// TestCheckContentFIFOInUploadsDoesNotHang proves the fix end-to-end at the checker
// level: a FIFO named like a PHP script in uploads/ must not hang checkContent, and
// the location-based ey_uploads_php finding still fires (the read is enrichment
// only, so a skipped read never suppresses the critical location signal).
func TestCheckContentFIFOInUploadsDoesNotHang(t *testing.T) {
	tmp := t.TempDir()
	up := filepath.Join(tmp, "uploads")
	if err := os.MkdirAll(up, 0o755); err != nil {
		t.Fatalf("mkdir uploads: %v", err)
	}
	fifo := filepath.Join(up, "shell.php")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo unsupported here: %v", err)
	}

	done := make(chan []Finding, 1)
	go func() { done <- checkContent(Site{Root: tmp}) }()
	select {
	case findings := <-done:
		var found bool
		for _, f := range findings {
			if f.ID == "ey_uploads_php" && f.Target == fifo {
				found = true
			}
		}
		if !found {
			t.Fatalf("ey_uploads_php not emitted for FIFO %s; findings=%v", fifo, findings)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("checkContent hung on a FIFO in uploads — the blocking-open DoS is present")
	}
}
