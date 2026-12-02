//go:build linux

package vuln

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestDirectoryRejectsFIFOManifestWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "manifest.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := NewDirectory(dir)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO manifest unexpectedly accepted")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("FIFO manifest blocked feed loading")
	}
}
