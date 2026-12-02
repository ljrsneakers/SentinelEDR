//go:build linux

package network

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestBoundedProcReadRejectsSymlinkAndFIFO(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("PROCFS_READ_SECRET"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "table")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if data, state := netfsReadBounded(link, 1024); state != netfsReadFailed || data != nil {
		t.Fatalf("symlink state=%v data=%q", state, data)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(link, 0600); err != nil {
		t.Fatal(err)
	}
	if data, state := netfsReadBounded(link, 1024); state != netfsReadFailed || data != nil {
		t.Fatalf("FIFO state=%v data=%q", state, data)
	}
}
