//go:build linux

package process

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestProcReadRejectsSymlinkAndFIFO(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("PROC_READ_SECRET"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "stat")
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if data, state := procReadBounded(path, 1024); state != procReadUnsafe || data != nil {
		t.Fatalf("symlink state=%v data=%q", state, data)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if data, state := procReadBounded(path, 1024); state != procReadUnsafe || data != nil {
		t.Fatalf("FIFO state=%v data=%q", state, data)
	}
}

func TestSnapshotRejectsSymlinkPIDDirectory(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	writeProcFixture(t, outside, 99, "xmrig", "R", 1, 1000, "xmrig", "/usr/bin/xmrig")
	if err := os.Symlink(filepath.Join(outside, "99"), filepath.Join(root, "99")); err != nil {
		t.Fatal(err)
	}
	procs, complete, err := snapshotComplete(root)
	if err != nil {
		t.Fatal(err)
	}
	if complete || len(procs) != 0 {
		t.Fatalf("symlink PID directory: complete=%v procs=%v", complete, procs)
	}
}
