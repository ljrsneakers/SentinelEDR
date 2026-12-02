//go:build linux

package buffer

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOpenRejectsFinalSymlinkWithoutTouchingTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	link := filepath.Join(dir, "buffer.db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := Open(Options{Path: link}); !errors.Is(err, errBufferOpen) {
		t.Fatalf("Open symlink error = %v, want fixed open failure", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat target: %v", err)
	}
	if info.Size() != 0 {
		t.Fatalf("symlink target size = %d, want untouched empty file", info.Size())
	}
}

func TestOpenRejectsIntermediateSymlinkWithoutCreatingOutside(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(base, "linked-parent")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := Open(Options{Path: filepath.Join(link, "buffer.db")}); !errors.Is(err, errBufferOpen) {
		t.Fatalf("Open linked parent error = %v, want fixed open failure", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "buffer.db")); !os.IsNotExist(err) {
		t.Fatalf("outside buffer was created or stat failed unexpectedly: %v", err)
	}
}

func TestOpenRejectsNonRegularAndPermissiveFiles(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "buffer.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := Open(Options{Path: fifo}); !errors.Is(err, errBufferOpen) {
		t.Fatalf("Open FIFO error = %v, want fixed open failure", err)
	}

	permissive := filepath.Join(dir, "permissive.db")
	if err := os.WriteFile(permissive, nil, 0o660); err != nil {
		t.Fatalf("write permissive fixture: %v", err)
	}
	if err := os.Chmod(permissive, 0o660); err != nil {
		t.Fatalf("chmod permissive fixture: %v", err)
	}
	if _, err := Open(Options{Path: permissive}); !errors.Is(err, errBufferOpen) {
		t.Fatalf("Open permissive file error = %v, want fixed open failure", err)
	}
}

func TestOpenCreatesMissingParentsThroughAnchoredDescriptors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "one", "two", "buffer.db")
	b, err := Open(Options{Path: path})
	if err != nil {
		t.Fatalf("Open nested path: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("Close nested path: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat nested buffer: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("nested buffer mode = %v, want regular 0600", info.Mode())
	}
}
