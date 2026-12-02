//go:build linux

package fim

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestMonitoredRootRejectsFinalSymlink(t *testing.T) {
	rootPath := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.php")
	writeFile(t, outside, "outside")
	link := filepath.Join(rootPath, "shell.php")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	root, err := openMonitoredRoot(rootPath)
	if err != nil {
		t.Fatalf("open root: %v", err)
	}
	defer root.close()
	if f, err := root.open(link); err == nil {
		_ = f.Close()
		t.Fatal("final symlink unexpectedly opened")
	}
}

func TestMonitoredRootRejectsIntermediateSymlink(t *testing.T) {
	rootPath := t.TempDir()
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "shell.php"), "outside")
	link := filepath.Join(rootPath, "site")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	root, err := openMonitoredRoot(rootPath)
	if err != nil {
		t.Fatalf("open root: %v", err)
	}
	defer root.close()
	if f, err := root.open(filepath.Join(link, "shell.php")); err == nil {
		_ = f.Close()
		t.Fatal("intermediate symlink unexpectedly opened")
	}
}

func TestMonitoredRootFIFOOpenDoesNotBlock(t *testing.T) {
	rootPath := t.TempDir()
	fifo := filepath.Join(rootPath, "shell.php")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	root, err := openMonitoredRoot(rootPath)
	if err != nil {
		t.Fatalf("open root: %v", err)
	}
	defer root.close()

	done := make(chan error, 1)
	go func() {
		f, openErr := root.open(fifo)
		if f != nil {
			_ = f.Close()
		}
		done <- openErr
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO unexpectedly opened as a regular file")
		}
	case <-time.After(time.Second):
		t.Fatal("FIFO open blocked")
	}
}

func TestMonitoredRootDetectsPathReplacement(t *testing.T) {
	parent := t.TempDir()
	rootPath := filepath.Join(parent, "site")
	if err := os.Mkdir(rootPath, 0o755); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	root, err := openMonitoredRoot(rootPath)
	if err != nil {
		t.Fatalf("open root: %v", err)
	}
	defer root.close()

	if err := os.Rename(rootPath, filepath.Join(parent, "site-old")); err != nil {
		t.Fatalf("rename root: %v", err)
	}
	if err := os.Mkdir(rootPath, 0o755); err != nil {
		t.Fatalf("replace root: %v", err)
	}
	if root.unchanged() {
		t.Fatal("root path replacement was not detected")
	}
}
