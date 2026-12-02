//go:build linux

package sshkeys

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestAuthorizedKeys_RejectsEscapingHome(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside")
	if err := os.MkdirAll(filepath.Join(outside, ".ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("svc:x:40:40:svc:/../outside:/usr/sbin/nologin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, ".ssh/authorized_keys"), []byte("ssh-ed25519 "+uniqueBlob+" OUTSIDE_SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if findings := checkAuthorizedKeys(root); len(findings) != 0 {
		t.Fatalf("escaping home was scanned: %+v", findings)
	}
}

func TestAuthorizedKeys_RejectsIntermediateSymlink(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	akWrite(t, root, "etc/passwd", "svc:x:40:40:svc:/var/lib/svc:/usr/sbin/nologin\n")
	outside := filepath.Join(parent, "outside")
	if err := os.MkdirAll(filepath.Join(outside, ".ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, ".ssh/authorized_keys"), []byte("ssh-ed25519 "+uniqueBlob+" SYMLINK_SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "var/lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "var/lib/svc")); err != nil {
		t.Fatal(err)
	}
	if findings := checkAuthorizedKeys(root); len(findings) != 0 {
		t.Fatalf("intermediate symlink was followed: %+v", findings)
	}
}

func TestPAM_RejectsFIFOWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/pam.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "sshd"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan []Finding, 1)
	go func() { done <- checkPAM(root) }()
	select {
	case findings := <-done:
		if len(findings) != 0 {
			t.Fatalf("FIFO produced findings: %+v", findings)
		}
	case <-time.After(time.Second):
		t.Fatal("PAM scan blocked on a FIFO")
	}
}

func TestPAM_RejectsIntermediateSymlink(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	outside := filepath.Join(parent, "outside")
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "sshd"), []byte("auth required pam_exec.so token=PAM_OUTSIDE_SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "etc/pam.d")); err != nil {
		t.Fatal(err)
	}
	if findings := checkPAM(root); len(findings) != 0 {
		t.Fatalf("PAM directory symlink was followed: %+v", findings)
	}
}
