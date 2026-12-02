//go:build linux

package vulnscan

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestRootedReadRejectsSymlinkAndFIFO(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("PermitRootLogin yes\nROOTED_READ_SECRET"), 0600); err != nil {
		t.Fatal(err)
	}
	sshDir := filepath.Join(root, "etc", "ssh")
	if err := os.MkdirAll(sshDir, 0755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(sshDir, "sshd_config")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if raw, state := vsReadRootedFile(root, link); state != vsOpenUnsafe || raw != nil {
		t.Fatalf("symlink read state=%v bytes=%q", state, raw)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(link, 0600); err != nil {
		t.Fatal(err)
	}
	if raw, state := vsReadRootedFile(root, link); state != vsOpenUnsafe || raw != nil {
		t.Fatalf("FIFO read state=%v bytes=%q", state, raw)
	}
}

func TestSSHDIncludeThroughSymlinkIsIncomplete(t *testing.T) {
	root := t.TempDir()
	sshDir := filepath.Join(root, "etc", "ssh")
	if err := os.MkdirAll(sshDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "sshd_config"), []byte("Include /etc/ssh/drop/*.conf\n"), 0600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "evil.conf"), []byte("PermitRootLogin yes\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sshDir, "drop")); err != nil {
		t.Fatal(err)
	}
	findings, complete := checkSSHDComplete(root)
	if complete || len(findings) != 0 {
		t.Fatalf("symlink include: complete=%v findings=%v", complete, findings)
	}
}

func TestSSHDIncludeThroughEmptySymlinkIsIncomplete(t *testing.T) {
	root := t.TempDir()
	sshDir := filepath.Join(root, "etc", "ssh")
	if err := os.MkdirAll(sshDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "sshd_config"), []byte("Include /etc/ssh/drop/*.conf\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(sshDir, "drop")); err != nil {
		t.Fatal(err)
	}
	findings, complete := checkSSHDComplete(root)
	if complete || len(findings) != 0 {
		t.Fatalf("empty symlink include: complete=%v findings=%v", complete, findings)
	}
}
