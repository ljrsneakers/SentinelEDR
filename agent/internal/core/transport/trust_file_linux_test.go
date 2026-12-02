//go:build linux

package transport

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadTrustFileRejectsLinksSpecialFilesAndUnsafeModes(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "outside.pem")
	if err := os.WriteFile(target, []byte("secret-trust-material"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	link := filepath.Join(dir, "linked.pem")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := readTrustFile(link, maxPrivateKeyBytes, true); !errors.Is(err, errTrustMaterial) {
		t.Fatalf("read linked trust file error = %v, want fixed rejection", err)
	}

	fifo := filepath.Join(dir, "trust.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := readTrustFile(fifo, maxCABytes, false); !errors.Is(err, errTrustMaterial) {
		t.Fatalf("read FIFO error = %v, want fixed rejection", err)
	}

	permissive := filepath.Join(dir, "agent.key")
	if err := os.WriteFile(permissive, []byte("key"), 0o644); err != nil {
		t.Fatalf("write permissive key: %v", err)
	}
	if err := os.Chmod(permissive, 0o644); err != nil {
		t.Fatalf("chmod permissive key: %v", err)
	}
	if _, err := readTrustFile(permissive, maxPrivateKeyBytes, true); !errors.Is(err, errTrustMaterial) {
		t.Fatalf("read permissive key error = %v, want fixed rejection", err)
	}
}

func TestReadTrustFileEnforcesInputByteLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized-ca.pem")
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), maxCABytes+1), 0o644); err != nil {
		t.Fatalf("write oversized CA: %v", err)
	}
	if _, err := readTrustFile(path, maxCABytes, false); !errors.Is(err, errTrustMaterial) {
		t.Fatalf("oversized read error = %v, want fixed rejection", err)
	}
}

func TestWriteTrustFileAtomicPinsParentAndNeverFollowsFinalLink(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	linkedParent := filepath.Join(base, "linked-parent")
	if err := os.Symlink(outside, linkedParent); err != nil {
		t.Fatalf("parent symlink: %v", err)
	}
	if err := writeFileAtomic(filepath.Join(linkedParent, "agent.key"), []byte("key"), 0o600); !errors.Is(err, errTrustMaterial) {
		t.Fatalf("write through linked parent error = %v, want fixed rejection", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "agent.key")); !os.IsNotExist(err) {
		t.Fatalf("outside key was created or stat failed unexpectedly: %v", err)
	}

	target := filepath.Join(outside, "target.crt")
	if err := os.WriteFile(target, []byte("outside-secret"), 0o600); err != nil {
		t.Fatalf("write outside target: %v", err)
	}
	finalLink := filepath.Join(base, "agent.crt")
	if err := os.Symlink(target, finalLink); err != nil {
		t.Fatalf("final symlink: %v", err)
	}
	if err := writeFileAtomic(finalLink, []byte("new-cert"), 0o644); err != nil {
		t.Fatalf("replace final symlink: %v", err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "outside-secret" {
		t.Fatalf("outside target = %q,%v, want untouched", got, err)
	}
	info, err := os.Lstat(finalLink)
	if err != nil {
		t.Fatalf("lstat replacement: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("replacement mode = %v, want regular file", info.Mode())
	}
}
