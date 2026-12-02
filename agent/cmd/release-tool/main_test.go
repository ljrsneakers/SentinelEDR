package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadPrivateRejectsSymlinkAndParsesKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "private")
	value := privateSchema + " " + base64.RawStdEncoding.EncodeToString(priv) + "\n"
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readPrivate(path); len(got) != ed25519.PrivateKeySize {
		t.Fatal("valid private key rejected")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err == nil && readPrivate(link) != nil {
		t.Fatal("symlink private key accepted")
	}
}

// TestReadPrivateBoundsKeyFile pins the bounded key read: a file past the key
// size bound is refused even when it starts with a valid key line, and empty
// or directory inputs are refused.
func TestReadPrivateBoundsKeyFile(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	line := privateSchema + " " + base64.RawStdEncoding.EncodeToString(priv) + "\n"
	padded := filepath.Join(dir, "padded")
	body := append([]byte(line), bytes.Repeat([]byte(" "), maxPrivateKeyBytes+1-len(line))...)
	if err := os.WriteFile(padded, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if readPrivate(padded) != nil {
		t.Fatalf("%d-byte key file accepted past the %d-byte bound", len(body), maxPrivateKeyBytes)
	}
	if err := os.WriteFile(padded, body[:maxPrivateKeyBytes], 0o600); err != nil {
		t.Fatal(err)
	}
	if readPrivate(padded) == nil {
		t.Fatalf("key file of exactly %d bytes rejected", maxPrivateKeyBytes)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if readPrivate(empty) != nil || readPrivate(dir) != nil {
		t.Fatal("empty file or directory accepted as a key")
	}
}

func onlyEntry(t *testing.T, dir, want string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if (want == "" && len(names) == 0) || (len(names) == 1 && names[0] == want) {
		return
	}
	t.Fatalf("directory entries = %q, want only %q (no temporary leftovers)", names, want)
}

func withCommitHook(t *testing.T, hook func(string) error) {
	t.Helper()
	previous := beforeOutputCommit
	beforeOutputCommit = hook
	t.Cleanup(func() { beforeOutputCommit = previous })
}

func TestWriteExclusiveCommitsCompleteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")
	body := []byte("{\"id\":\"x\"}\n")
	if err := writeExclusive(path, body, 0o644); err != nil {
		t.Fatalf("writeExclusive: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("committed body = %q, %v", got, err)
	}
	onlyEntry(t, dir, "manifest.json")
}

// TestWriteExclusiveNeverExposesPartialTarget pins the atomic-publish fix:
// until the commit the final name must not exist while the full body sits in
// a sibling temporary file, and a failure at that point must leave neither.
// The old direct O_EXCL write created the final name before writing.
func TestWriteExclusiveNeverExposesPartialTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "release-signing.key")
	body := []byte("key material\n")
	called := false
	withCommitHook(t, func(tempPath string) error {
		called = true
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("final name exists before commit: %v", err)
		}
		if filepath.Dir(tempPath) != dir {
			t.Errorf("temporary file %q is not a sibling of the target", tempPath)
		}
		if got, err := os.ReadFile(tempPath); err != nil || !bytes.Equal(got, body) {
			t.Errorf("temporary file holds %q, %v; want the complete body", got, err)
		}
		return errors.New("injected failure before commit")
	})
	if err := writeExclusive(path, body, 0o600); err == nil {
		t.Fatal("writeExclusive succeeded despite a failure before commit")
	}
	if !called {
		t.Fatal("output was published without a separate commit step")
	}
	onlyEntry(t, dir, "")
}

// TestWriteExclusiveNeverReplacesRacingTarget pins the no-replace commit: a
// file that appears under the final name after the temporary file is written
// must survive untouched, which an overwriting os.Rename would violate.
func TestWriteExclusiveNeverReplacesRacingTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")
	foreign := []byte("foreign\n")
	withCommitHook(t, func(string) error {
		return os.WriteFile(path, foreign, 0o644)
	})
	if err := writeExclusive(path, []byte("ours\n"), 0o644); err == nil {
		t.Fatal("writeExclusive replaced a target created during the write")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, foreign) {
		t.Fatalf("racing target content = %q, %v; want it untouched", got, err)
	}
	onlyEntry(t, dir, "manifest.json")
}

func TestWriteExclusiveRefusesExistingTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusive(path, []byte("new\n"), 0o644); err == nil {
		t.Fatal("existing target overwritten")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "old\n" {
		t.Fatalf("existing target content = %q, %v", got, err)
	}
	onlyEntry(t, dir, "manifest.json")
}
