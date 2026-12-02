package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadPrivateRejectsSymlink(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "private")
	body := privateSchema + " " + base64.RawStdEncoding.EncodeToString(privateKey) + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(readPrivate(path)) != ed25519.PrivateKeySize {
		t.Fatal("valid private key rejected")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err == nil && readPrivate(link) != nil {
		t.Fatal("symlink key accepted")
	}
}

// minimalFullConfig is a small document the Agent parser accepts; the rest
// of the configuration comes from defaults.
const minimalFullConfig = "agent:\n  log:\n    level: info\n"

// paddedFullConfig returns a valid configuration of exactly size bytes,
// padded with YAML comment lines so only its length differs.
func paddedFullConfig(t *testing.T, size int) []byte {
	t.Helper()
	body := []byte(minimalFullConfig)
	for len(body) < size {
		switch remaining := size - len(body); {
		case remaining >= 80:
			body = append(body, "#"+strings.Repeat("p", 78)+"\n"...)
		case remaining == 1:
			body = append(body, '\n')
		default:
			body = append(body, "#"+strings.Repeat("p", remaining-2)+"\n"...)
		}
	}
	if len(body) != size {
		t.Fatalf("padded config is %d bytes, want %d", len(body), size)
	}
	return body
}

// TestLoadFullConfigRefusesUnsafeInputs pins the export input boundary. It
// subsumes M4.479a's symlink guard (regular accepted, directory and symlink
// refused) and adds the M4.485a size bound: export used to hand the path to
// coreconfig.Load, whose os.ReadFile reads any size.
func TestLoadFullConfigRefusesUnsafeInputs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	if err := os.WriteFile(path, []byte(minimalFullConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := loadFullConfig(path); err != nil || cfg == nil || cfg.Agent.Log.Level != "info" {
		t.Fatalf("valid config rejected: cfg=%v err=%v", cfg, err)
	}

	atLimit := filepath.Join(dir, "at-limit.yaml")
	if err := os.WriteFile(atLimit, paddedFullConfig(t, maxFullConfigBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFullConfig(atLimit); err != nil {
		t.Fatalf("config of exactly %d bytes rejected: %v", maxFullConfigBytes, err)
	}
	overLimit := filepath.Join(dir, "over-limit.yaml")
	if err := os.WriteFile(overLimit, paddedFullConfig(t, maxFullConfigBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFullConfig(overLimit); err == nil {
		t.Fatalf("valid config of %d bytes accepted past the %d-byte export bound", maxFullConfigBytes+1, maxFullConfigBytes)
	}

	empty := filepath.Join(dir, "empty.yaml")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFullConfig(empty); err == nil {
		t.Fatal("empty config accepted")
	}
	subdir := filepath.Join(dir, "adir")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFullConfig(subdir); err == nil {
		t.Fatal("directory accepted as config input")
	}
	invalid := filepath.Join(dir, "invalid.yaml")
	if err := os.WriteFile(invalid, []byte("collectors:\n  fim:\n    enabled: true\n    paths: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFullConfig(invalid); err == nil {
		t.Fatal("config failing Agent validation accepted")
	}
	// Symlink refusal needs symlink privilege, unavailable to an
	// unprivileged Windows test process (runs on Linux CI).
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}
	if _, err := loadFullConfig(link); err == nil {
		t.Fatal("symlinked config accepted")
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
	path := filepath.Join(dir, "managed.yaml")
	body := []byte("schema: x\n")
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
	path := filepath.Join(dir, "config-signing.key")
	foreign := []byte("foreign\n")
	withCommitHook(t, func(string) error {
		return os.WriteFile(path, foreign, 0o600)
	})
	if err := writeExclusive(path, []byte("ours\n"), 0o600); err == nil {
		t.Fatal("writeExclusive replaced a target created during the write")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, foreign) {
		t.Fatalf("racing target content = %q, %v; want it untouched", got, err)
	}
	onlyEntry(t, dir, "config-signing.key")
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
