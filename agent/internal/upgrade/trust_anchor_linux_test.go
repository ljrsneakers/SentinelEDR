//go:build linux

package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// runWithWatchdog fails the test instead of hanging when fn blocks, which is
// what a plain blocking open of a writer-less FIFO does.
func runWithWatchdog(t *testing.T, name string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		fn()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked on a writer-less FIFO (missing O_NONBLOCK guard)", name)
	}
}

// allocatedDuring reports the heap bytes allocated while fn runs. The upgrade
// tests do not run in parallel, so the delta is attributable to fn.
func allocatedDuring(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func releaseKeyText(t *testing.T) (ed25519.PublicKey, []byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, []byte(SchemaV1 + " " + base64.RawStdEncoding.EncodeToString(pub) + "\n")
}

// writeKeyFile writes content and then applies mode explicitly so the result
// does not depend on the process umask.
func writeKeyFile(t *testing.T, path string, content []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// TestReadPublicKeyAcceptsInstallerLayout pins compatibility with
// deploy/agent-installer/install.sh, which runs as root and installs the key
// with `install -m 0644` (root:root, 0644, one link). Stricter private modes
// remain valid.
func TestReadPublicKeyAcceptsInstallerLayout(t *testing.T) {
	trustTestKeyOwner(t)
	want, text := releaseKeyText(t)
	for _, mode := range []os.FileMode{0o644, 0o600, 0o444, 0o400} {
		path := filepath.Join(t.TempDir(), "release-signing.pub")
		writeKeyFile(t, path, text, mode)
		got, err := readPublicKey(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("mode %#o: key=%x err=%v", mode, got, err)
		}
	}
}

// TestReadPublicKeyRequiresRootOwnerByDefault proves the production owner is
// root: a key owned by any other uid is rejected even when its mode is safe.
func TestReadPublicKeyRequiresRootOwnerByDefault(t *testing.T) {
	if trustedKeyOwnerUID != 0 {
		t.Fatalf("production trust-anchor owner = %d, want 0", trustedKeyOwnerUID)
	}
	_, text := releaseKeyText(t)
	path := filepath.Join(t.TempDir(), "release-signing.pub")
	writeKeyFile(t, path, text, 0o644)
	if os.Geteuid() == 0 {
		if err := os.Chown(path, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := readPublicKey(path); err == nil {
		t.Fatal("trust anchor owned by a non-root uid was accepted")
	}
}

func TestReadPublicKeyRejectsGroupOrOtherWritable(t *testing.T) {
	trustTestKeyOwner(t)
	_, text := releaseKeyText(t)
	for _, mode := range []os.FileMode{0o664, 0o646, 0o666, 0o620, 0o602} {
		path := filepath.Join(t.TempDir(), "release-signing.pub")
		writeKeyFile(t, path, text, mode)
		if _, err := readPublicKey(path); err == nil {
			t.Fatalf("mode %#o: writable trust anchor was accepted", mode)
		}
	}
}

func TestReadPublicKeyRejectsHardLink(t *testing.T) {
	trustTestKeyOwner(t)
	_, text := releaseKeyText(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "release-signing.pub")
	writeKeyFile(t, path, text, 0o644)
	if err := os.Link(path, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicKey(path); err == nil {
		t.Fatal("hard-linked trust anchor was accepted")
	}
}

// TestReadPublicKeyRejectsSymlinkInAnyComponent covers both the final entry
// and an intermediate directory, so a swapped component can never redirect
// the read to a key the caller did not intend.
func TestReadPublicKeyRejectsSymlinkInAnyComponent(t *testing.T) {
	trustTestKeyOwner(t)
	_, text := releaseKeyText(t)
	base := t.TempDir()
	realDir := filepath.Join(base, "certs-real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(realDir, "release-signing.pub")
	writeKeyFile(t, target, text, 0o644)
	if _, err := readPublicKey(target); err != nil {
		t.Fatalf("control key rejected: %v", err)
	}
	finalLink := filepath.Join(base, "final.pub")
	if err := os.Symlink(target, finalLink); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicKey(finalLink); err == nil {
		t.Fatal("symlinked trust anchor was accepted")
	}
	dirLink := filepath.Join(base, "certs")
	if err := os.Symlink(realDir, dirLink); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicKey(filepath.Join(dirLink, "release-signing.pub")); err == nil {
		t.Fatal("trust anchor behind a symlinked directory was accepted")
	}
}

func TestReadPublicKeyRejectsNonRegularWithoutBlocking(t *testing.T) {
	trustTestKeyOwner(t)
	dir := t.TempDir()
	fifo := filepath.Join(dir, "release-signing.pub")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	runWithWatchdog(t, "readPublicKey", func() {
		if _, err := readPublicKey(fifo); err == nil {
			t.Error("FIFO trust anchor was accepted")
		}
	})
	if _, err := readPublicKey(dir); err == nil {
		t.Fatal("directory trust anchor was accepted")
	}
}

// TestReadPublicKeyEnforcesSizeBoundWithoutBufferingOversize pins the exact
// 256-byte boundary and proves an oversized file is rejected from its fstat
// size instead of being read into memory first.
func TestReadPublicKeyEnforcesSizeBoundWithoutBufferingOversize(t *testing.T) {
	trustTestKeyOwner(t)
	want, text := releaseKeyText(t)
	padded := append(bytes.Clone(text), bytes.Repeat([]byte{' '}, maxPublicKeyBytes-len(text))...)
	path := filepath.Join(t.TempDir(), "release-signing.pub")
	writeKeyFile(t, path, padded, 0o644)
	if got, err := readPublicKey(path); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%d-byte key: key=%x err=%v", len(padded), got, err)
	}
	writeKeyFile(t, path, append(padded, ' '), 0o644)
	if _, err := readPublicKey(path); err == nil {
		t.Fatalf("%d-byte key was accepted", len(padded)+1)
	}

	huge := filepath.Join(t.TempDir(), "release-signing.pub")
	writeKeyFile(t, huge, text, 0o644)
	if err := os.Truncate(huge, 64<<20); err != nil {
		t.Fatal(err)
	}
	var err error
	allocated := allocatedDuring(func() { _, err = readPublicKey(huge) })
	if err == nil {
		t.Fatal("64 MiB trust anchor was accepted")
	}
	if allocated > 1<<20 {
		t.Fatalf("rejecting a 64 MiB trust anchor allocated %d bytes", allocated)
	}
}
