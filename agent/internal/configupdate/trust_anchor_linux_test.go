//go:build linux

package configupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	coreconfig "github.com/sentineledr/agent/internal/core/config"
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

// allocatedDuring reports the heap bytes allocated while fn runs. The
// configupdate tests do not run in parallel, so the delta is attributable to fn.
func allocatedDuring(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func configKeyText(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, []byte(SchemaV1 + " " + base64.RawStdEncoding.EncodeToString(pub) + "\n")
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

// TestReadConfigPublicKeyAcceptsInstallerLayout pins compatibility with
// deploy/agent-installer/install.sh: it runs as root under umask 077, creates
// the certs directory chain with `install -d -m 0700` and installs the key with
// `install -m 0644` (root:root, 0644, one link, a single 72-byte line).
// Stricter private modes remain valid.
func TestReadConfigPublicKeyAcceptsInstallerLayout(t *testing.T) {
	trustTestKeyOwner(t)
	want, _, text := configKeyText(t)
	if len(text) != 72 {
		t.Fatalf("installer key line is %d bytes, want 72", len(text))
	}
	for _, mode := range []os.FileMode{0o644, 0o600, 0o444, 0o400} {
		certs := filepath.Join(t.TempDir(), "opt", "security-agent", "certs")
		if err := os.MkdirAll(certs, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(certs, "config-signing.pub")
		writeKeyFile(t, path, text, mode)
		got, err := readPublicKey(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("mode %#o: key=%x err=%v", mode, got, err)
		}
	}
}

// TestReadConfigPublicKeyRequiresRootOwnerByDefault proves the production
// owner is root: a key owned by any other uid is rejected even when its mode
// is safe.
func TestReadConfigPublicKeyRequiresRootOwnerByDefault(t *testing.T) {
	if trustedKeyOwnerUID != 0 {
		t.Fatalf("production trust-anchor owner = %d, want 0", trustedKeyOwnerUID)
	}
	_, _, text := configKeyText(t)
	path := filepath.Join(t.TempDir(), "config-signing.pub")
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

func TestReadConfigPublicKeyRejectsGroupOrOtherWritable(t *testing.T) {
	trustTestKeyOwner(t)
	_, _, text := configKeyText(t)
	for _, mode := range []os.FileMode{0o664, 0o646, 0o666, 0o620, 0o602} {
		path := filepath.Join(t.TempDir(), "config-signing.pub")
		writeKeyFile(t, path, text, mode)
		if _, err := readPublicKey(path); err == nil {
			t.Fatalf("mode %#o: writable trust anchor was accepted", mode)
		}
	}
}

func TestReadConfigPublicKeyRejectsHardLink(t *testing.T) {
	trustTestKeyOwner(t)
	_, _, text := configKeyText(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config-signing.pub")
	writeKeyFile(t, path, text, 0o644)
	if err := os.Link(path, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicKey(path); err == nil {
		t.Fatal("hard-linked trust anchor was accepted")
	}
}

// TestReadConfigPublicKeyRejectsSymlinkInAnyComponent covers both the final
// entry and an intermediate directory, so a swapped component can never
// redirect the read to a key the caller did not intend.
func TestReadConfigPublicKeyRejectsSymlinkInAnyComponent(t *testing.T) {
	trustTestKeyOwner(t)
	_, _, text := configKeyText(t)
	base := t.TempDir()
	realDir := filepath.Join(base, "certs-real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(realDir, "config-signing.pub")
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
	if _, err := readPublicKey(filepath.Join(dirLink, "config-signing.pub")); err == nil {
		t.Fatal("trust anchor behind a symlinked directory was accepted")
	}
}

func TestReadConfigPublicKeyRejectsNonRegularWithoutBlocking(t *testing.T) {
	trustTestKeyOwner(t)
	dir := t.TempDir()
	fifo := filepath.Join(dir, "config-signing.pub")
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
	empty := filepath.Join(t.TempDir(), "config-signing.pub")
	writeKeyFile(t, empty, nil, 0o644)
	if _, err := readPublicKey(empty); err == nil {
		t.Fatal("empty trust anchor was accepted")
	}
}

// TestReadConfigPublicKeyEnforcesSizeBoundWithoutBufferingOversize pins the
// exact 256-byte boundary and proves an oversized file is rejected from its
// fstat size instead of being read into memory first.
func TestReadConfigPublicKeyEnforcesSizeBoundWithoutBufferingOversize(t *testing.T) {
	trustTestKeyOwner(t)
	want, _, text := configKeyText(t)
	padded := append(bytes.Clone(text), bytes.Repeat([]byte{' '}, maxPublicKeyBytes-len(text))...)
	path := filepath.Join(t.TempDir(), "config-signing.pub")
	writeKeyFile(t, path, padded, 0o644)
	if got, err := readPublicKey(path); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%d-byte key: key=%x err=%v", len(padded), got, err)
	}
	writeKeyFile(t, path, append(padded, ' '), 0o644)
	if _, err := readPublicKey(path); err == nil {
		t.Fatalf("%d-byte key was accepted", len(padded)+1)
	}

	huge := filepath.Join(t.TempDir(), "config-signing.pub")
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

// TestConfigTransactionRefusesUntrustedPublicKey exercises both call sites of
// the trust anchor: Stage must not create any transaction state from a key it
// cannot trust, and a pending pre-start must not swap the configuration when
// the key was replaced after staging.
func TestConfigTransactionRefusesUntrustedPublicKey(t *testing.T) {
	trustTestKeyOwner(t)
	base := t.TempDir()
	root := filepath.Join(base, "update")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(base, "agent.yaml")
	current := coreconfig.Default()
	current.Center.EnrollToken = ""
	writeConfig(t, configPath, current)
	baseBody, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	_, private, text := configKeyText(t)
	certs := filepath.Join(base, "certs")
	if err := os.Mkdir(certs, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(certs, "config-signing.pub")
	realKey := filepath.Join(base, "real.pub")
	writeKeyFile(t, realKey, text, 0o644)
	if err := os.Symlink(realKey, keyPath); err != nil {
		t.Fatal(err)
	}
	body := managedBody(t, current, 1, 91)
	bundle := signBundle(t, private, "cfg-untrusted", 1, body)
	manager := Manager{Root: root, ConfigPath: configPath, PublicKeyPath: keyPath}
	if err := manager.Stage(context.Background(), testJobOne, testClaimEpoch, bundle, bytes.NewReader(body)); err == nil {
		t.Fatal("Stage accepted a symlinked configuration trust anchor")
	}
	if _, err := os.Lstat(filepath.Join(root, stateFile)); !os.IsNotExist(err) {
		t.Fatalf("state exists after an untrusted key: %v", err)
	}

	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	writeKeyFile(t, keyPath, text, 0o644)
	if err := manager.Stage(context.Background(), testJobOne, testClaimEpoch, bundle, bytes.NewReader(body)); err != nil {
		t.Fatalf("Stage with the installer layout: %v", err)
	}
	if err := os.Chmod(keyPath, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(root, configPath, keyPath); err == nil {
		t.Fatal("pending pre-start trusted a world-writable key")
	}
	after, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(after, baseBody) {
		t.Fatalf("configuration changed under an untrusted key: err=%v", err)
	}
	state, ok := manager.StateFor(testJobOne, testClaimEpoch)
	if !ok || state.Status != "pending" {
		t.Fatalf("state after refused pre-start = %+v,%v", state, ok)
	}
}
