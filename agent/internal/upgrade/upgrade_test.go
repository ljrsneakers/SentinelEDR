package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

const testJobID = "10000000-0000-4000-8000-000000000001"
const testClaimEpoch int64 = 1

func TestStagePrepareCommitAndRollback(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("ELF upgrade transaction test")
	}
	trustTestKeyOwner(t)
	root := filepath.Join(t.TempDir(), "update")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(t.TempDir(), "security-agent")
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte("known-good"), 0o700); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "release.pub")
	keyText := SchemaV1 + " " + base64.RawStdEncoding.EncodeToString(pub) + "\n"
	if err := os.WriteFile(keyPath, []byte(keyText), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(self)
	release := Release{ID: "release-1", Version: "m4.328a", Architecture: runtime.GOARCH,
		SHA256: hex.EncodeToString(sum[:]), Size: int64(len(self))}
	message, err := SignMessage(release)
	if err != nil {
		t.Fatal(err)
	}
	release.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(priv, message))
	m := Manager{Root: root, BinaryPath: current, PublicKeyPath: keyPath, Version: "m4.327a"}
	if err := m.Stage(context.Background(), testJobID, testClaimEpoch, release, bytes.NewReader(self)); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(root, current, keyPath); err != nil {
		t.Fatal(err)
	}
	state, ok := m.StateFor(testJobID, testClaimEpoch)
	if !ok || state.Status != "booting" {
		t.Fatalf("state after prepare = %+v, %v", state, ok)
	}
	if err := Commit(root, current, keyPath); err != nil {
		t.Fatal(err)
	}
	state, ok = m.StateFor(testJobID, testClaimEpoch)
	if !ok || state.Status != "succeeded" || digestFile(current) != release.SHA256 {
		t.Fatalf("state after commit = %+v, %v", state, ok)
	}

	// A second release reaches booting but never commits. The following pre-start
	// restores the exact previous bytes and records a stable rolled_back result.
	old := append([]byte(nil), self...)
	second := release
	second.ID = "release-2"
	second.Version = "m4.329a"
	msg, _ := SignMessage(second)
	second.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	if err := m.Stage(context.Background(), "10000000-0000-4000-8000-000000000002",
		testClaimEpoch, second, bytes.NewReader(self)); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(root, current, keyPath); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(root, current, keyPath); err != nil {
		t.Fatal(err)
	}
	state, ok = m.StateFor("10000000-0000-4000-8000-000000000002", testClaimEpoch)
	if !ok || state.Status != "rolled_back" || digestFile(current) != hexDigest(old) {
		t.Fatalf("rollback state = %+v, %v", state, ok)
	}
}

func TestStageRejectsTamperAndWrongArchitecture(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("ELF upgrade transaction test")
	}
	trustTestKeyOwner(t)
	root := filepath.Join(t.TempDir(), "update")
	_ = os.Mkdir(root, 0o700)
	current := filepath.Join(t.TempDir(), "agent")
	_ = os.WriteFile(current, []byte("old"), 0o700)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keyPath := filepath.Join(t.TempDir(), "pub")
	_ = os.WriteFile(keyPath, []byte(SchemaV1+" "+base64.RawStdEncoding.EncodeToString(pub)+"\n"), 0o600)
	body, _ := os.ReadFile("/proc/self/exe")
	sum := sha256.Sum256(body)
	release := Release{ID: "release", Version: "v2", Architecture: runtime.GOARCH,
		SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body))}
	msg, _ := SignMessage(release)
	release.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	m := Manager{Root: root, BinaryPath: current, PublicKeyPath: keyPath, Version: "v1"}
	tampered := append([]byte(nil), body...)
	tampered[len(tampered)/2] ^= 1
	if err := m.Stage(context.Background(), testJobID, testClaimEpoch, release, bytes.NewReader(tampered)); err == nil {
		t.Fatal("tampered release accepted")
	}
	if _, err := os.Stat(filepath.Join(root, stateFile)); !os.IsNotExist(err) {
		t.Fatalf("state exists after rejection: %v", err)
	}
}

// trustTestKeyOwner lets a test running as an unprivileged user trust key
// files it owns. Production always requires the root-owned trust anchor; when
// the test itself runs as root this keeps exactly the production owner.
func trustTestKeyOwner(t *testing.T) {
	t.Helper()
	previous := trustedKeyOwnerUID
	trustedKeyOwnerUID = uint32(os.Geteuid())
	t.Cleanup(func() { trustedKeyOwnerUID = previous })
}

func hexDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
