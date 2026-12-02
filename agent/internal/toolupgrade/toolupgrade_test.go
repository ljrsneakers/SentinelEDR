package toolupgrade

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

const (
	testJobOne = "20000000-0000-4000-8000-000000000001"
	testJobTwo = "20000000-0000-4000-8000-000000000002"
)

func TestSignedToolPrepareCommitAndExplicitRollback(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("ELF maintenance-tool transaction test")
	}
	root := filepath.Join(t.TempDir(), "tool-update")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	toolPath := filepath.Join(t.TempDir(), "security-agent-quarantinekeyctl")
	oldBody, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toolPath, oldBody, 0o700); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "release-signing.pub")
	keyText := PublicKeySchemaV1 + " " + base64.RawStdEncoding.EncodeToString(pub) + "\n"
	if err := os.WriteFile(keyPath, []byte(keyText), 0o600); err != nil {
		t.Fatal(err)
	}

	first := signedTestRelease(t, priv, "tool-release-1", "m4.403a", oldBody)
	manager := Manager{Root: root, ToolPath: toolPath, PublicKeyPath: keyPath, Version: "m4.402a"}
	if err := manager.Stage(context.Background(), testJobOne, first, bytes.NewReader(oldBody)); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(root, toolPath, keyPath); err != nil {
		t.Fatal(err)
	}
	state, ok := manager.StateFor(testJobOne)
	if !ok || state.Status != "activated" || digestFile(toolPath) != first.SHA256 {
		t.Fatalf("activated state = %+v, %v", state, ok)
	}
	if err := Commit(root, toolPath, keyPath); err != nil {
		t.Fatal(err)
	}
	if err := Commit(root, toolPath, keyPath); err != nil {
		t.Fatalf("idempotent commit failed: %v", err)
	}
	state, ok = manager.StateFor(testJobOne)
	if !ok || state.Status != "succeeded" {
		t.Fatalf("committed state = %+v, %v", state, ok)
	}

	second := signedTestRelease(t, priv, "tool-release-2", "m4.404a", oldBody)
	if err := manager.Stage(context.Background(), testJobTwo, second, bytes.NewReader(oldBody)); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(root, toolPath, keyPath); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(root, toolPath, keyPath); err != nil {
		t.Fatal(err)
	}
	state, ok = manager.StateFor(testJobTwo)
	if !ok || state.Status != "rolled_back" || digestFile(toolPath) != hexDigest(oldBody) {
		t.Fatalf("rollback state = %+v, %v", state, ok)
	}
}

func TestPrepareRecoversInterruptedSwitch(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("ELF maintenance-tool transaction test")
	}
	for _, moveCurrent := range []bool{false, true} {
		name := "before-current-move"
		if moveCurrent {
			name = "after-current-move"
		}
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "tool-update")
			if err := os.Mkdir(root, 0o700); err != nil {
				t.Fatal(err)
			}
			toolPath := filepath.Join(t.TempDir(), "security-agent-quarantinekeyctl")
			body, err := os.ReadFile("/proc/self/exe")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(toolPath, body, 0o700); err != nil {
				t.Fatal(err)
			}
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			keyPath := filepath.Join(t.TempDir(), "release-signing.pub")
			if err := os.WriteFile(keyPath, []byte(PublicKeySchemaV1+" "+base64.RawStdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			release := signedTestRelease(t, priv, "tool-release", "m4.403a", body)
			manager := Manager{Root: root, ToolPath: toolPath, PublicKeyPath: keyPath, Version: "m4.402a"}
			if err := manager.Stage(context.Background(), testJobOne, release, bytes.NewReader(body)); err != nil {
				t.Fatal(err)
			}
			state, err := readState(root)
			if err != nil {
				t.Fatal(err)
			}
			state.Status = "switching"
			if err := writeState(root, state); err != nil {
				t.Fatal(err)
			}
			if moveCurrent {
				if err := os.Rename(toolPath, filepath.Join(root, previousFile)); err != nil {
					t.Fatal(err)
				}
			}
			if err := Prepare(root, toolPath, keyPath); err != nil {
				t.Fatal(err)
			}
			recovered, ok := manager.StateFor(testJobOne)
			if !ok || recovered.Status != "rolled_back" || digestFile(toolPath) != hexDigest(body) {
				t.Fatalf("recovered state = %+v, %v", recovered, ok)
			}
		})
	}
}

func TestToolIdentityAndTamperFailClosed(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("ELF maintenance-tool transaction test")
	}
	root := filepath.Join(t.TempDir(), "tool-update")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	toolPath := filepath.Join(t.TempDir(), "security-agent-quarantinekeyctl")
	body, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toolPath, body, 0o700); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "release-signing.pub")
	if err := os.WriteFile(keyPath, []byte(PublicKeySchemaV1+" "+base64.RawStdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := Manager{Root: root, ToolPath: toolPath, PublicKeyPath: keyPath, Version: "m4.402a"}
	release := signedTestRelease(t, priv, "tool-release", "m4.403a", body)

	wrongTool := release
	wrongTool.Tool = "retentionctl"
	if err := manager.Stage(context.Background(), testJobOne, wrongTool, bytes.NewReader(body)); err == nil {
		t.Fatal("non-allowlisted tool accepted")
	}
	tampered := append([]byte(nil), body...)
	tampered[len(tampered)/2] ^= 1
	if err := manager.Stage(context.Background(), testJobOne, release, bytes.NewReader(tampered)); err == nil {
		t.Fatal("tampered maintenance tool accepted")
	}
	if _, err := os.Stat(filepath.Join(root, stateFile)); !os.IsNotExist(err) {
		t.Fatalf("state exists after rejection: %v", err)
	}
}

func signedTestRelease(t *testing.T, private ed25519.PrivateKey, id, version string, body []byte) Release {
	t.Helper()
	sum := sha256.Sum256(body)
	release := Release{ID: id, Version: version, Tool: ToolQuarantineKeyctl, Architecture: runtime.GOARCH,
		SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body))}
	message, err := SignMessage(release)
	if err != nil {
		t.Fatal(err)
	}
	release.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(private, message))
	return release
}

func hexDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
