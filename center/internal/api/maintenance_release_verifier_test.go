package api

import (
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

	"github.com/sentineledr/center/internal/storage"
)

func TestMaintenanceReleaseVerifierAcceptsOnlySignedFixedToolELF(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("ELF maintenance release verification requires supported Linux")
	}
	directory := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicPath := filepath.Join(t.TempDir(), "release-signing.pub")
	publicBody := agentReleaseSchema + " " + base64.RawStdEncoding.EncodeToString(public) + "\n"
	if err := os.WriteFile(publicPath, []byte(publicBody), 0o600); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	release := storage.MaintenanceRelease{ID: "maintenance-test", Version: "m4.404a",
		Tool: storage.MaintenanceToolQuarantineKeyctl, Architecture: runtime.GOARCH,
		SHA256: hex.EncodeToString(digest[:]), Size: int64(len(body))}
	release.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(private, maintenanceReleaseMessage(release)))
	if err := os.WriteFile(filepath.Join(directory, release.SHA256+".bin"), body, 0o700); err != nil {
		t.Fatal(err)
	}
	verifier, err := NewMaintenanceReleaseVerifier(directory, publicPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(context.Background(), release); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	wrongTool := release
	wrongTool.Tool = "retentionctl"
	if err := verifier.Verify(context.Background(), wrongTool); err == nil {
		t.Fatal("Verify() accepted a caller-selected tool")
	}
	wrongSignature := release
	wrongSignature.Signature = base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := verifier.Verify(context.Background(), wrongSignature); err == nil {
		t.Fatal("Verify() accepted an invalid signature")
	}
}
