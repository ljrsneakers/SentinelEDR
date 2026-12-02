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

func TestAgentReleaseVerifierAcceptsSignedLocalELF(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("ELF release verification test requires a supported Linux test binary")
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
	release := storage.AgentRelease{ID: "test-release", Version: "1.2.3", Architecture: runtime.GOARCH,
		SHA256: hex.EncodeToString(digest[:]), Size: int64(len(body))}
	release.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(private, agentReleaseMessage(release)))
	if err := os.WriteFile(filepath.Join(directory, release.SHA256+".bin"), body, 0o700); err != nil {
		t.Fatal(err)
	}
	verifier, err := NewAgentReleaseVerifier(directory, publicPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(context.Background(), release); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	release.Signature = base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := verifier.Verify(context.Background(), release); err == nil {
		t.Fatal("Verify() accepted an invalid signature")
	}
}

func TestAgentReleaseVerifierRejectsArtifactSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ordinary Windows test users may not create symlinks")
	}
	directory := t.TempDir()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicPath := filepath.Join(t.TempDir(), "release-signing.pub")
	if err := os.WriteFile(publicPath, []byte(agentReleaseSchema+" "+base64.RawStdEncoding.EncodeToString(public)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	verifier, err := NewAgentReleaseVerifier(directory, publicPath)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("not an ELF"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("not an ELF"))
	release := storage.AgentRelease{ID: "test-release", Version: "1.2.3", Architecture: "amd64",
		SHA256: hex.EncodeToString(digest[:]), Size: int64(len("not an ELF")),
		Signature: base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))}
	if err := os.Symlink(target, filepath.Join(directory, release.SHA256+".bin")); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(context.Background(), release); err == nil {
		t.Fatal("Verify() accepted a symlink artifact")
	}
}
