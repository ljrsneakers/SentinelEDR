package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/center/internal/storage"
)

func TestAgentConfigVerifierAcceptsOnlyFixedSignedDigestArtifact(t *testing.T) {
	directory := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicPath := filepath.Join(t.TempDir(), "config-signing.pub")
	if err := os.WriteFile(publicPath, []byte(agentConfigSchema+" "+base64.RawStdEncoding.EncodeToString(public)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := []byte("schema: sentineledr-agent-managed-config-v1\nrevision: 7\n")
	digest := sha256.Sum256(body)
	bundle := storage.AgentConfigBundle{ID: "prod-r7", Revision: 7,
		SHA256: hex.EncodeToString(digest[:]), Size: int64(len(body))}
	bundle.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(private, agentConfigMessage(bundle)))
	if err := os.WriteFile(filepath.Join(directory, bundle.SHA256+".yaml"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	verifier, err := NewAgentConfigVerifier(directory, publicPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(t.Context(), bundle); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	tampered := bundle
	tampered.Revision++
	if err := verifier.Verify(t.Context(), tampered); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	if err := os.WriteFile(filepath.Join(directory, bundle.SHA256+".yaml"), append(body, 'x'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(t.Context(), bundle); err == nil {
		t.Fatal("tampered artifact accepted")
	}
}
