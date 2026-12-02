//go:build windows

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

// TestReadPrivateIgnoresSynthesizedModeOnWindows pins that the Linux-only
// private key mode policy is never applied on Windows, where Go synthesizes
// Perm() (0666/0444) from the read-only attribute and every key would fail.
func TestReadPrivateIgnoresSynthesizedModeOnWindows(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := privateSchema + " " + base64.RawStdEncoding.EncodeToString(privateKey) + "\n"
	for _, mode := range []os.FileMode{0o644, 0o444} {
		path := filepath.Join(t.TempDir(), "private")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if len(readPrivate(path)) != ed25519.PrivateKeySize {
			t.Fatalf("private key with synthesized mode %v rejected on Windows", mode)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
