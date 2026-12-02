//go:build linux

package hostaction

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPrivateMasterKeyRequiresExactPrivateRegularFile(t *testing.T) {
	root, err := os.MkdirTemp("/opt", "sentineledr-key-test-")
	if err != nil {
		t.Skip("test needs a private directory beneath /opt")
	}
	defer func() { _ = os.RemoveAll(root) }()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "master.key")
	want := bytes.Repeat([]byte{0x5a}, 32)
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadPrivateMasterKey(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("LoadPrivateMasterKey valid file = (%d bytes, %v)", len(got), err)
	}
	for i := range got {
		got[i] = 0
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if key, err := LoadPrivateMasterKey(path); err == nil || key != nil {
		t.Fatal("world-readable master key accepted")
	}
	for _, mode := range []os.FileMode{0o400, 0o700} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if key, err := LoadPrivateMasterKey(path); err == nil || key != nil {
			t.Fatalf("non-exact master key mode %04o accepted", mode)
		}
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	hardlink := filepath.Join(root, "master-hardlink.key")
	if err := os.Link(path, hardlink); err != nil {
		t.Fatal(err)
	}
	if key, err := LoadPrivateMasterKey(path); err == nil || key != nil {
		t.Fatal("hard-linked master key accepted")
	}
	if err := os.Remove(hardlink); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "master-link.key")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if key, err := LoadPrivateMasterKey(link); err == nil || key != nil {
		t.Fatal("symlink master key accepted")
	}
}
