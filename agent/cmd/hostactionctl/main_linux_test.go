//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/response/hostaction"
	"golang.org/x/sys/unix"
)

const (
	cliRequestID = "33333333-3333-4333-8333-333333333333"
	cliEventID   = "44444444-4444-4444-8444-444444444444"
)

func TestRunRequiresApprovalAndPersistsReplay(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "managed")
	vault := filepath.Join(base, "vault")
	source := filepath.Join(root, "public", "fixture.php")
	for _, directory := range []string{filepath.Dir(source), vault} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	content := []byte("temporary hostactionctl fixture")
	if err := os.WriteFile(source, content, 0o600); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(source, &stat); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	request := hostaction.FileRequest{
		RequestID: cliRequestID, SourceEventID: cliEventID, Action: hostaction.ActionQuarantineFile,
		RootID: "site-main", RelativePath: "public/fixture.php", ExpectedDevice: stat.Dev,
		ExpectedInode: stat.Ino, ExpectedNlink: 1, ExpectedSize: int64(len(content)),
		ExpectedSHA256: hex.EncodeToString(digest[:]),
	}
	requestBytes, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	requestFile := filepath.Join(base, "request.json")
	keyFile := filepath.Join(base, "vault.key")
	if err := os.WriteFile(requestFile, requestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, bytes.Repeat([]byte{0x3c}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyFile, 0o600); err != nil {
		t.Fatal(err)
	}
	baseArgs := []string{
		"-request-file", requestFile, "-root-id", "site-main", "-root-path", root,
		"-vault-dir", vault, "-key-file", keyFile, "-max-file-bytes", "1048576",
	}

	var output bytes.Buffer
	if code := run(append([]string{"-mode", "dry-run"}, baseArgs...), &output); code != 0 || output.String() != "status=ready replayed=0\n" {
		t.Fatalf("dry-run code=%d output=%q", code, output.String())
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatalf("dry-run changed source: %v", err)
	}

	output.Reset()
	if code := run(append([]string{"-mode", "execute"}, baseArgs...), &output); code != 2 || output.String() != "status=approval_required\n" {
		t.Fatalf("unapproved execute code=%d output=%q", code, output.String())
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatalf("unapproved execute changed source: %v", err)
	}

	executeArgs := append([]string{"-mode", "execute", "-approve-file-quarantine", "-confirm-request-id", cliRequestID}, baseArgs...)
	output.Reset()
	if code := run(executeArgs, &output); code != 0 || output.String() != "status=succeeded replayed=0\n" {
		t.Fatalf("execute code=%d output=%q", code, output.String())
	}
	if _, err := os.Lstat(source); !os.IsNotExist(err) {
		t.Fatalf("execute left source")
	}

	output.Reset()
	if code := run(executeArgs, &output); code != 0 || output.String() != "status=succeeded replayed=1\n" {
		t.Fatalf("replay code=%d output=%q", code, output.String())
	}
	if strings.Contains(output.String(), root) || strings.Contains(output.String(), request.ExpectedSHA256) {
		t.Fatalf("output leaked target identity")
	}
}
