//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/response/hostaction"
)

const retentionctlTestID = "123e4567-e89b-42d3-a456-426614174000"

func TestRetentionctlRequiresExactApprovalAndReportsAggregateState(t *testing.T) {
	vault := filepath.Join(t.TempDir(), "vault")
	if err := os.Mkdir(vault, 0o700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(filepath.Dir(vault), "managed")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	executor, err := hostaction.OpenFileExecutor(hostaction.FileExecutorConfig{
		Policy: hostaction.Policy{
			FileQuarantineEnabled: true, MaxFileBytes: 1 << 20,
			AllowedRootIDs: map[string]struct{}{"test-root": {}},
		},
		Roots: map[string]string{"test-root": root}, VaultDir: vault,
		MasterKey: bytes.Repeat([]byte{0x5a}, hostaction.QuarantineMasterKeyBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if code := run([]string{"-mode", "hold", "-vault-dir", vault, "-request-id", retentionctlTestID}, &output); code != 2 ||
		output.String() != "status=approval_required\n" {
		t.Fatalf("unapproved hold code=%d output=%q", code, output.String())
	}
	output.Reset()
	args := []string{
		"-mode", "hold", "-vault-dir", vault, "-request-id", retentionctlTestID,
		"-approve-evidence-hold-change", "-confirm-agent-stopped", "-confirm-request-id", retentionctlTestID,
	}
	if code := run(args, &output); code != 0 || output.String() != "status=succeeded holds=1 restart_required=1\n" {
		t.Fatalf("approved hold code=%d output=%q", code, output.String())
	}
	output.Reset()
	if code := run([]string{"-mode", "status", "-vault-dir", vault}, &output); code != 0 ||
		!strings.Contains(output.String(), "status=ok holds=1 snapshot=unavailable") ||
		strings.Contains(output.String(), retentionctlTestID) {
		t.Fatalf("status code=%d output=%q", code, output.String())
	}
	output.Reset()
	args[1] = "release"
	if code := run(args, &output); code != 0 || output.String() != "status=succeeded holds=0 restart_required=1\n" {
		t.Fatalf("approved release code=%d output=%q", code, output.String())
	}
}
