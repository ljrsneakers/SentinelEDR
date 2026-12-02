//go:build linux

package toolupgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDaemonCapabilityCheckerRequiresExactBoundedOutput(t *testing.T) {
	directory := t.TempDir()
	valid := filepath.Join(directory, "valid")
	invalid := filepath.Join(directory, "invalid")
	oversized := filepath.Join(directory, "oversized")
	writeCapabilityFixture(t, valid, "#!/bin/sh\n[ \"$#\" -eq 1 ] && [ \"$1\" = -maintenance-cli-capability ] || exit 2\nprintf 'maintenance-cli-upgrade-v1\\n'\n")
	writeCapabilityFixture(t, invalid, "#!/bin/sh\nprintf 'other\\n'\n")
	writeCapabilityFixture(t, oversized, "#!/bin/sh\nprintf '%080d\\n' 0\n")
	checker := DaemonCapabilityChecker{}
	if err := checker.Check(context.Background(), valid); err != nil {
		t.Fatalf("valid capability: %v", err)
	}
	for _, path := range []string{invalid, oversized} {
		if err := checker.Check(context.Background(), path); !errors.Is(err, ErrToolUpgradeFailed) {
			t.Fatalf("path=%q err=%v", path, err)
		}
	}
}

func writeCapabilityFixture(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}
