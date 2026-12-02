package persist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// preWriteFixture writes content to <root>/etc/<name>, creating the etc dir.
// Test-only fixture setup; the scanner itself never writes.
func preWriteFixture(t *testing.T, root, name, content string) {
	t.Helper()
	dir := filepath.Join(root, "etc")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func TestPreload_LdSoPreloadSet(t *testing.T) {
	root := t.TempDir()
	preWriteFixture(t, root, "ld.so.preload", "/usr/local/lib/PRELOAD_SECRET_4c3.so\n")

	findings := checkPreload(root)
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.ID != "ld_so_preload" {
		t.Errorf("ID = %q, want ld_so_preload", f.ID)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("Severity = %v, want SevHigh", f.Severity)
	}
	if f.Category != "preload" {
		t.Errorf("Category = %q, want preload", f.Category)
	}
	if f.AttackType != "ld_preload" {
		t.Errorf("AttackType = %q, want ld_preload", f.AttackType)
	}
	if f.Entities["file"] == "" {
		t.Errorf("Entities[file] not set: %v", f.Entities)
	}
	if got, ok := f.Data["library_count"].(int); !ok || got != 1 {
		t.Errorf("Data[library_count] = %#v, want int(1)", f.Data["library_count"])
	}
	if strings.Contains(f.Evidence, "PRELOAD_SECRET_4c3") {
		t.Errorf("Evidence leaks preload entry: %q", f.Evidence)
	}
}

func TestPreload_LdSoPreloadCommentsOnly(t *testing.T) {
	root := t.TempDir()
	preWriteFixture(t, root, "ld.so.preload", "# comment\n\n")

	if findings := checkPreload(root); len(findings) != 0 {
		t.Fatalf("want 0 findings, got %d: %+v", len(findings), findings)
	}
}

func TestPreload_EnvironmentLdPreload(t *testing.T) {
	root := t.TempDir()
	preWriteFixture(t, root, "environment", "LD_PRELOAD=/tmp/ENV_SECRET_2d4.so\n")

	findings := checkPreload(root)
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.ID != "ld_preload_env" {
		t.Errorf("ID = %q, want ld_preload_env", f.ID)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("Severity = %v, want SevHigh", f.Severity)
	}
	if strings.Contains(f.Evidence, "ENV_SECRET_2d4") {
		t.Errorf("Evidence leaks LD_PRELOAD value: %q", f.Evidence)
	}
}

func TestPreload_EnvironmentClean(t *testing.T) {
	root := t.TempDir()
	preWriteFixture(t, root, "environment", "PATH=\"/usr/bin:/bin\"\nLANG=en_US.UTF-8\n")

	if findings := checkPreload(root); len(findings) != 0 {
		t.Fatalf("want 0 findings, got %d: %+v", len(findings), findings)
	}
}

func TestPreload_Missing(t *testing.T) {
	root := t.TempDir()

	if findings := checkPreload(root); findings != nil {
		t.Fatalf("want nil, got %+v", findings)
	}
}
