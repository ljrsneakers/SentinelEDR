// core_test.go — white-box tests for checkCore. Each test builds a fixture EyouCMS
// tree under t.TempDir() and calls checkCore(Site{Root: dir}) directly, asserting by
// scanning the returned []Finding for the expected rule IDs. All package-level test
// helpers are prefixed core* per the package's naming discipline.
package eyoucms

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// coreWriteFile writes content to path, creating parent directories as needed.
func coreWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// coreCountID returns how many findings carry the given rule ID.
func coreCountID(findings []Finding, id string) int {
	n := 0
	for _, f := range findings {
		if f.ID == id {
			n++
		}
	}
	return n
}

func TestCore_Injection(t *testing.T) {
	dir := t.TempDir()
	coreWriteFile(t, filepath.Join(dir, "core", "library", "think", "App.php"),
		"<?php eval(base64_decode($_POST['x']));")

	findings := checkCore(Site{Root: dir})

	if got := coreCountID(findings, "ey_core_injection"); got != 1 {
		t.Fatalf("want 1 ey_core_injection, got %d (findings=%+v)", got, findings)
	}
	// The finding must carry the expected category / attack type and file entity.
	for _, f := range findings {
		if f.ID != "ey_core_injection" {
			continue
		}
		if f.Category != "core" || f.AttackType != "backdoor" {
			t.Fatalf("unexpected category/attack: %+v", f)
		}
		if f.Entities["file"] != f.Target || f.Target == "" {
			t.Fatalf("target/entity mismatch: %+v", f)
		}
	}
}

func TestCore_CleanCore(t *testing.T) {
	dir := t.TempDir()
	coreWriteFile(t, filepath.Join(dir, "core", "library", "think", "Foo.php"),
		"<?php\nclass Foo\n{\n    public function bar()\n    {\n        return 42;\n    }\n}\n")

	findings := checkCore(Site{Root: dir})

	if got := coreCountID(findings, "ey_core_injection"); got != 0 {
		t.Fatalf("benign core file was flagged: %d ey_core_injection findings", got)
	}
	if len(findings) != 0 {
		t.Fatalf("clean core produced findings: %+v", findings)
	}
}

func TestCore_RootPHPLoader(t *testing.T) {
	dir := t.TempDir()
	// A planted loader: request input flowing into a code sink.
	coreWriteFile(t, filepath.Join(dir, "shell.php"), "<?php @eval($_POST['cmd']);")
	// Standard root entries — whitelisted and benign, must NOT be flagged.
	coreWriteFile(t, filepath.Join(dir, "index.php"), "<?php // EyouCMS front controller\n")
	coreWriteFile(t, filepath.Join(dir, "login.php"), "<?php // EyouCMS admin entry\n")

	findings := checkCore(Site{Root: dir})

	if got := coreCountID(findings, "ey_root_php"); got != 1 {
		t.Fatalf("want 1 ey_root_php, got %d (findings=%+v)", got, findings)
	}
	for _, f := range findings {
		if f.ID != "ey_root_php" {
			continue
		}
		if base := filepath.Base(f.Target); base != "shell.php" {
			t.Fatalf("expected shell.php flagged, got %s", f.Target)
		}
		if f.AttackType != "webshell" {
			t.Fatalf("unexpected attack type: %+v", f)
		}
	}
}

func TestCore_InstallerLeftover(t *testing.T) {
	dir := t.TempDir()
	coreWriteFile(t, filepath.Join(dir, "install", "index.php"), "<?php // installer\n")

	findings := checkCore(Site{Root: dir})

	got := 0
	var target string
	for _, f := range findings {
		if f.ID == "ey_installer_present" {
			got++
			target = f.Target
		}
	}
	if got != 1 {
		t.Fatalf("want exactly 1 ey_installer_present, got %d (findings=%+v)", got, findings)
	}
	want := filepath.Join("install", "index.php")
	if !strings.HasSuffix(target, want) {
		t.Fatalf("target %q does not end with %q", target, want)
	}
}

func TestCore_NonEyouCMS(t *testing.T) {
	dir := t.TempDir()

	findings := checkCore(Site{Root: dir})

	if len(findings) != 0 {
		t.Fatalf("empty/non-EyouCMS dir produced findings: %+v", findings)
	}
}
