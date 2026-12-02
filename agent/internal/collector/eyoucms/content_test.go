// content_test.go — white-box tests for checkContent: PHP planted in the static
// upload dirs, the double-extension disguise, and the .htaccess re-enable trick,
// plus the deny-only and non-EyouCMS negative cases. Fixtures are built under
// t.TempDir() and driven through checkContent(Site{Root: dir}).
package eyoucms

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// uplFindByID returns the first finding carrying id and whether one existed.
func uplFindByID(fs []Finding, id string) (Finding, bool) {
	for _, f := range fs {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

// uplHasID reports whether any finding carries id.
func uplHasID(fs []Finding, id string) bool {
	_, ok := uplFindByID(fs, id)
	return ok
}

// uplWrite creates the parent directories and writes a fixture file, failing the
// test on any I/O error.
func uplWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestUploads_PHPInUploads(t *testing.T) {
	root := t.TempDir()
	// A live webshell so we also exercise the enriched-evidence branch, plus a
	// benign image that must be left alone.
	uplWrite(t, filepath.Join(root, "uploads", "shell.php"), "<?php @eval($_POST['x']); ?>")
	uplWrite(t, filepath.Join(root, "uploads", "pic.jpg"), "\xff\xd8\xff not php")

	got := checkContent(Site{Root: root})

	f, ok := uplFindByID(got, "ey_uploads_php")
	if !ok {
		t.Fatalf("expected ey_uploads_php, got %+v", got)
	}
	if f.Severity != model.SevCritical {
		t.Errorf("severity = %v, want Critical", f.Severity)
	}
	if f.Category != "content" || f.AttackType != "webshell" {
		t.Errorf("category/attackType = %q/%q, want content/webshell", f.Category, f.AttackType)
	}
	if f.Target == "" || f.Entities["file"] != f.Target {
		t.Errorf("target/entities mismatch: target=%q entities=%v", f.Target, f.Entities)
	}
	// Location-based verdict enriched by content: the label and the reason both show.
	if !strings.Contains(f.Evidence, "uploads") || !strings.Contains(f.Evidence, "request input") {
		t.Errorf("evidence not enriched as expected: %q", f.Evidence)
	}
	// The benign image must never be flagged.
	for _, x := range got {
		if strings.HasSuffix(x.Target, "pic.jpg") {
			t.Errorf("benign pic.jpg flagged: %+v", x)
		}
	}
}

func TestUploads_PHPInPublicStatic(t *testing.T) {
	root := t.TempDir()
	uplWrite(t, filepath.Join(root, "public", "static", "x.php"), "<?php phpinfo();")

	got := checkContent(Site{Root: root})

	f, ok := uplFindByID(got, "ey_uploads_php")
	if !ok {
		t.Fatalf("expected ey_uploads_php in public/static, got %+v", got)
	}
	if !strings.Contains(f.Evidence, "public/static") {
		t.Errorf("evidence should label public/static: %q", f.Evidence)
	}
}

func TestUploads_DisguisedDoubleExtension(t *testing.T) {
	root := t.TempDir()
	uplWrite(t, filepath.Join(root, "uploads", "evil.php.jpg"), "<?php echo 2; ?>")

	got := checkContent(Site{Root: root})

	f, ok := uplFindByID(got, "ey_uploads_disguised")
	if !ok {
		t.Fatalf("expected ey_uploads_disguised, got %+v", got)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("severity = %v, want High", f.Severity)
	}
	// The disguised name must NOT also trip the plain-PHP sweep.
	if uplHasID(got, "ey_uploads_php") {
		t.Errorf("disguised .php.jpg must not also be ey_uploads_php: %+v", got)
	}
}

func TestUploads_HtaccessEnablesPHP(t *testing.T) {
	root := t.TempDir()
	uplWrite(t, filepath.Join(root, "uploads", ".htaccess"),
		"AddType application/x-httpd-php .jpg\n")

	got := checkContent(Site{Root: root})

	f, ok := uplFindByID(got, "ey_uploads_htaccess_exec")
	if !ok {
		t.Fatalf("expected ey_uploads_htaccess_exec, got %+v", got)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("severity = %v, want High", f.Severity)
	}
	if f.Category != "content" || f.AttackType != "webshell" {
		t.Errorf("category/attackType = %q/%q, want content/webshell", f.Category, f.AttackType)
	}
}

func TestUploads_HtaccessDenyNotFlagged(t *testing.T) {
	root := t.TempDir()
	// A hardening .htaccess that only DISABLES php must not be flagged.
	uplWrite(t, filepath.Join(root, "uploads", ".htaccess"),
		"php_flag engine off\nDeny from all\n")

	got := checkContent(Site{Root: root})

	if uplHasID(got, "ey_uploads_htaccess_exec") {
		t.Errorf("deny-only .htaccess must not be flagged: %+v", got)
	}
}

func TestContent_NonEyouCMSEmpty(t *testing.T) {
	root := t.TempDir()
	// Empty install root: no static dirs exist, so nothing is reported.
	if got := checkContent(Site{Root: root}); len(got) != 0 {
		t.Errorf("empty tree: want no findings, got %+v", got)
	}
	// A root that does not exist at all is likewise skipped, not an error.
	if got := checkContent(Site{Root: filepath.Join(root, "does-not-exist")}); len(got) != 0 {
		t.Errorf("missing root: want no findings, got %+v", got)
	}
}
