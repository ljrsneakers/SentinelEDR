package wordpress

// Tests for checkContent. Fixtures are built under t.TempDir() as a minimal
// WordPress media tree. Only the fixtures use os.MkdirAll / os.WriteFile; the
// checker under test stays strictly read-only. Standard library only.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// uplWriteFixture creates any missing parent directories and writes a fixture
// file, failing the test on error. Prefixed `upl` to stay clear of any sibling
// checker's package-level identifiers.
func uplWriteFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestCheckContentUploads drives the three positive detections plus two benign
// artifacts (a legit image and a hardening .htaccess) that must stay silent.
func TestCheckContentUploads(t *testing.T) {
	tmp := t.TempDir()
	up := filepath.Join(tmp, "wp-content", "uploads")

	legitPhoto := filepath.Join(up, "2026", "08", "photo.jpg")
	shellPHP := filepath.Join(up, "2026", "08", "shell.php")
	disguised := filepath.Join(up, "evil.php.jpg")
	evilHt := filepath.Join(up, ".htaccess")
	benignHt := filepath.Join(up, "2026", ".htaccess")

	// Legit media asset (fake JPEG header) — must never fire.
	uplWriteFixture(t, legitPhoto, "\xff\xd8\xff\xe0\x00\x10JFIF binary image bytes")
	// PHP shell dropped into a media dir — must fire uploads_php (enriched).
	uplWriteFixture(t, shellPHP, "<?php system($_GET['c']);")
	// Double-extension payload — must fire uploads_disguised (not uploads_php).
	uplWriteFixture(t, disguised, "<?php /* hidden as an image */ ?>")
	// Malicious .htaccess re-enabling PHP on .jpg — must fire uploads_htaccess_exec.
	uplWriteFixture(t, evilHt, "AddType application/x-httpd-php .jpg\n")
	// Benign hardening .htaccess — must NOT fire.
	uplWriteFixture(t, benignHt, "# lock down uploads\nDeny from all\n")

	findings := checkContent(Site{Root: tmp})

	// Every finding must satisfy the frozen shape: content category, a Target,
	// and an Entities["file"] equal to that Target.
	ids := map[string]int{}
	byID := map[string]Finding{}
	for _, f := range findings {
		if f.Category != "content" {
			t.Errorf("finding %q: Category=%q, want \"content\"", f.ID, f.Category)
		}
		if f.Target == "" {
			t.Errorf("finding %q: empty Target", f.ID)
		}
		if f.Entities["file"] == "" {
			t.Errorf("finding %q: empty Entities[\"file\"]", f.ID)
		}
		if f.Entities["file"] != f.Target {
			t.Errorf("finding %q: Entities[file]=%q != Target=%q", f.ID, f.Entities["file"], f.Target)
		}
		ids[f.ID]++
		byID[f.ID] = f
	}

	// All three positive detections must be present.
	for _, want := range []string{"uploads_php", "uploads_disguised", "uploads_htaccess_exec"} {
		if ids[want] == 0 {
			t.Errorf("missing expected finding %q (all findings: %v)", want, ids)
		}
	}

	// The positives must point at exactly the malicious artifacts.
	if got := byID["uploads_php"].Target; got != shellPHP {
		t.Errorf("uploads_php Target=%q, want %q", got, shellPHP)
	}
	if got := byID["uploads_disguised"].Target; got != disguised {
		t.Errorf("uploads_disguised Target=%q, want %q", got, disguised)
	}

	// Exactly one .htaccess finding, and it must be the malicious one — proving
	// the benign hardening .htaccess (scanned in a sibling dir) did NOT fire.
	var execTargets []string
	for _, f := range findings {
		if f.ID == "uploads_htaccess_exec" {
			execTargets = append(execTargets, f.Target)
		}
	}
	if len(execTargets) != 1 || execTargets[0] != evilHt {
		t.Errorf("uploads_htaccess_exec targets=%v, want exactly [%s]", execTargets, evilHt)
	}

	// The legit image must never appear as a finding target.
	for _, f := range findings {
		if f.Target == legitPhoto {
			t.Errorf("legit photo.jpg fired finding %q", f.ID)
		}
	}
}

// TestCheckContentDisguisedNumberedPHPExtensions is the M4.417a regression guard.
// uplPHPTokens must stay in lockstep with phpExts: a numbered PHP handler
// extension (.php3/.php4/.php5/.php7) or .phps hidden BEFORE the final (inert)
// extension is a real disguised payload a mis-configured server can still execute,
// yet the old four-token list ({.php,.phtml,.phar,.pht}) matched none of them — the
// final-extension check sees only .jpg and ".php." never matches ".php5.". Each such
// name must now fire uploads_disguised (High), pointing at the hidden token.
func TestCheckContentDisguisedNumberedPHPExtensions(t *testing.T) {
	cases := []struct {
		name  string
		token string
	}{
		{"avatar.php3.jpg", ".php3"},
		{"avatar.php4.jpg", ".php4"},
		{"avatar.php5.jpg", ".php5"},
		{"avatar.php7.jpg", ".php7"},
		{"avatar.phps.png", ".phps"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			path := filepath.Join(tmp, "wp-content", "uploads", tc.name)
			uplWriteFixture(t, path, "<?php system($_GET['c']); /* disguised */")

			var got *Finding
			for _, f := range checkContent(Site{Root: tmp}) {
				if f.Target == path {
					f := f
					got = &f
					break
				}
			}
			if got == nil {
				t.Fatalf("no finding for disguised payload %s", tc.name)
			}
			if got.ID != "uploads_disguised" {
				t.Fatalf("ID=%q, want uploads_disguised", got.ID)
			}
			if got.Severity != model.SevHigh {
				t.Errorf("Severity=%v, want High", got.Severity)
			}
			if tok, _ := got.Data["php_token"].(string); tok != tc.token {
				t.Errorf("php_token=%q, want %q", tok, tc.token)
			}
		})
	}
}

// TestCheckContentLegacyBlogsDir covers the optional legacy multisite upload dir:
// a PHP file under wp-content/blogs.dir must be flagged just like one under uploads.
func TestCheckContentLegacyBlogsDir(t *testing.T) {
	tmp := t.TempDir()
	legacy := filepath.Join(tmp, "wp-content", "blogs.dir", "1", "files", "old.php")
	uplWriteFixture(t, legacy, "<?php eval(base64_decode($_POST['x']));")

	found := false
	for _, f := range checkContent(Site{Root: tmp}) {
		if f.ID == "uploads_php" && f.Target == legacy {
			found = true
		}
	}
	if !found {
		t.Errorf("expected uploads_php under blogs.dir at %q", legacy)
	}
}

// TestCheckContentDegradesToEmpty asserts the read-only, degrade-to-empty
// contract: no WordPress media tree present => nil, no panic, no error.
func TestCheckContentDegradesToEmpty(t *testing.T) {
	// Root that does not exist at all.
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if got := checkContent(Site{Root: missing}); got != nil {
		t.Errorf("checkContent(missing root) = %v, want nil", got)
	}
	// Root that exists but has no wp-content/uploads (nor blogs.dir).
	if got := checkContent(Site{Root: t.TempDir()}); got != nil {
		t.Errorf("checkContent(empty root) = %v, want nil", got)
	}
}
