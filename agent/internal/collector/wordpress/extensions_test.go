package wordpress

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// extWriteFile creates parent dirs and writes a fixture file, failing on error.
func extWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// extIDs / extTargets are small projections used in failure messages.
func extIDs(fs []Finding) []string {
	ids := make([]string, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	return ids
}

func extTargets(fs []Finding) []string {
	ts := make([]string, 0, len(fs))
	for _, f := range fs {
		ts = append(ts, f.Target)
	}
	return ts
}

// extHasTarget reports whether any finding in fs points at target.
func extHasTarget(fs []Finding, target string) bool {
	for _, f := range fs {
		if f.Target == target {
			return true
		}
	}
	return false
}

func TestExtensions_DetectsStealthPersistence(t *testing.T) {
	tmp := t.TempDir()

	// mu-plugin with an obfuscated packed payload -> muplugin_backdoor.
	muBackdoor := filepath.Join(tmp, "wp-content", "mu-plugins", "loader.php")
	extWriteFile(t, muBackdoor, "<?php eval(gzinflate(base64_decode($_POST['x']))); // packed loader")

	// Clean mu-plugin -> must NOT fire.
	muClean := filepath.Join(tmp, "wp-content", "mu-plugins", "legit.php")
	extWriteFile(t, muClean, "<?php // registers a shortcode\nadd_shortcode('demo', function () { return ''; });")

	// Drop-in that mints an administrator -> dropin_backdoor AND/OR hidden_admin_code.
	dropIn := filepath.Join(tmp, "wp-content", "object-cache.php")
	extWriteFile(t, dropIn, "<?php wp_insert_user(['user_login'=>'x','role'=>'administrator']);")

	// Active-theme functions.php with a webshell marker -> theme_functions_injection.
	themeBad := filepath.Join(tmp, "wp-content", "themes", "twentytwentyfour", "functions.php")
	extWriteFile(t, themeBad, "<?php\nsystem($_GET['c']);")

	// Clean theme functions.php elsewhere -> must NOT fire.
	themeClean := filepath.Join(tmp, "wp-content", "themes", "twentytwentythree", "functions.php")
	extWriteFile(t, themeClean, "<?php add_theme_support('title-tag');")

	findings := checkExtensions(Site{Root: tmp})
	if len(findings) == 0 {
		t.Fatalf("expected findings, got none")
	}

	// Every finding must obey the frozen contract.
	byID := map[string][]Finding{}
	for _, f := range findings {
		byID[f.ID] = append(byID[f.ID], f)
		if f.Category != "extension" {
			t.Errorf("finding %s: Category=%q, want \"extension\"", f.ID, f.Category)
		}
		if f.Target == "" {
			t.Errorf("finding %s: empty Target", f.ID)
		}
		if f.Entities["file"] == "" {
			t.Errorf("finding %s: missing Entities[\"file\"]", f.ID)
		}
	}

	// All four rule IDs must be present.
	for _, id := range []string{"muplugin_backdoor", "dropin_backdoor", "theme_functions_injection", "hidden_admin_code"} {
		if len(byID[id]) == 0 {
			t.Errorf("expected a %q finding; got IDs %v", id, extIDs(findings))
		}
	}

	// Findings must point at the offending artifacts.
	if !extHasTarget(byID["muplugin_backdoor"], muBackdoor) {
		t.Errorf("muplugin_backdoor targets=%v, want %s", extTargets(byID["muplugin_backdoor"]), muBackdoor)
	}
	if !extHasTarget(byID["dropin_backdoor"], dropIn) {
		t.Errorf("dropin_backdoor targets=%v, want %s", extTargets(byID["dropin_backdoor"]), dropIn)
	}
	if !extHasTarget(byID["theme_functions_injection"], themeBad) {
		t.Errorf("theme_functions_injection targets=%v, want %s", extTargets(byID["theme_functions_injection"]), themeBad)
	}
	// The rogue-admin drop-in must be flagged as hidden_admin_code.
	if !extHasTarget(byID["hidden_admin_code"], dropIn) {
		t.Errorf("hidden_admin_code targets=%v, want it to include %s", extTargets(byID["hidden_admin_code"]), dropIn)
	}

	// Clean files must never be flagged by any rule.
	for _, f := range findings {
		if f.Target == muClean {
			t.Errorf("clean mu-plugin flagged: id=%s", f.ID)
		}
		if f.Target == themeClean {
			t.Errorf("clean theme functions.php flagged: id=%s", f.ID)
		}
	}

	// Evidence must be present, single-line, and length-bounded (no credential dump).
	for _, f := range findings {
		if f.Evidence == "" {
			t.Errorf("finding %s: empty Evidence", f.ID)
		}
		if len([]rune(f.Evidence)) > maxEvidenceLen+1 { // +1 tolerates the ellipsis rune
			t.Errorf("finding %s: Evidence too long: %q", f.ID, f.Evidence)
		}
		for _, c := range f.Evidence {
			if c == '\n' || c == '\r' {
				t.Errorf("finding %s: Evidence contains a newline: %q", f.ID, f.Evidence)
			}
		}
	}
}

// TestHiddenAdminMarkers_RoleValueDiscrimination locks the M3.27a precision fix
// for Rule 1. A user-provisioning/update sink is a rogue-admin indicator only
// when the role VALUE is administrator. Pre-fix, the bare presence of a 'role'
// key (any value) OR the word "administrator" anywhere fired the Critical
// hidden_admin_code finding, false-alarming on every benign subscriber creation;
// and wp_update_user — a standard elevate-an-existing-user technique — was not a
// sink at all, so real admin elevation via update was missed.
func TestHiddenAdminMarkers_RoleValueDiscrimination(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want bool
	}{
		{"benign subscriber create", `wp_insert_user(array('user_login'=>'joe','role'=>'subscriber'));`, false},
		{"admin create", `wp_insert_user(array('user_login'=>'x','role'=>'administrator'));`, true},
		{"admin create spaced", `wp_insert_user( array( 'role' => 'administrator' ) );`, true},
		{"admin create double-quoted", `wp_insert_user(array("role" => "administrator"));`, true},
		{"sink plus unrelated admin word", `wp_create_user('bob','pw'); // only administrators may edit`, false},
		{"update elevates to admin", `wp_update_user(array('ID'=>2,'role'=>'administrator'));`, true},
		{"benign profile update", `wp_update_user(array('ID'=>2,'user_email'=>'a@b.com'));`, false},
		{"role key but no sink", `$defaults = array('role'=>'administrator');`, false},
		{"set_role rule still fires", `$u->set_role('administrator');`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := extHiddenAdminMarkers(strings.ToLower(tc.src))
			if got != tc.want {
				t.Errorf("extHiddenAdminMarkers(%q) = %v (%q), want %v", tc.src, got, reason, tc.want)
			}
		})
	}
}

func TestExtensions_DegradesToEmpty(t *testing.T) {
	// A non-existent root yields no findings (best-effort, no panic/error).
	if got := checkExtensions(Site{Root: filepath.Join(t.TempDir(), "does-not-exist")}); got != nil {
		t.Errorf("checkExtensions on missing root = %v, want nil", got)
	}
	// A present but empty root (no wp-content) is likewise silent.
	if got := checkExtensions(Site{Root: t.TempDir()}); got != nil {
		t.Errorf("checkExtensions on empty root = %v, want nil", got)
	}
}
