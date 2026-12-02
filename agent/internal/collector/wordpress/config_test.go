package wordpress

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// cfgLegitConfig is a clean wp-config.php: define() calls plus a final require.
// It carries the sentinel password "s3cr3t" so the redaction assertions have
// something concrete to prove is absent from any emitted finding. It contains no
// URL and no eval/superglobal, so it must NOT trip config_injection, and
// WP_DEBUG is false so it must NOT trip the debug checks. DISALLOW_FILE_EDIT is
// intentionally absent, so config_file_edit_allowed (low) may fire — that is OK.
const cfgLegitConfig = `<?php
define('DB_NAME', 'wordpress');
define('DB_USER', 'wp');
define('DB_PASSWORD', 's3cr3t');
define('DB_HOST', 'localhost');
define('AUTH_KEY', 'zyxwvutsrqponmlk');
define('WP_DEBUG', false);
$table_prefix = 'wp_';
require_once ABSPATH . 'wp-settings.php';
`

// cfgWriteFile writes content to path, creating parent dirs. Test-only fixture
// setup; the checker itself never writes.
func cfgWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// cfgFind returns the first finding with the given id, or nil.
func cfgFind(findings []Finding, id string) *Finding {
	for i := range findings {
		if findings[i].ID == id {
			return &findings[i]
		}
	}
	return nil
}

// cfgAssertCommon enforces the contract shared by every config finding: the
// frozen Category, a non-empty Target, and a set "file" entity.
func cfgAssertCommon(t *testing.T, findings []Finding) {
	t.Helper()
	for _, f := range findings {
		if f.Category != "config" {
			t.Errorf("finding %q Category = %q, want config", f.ID, f.Category)
		}
		if f.Target == "" {
			t.Errorf("finding %q has empty Target", f.ID)
		}
		if f.Entities["file"] == "" {
			t.Errorf("finding %q Entities[file] not set: %v", f.ID, f.Entities)
		}
	}
}

func TestConfig_BackupExposedAndRedacted(t *testing.T) {
	root := t.TempDir()
	// A legit live config plus a browser-fetchable backup copy of it.
	cfgWriteFile(t, filepath.Join(root, "wp-config.php"), cfgLegitConfig)
	cfgWriteFile(t, filepath.Join(root, "wp-config.php.bak"), cfgLegitConfig)

	findings := checkConfig(Site{Root: root})
	cfgAssertCommon(t, findings)

	// The legit live config must not look injected or debug-leaky.
	if f := cfgFind(findings, "config_injection"); f != nil {
		t.Errorf("clean wp-config wrongly flagged config_injection: %+v", f)
	}
	if f := cfgFind(findings, "config_debug_enabled"); f != nil {
		t.Errorf("clean wp-config wrongly flagged config_debug_enabled: %+v", f)
	}

	// The backup must be flagged.
	f := cfgFind(findings, "config_backup_exposed")
	if f == nil {
		t.Fatalf("want config_backup_exposed, got findings: %+v", findings)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("Severity = %v, want SevHigh", f.Severity)
	}
	if f.AttackType != "config_exposure" {
		t.Errorf("AttackType = %q, want config_exposure", f.AttackType)
	}
	if want := filepath.Join(root, "wp-config.php.bak"); f.Target != want {
		t.Errorf("Target = %q, want %q", f.Target, want)
	}

	// REQUIRED redaction assertion: the leaked password value must appear
	// nowhere in the finding presented to an operator or shipped in Data.
	blob := fmt.Sprintf("title=%s detail=%s evidence=%s data=%v",
		f.Title, f.Detail, f.Evidence, f.Data)
	if strings.Contains(blob, "s3cr3t") {
		t.Fatalf("REDACTION FAILURE: credential value leaked into finding: %s", blob)
	}
	// Sanity: the finding should still be informative — it names the markers.
	if !strings.Contains(f.Evidence, "DB_PASSWORD") {
		t.Errorf("Evidence should name matched markers, got %q", f.Evidence)
	}
}

func TestConfig_Injection(t *testing.T) {
	// Second temp dir: a wp-config with an appended obfuscated payload.
	root := t.TempDir()
	injected := cfgLegitConfig + "\neval(base64_decode($_POST['x']));\n"
	cfgWriteFile(t, filepath.Join(root, "wp-config.php"), injected)

	findings := checkConfig(Site{Root: root})
	cfgAssertCommon(t, findings)

	f := cfgFind(findings, "config_injection")
	if f == nil {
		t.Fatalf("want config_injection, got findings: %+v", findings)
	}
	if f.Severity != model.SevCritical {
		t.Errorf("Severity = %v, want SevCritical", f.Severity)
	}
	if f.AttackType != "backdoor" {
		t.Errorf("AttackType = %q, want backdoor", f.AttackType)
	}
	if want := filepath.Join(root, "wp-config.php"); f.Target != want {
		t.Errorf("Target = %q, want %q", f.Target, want)
	}
	// Even here, the evidence must not echo the credential value.
	if strings.Contains(f.Evidence, "s3cr3t") {
		t.Errorf("REDACTION FAILURE: value leaked into injection evidence: %q", f.Evidence)
	}
}

func TestConfig_DebugLogPresent(t *testing.T) {
	root := t.TempDir()
	// A debug.log under wp-content, independent of any wp-config.
	logPath := filepath.Join(root, "wp-content", "debug.log")
	cfgWriteFile(t, logPath, "[08-Aug-2026] PHP Warning: /var/www/site/wp-load.php\n")

	findings := checkConfig(Site{Root: root})
	cfgAssertCommon(t, findings)

	f := cfgFind(findings, "debug_log_present")
	if f == nil {
		t.Fatalf("want debug_log_present, got findings: %+v", findings)
	}
	if f.Severity != model.SevMedium {
		t.Errorf("Severity = %v, want SevMedium", f.Severity)
	}
	if f.AttackType != "config_exposure" {
		t.Errorf("AttackType = %q, want config_exposure", f.AttackType)
	}
	if f.Target != logPath {
		t.Errorf("Target = %q, want %q", f.Target, logPath)
	}
}

func TestConfig_DebugEnabled(t *testing.T) {
	root := t.TempDir()
	debugCfg := `<?php
define('DB_NAME', 'wp');
define('DB_USER', 'wp');
define('DB_PASSWORD', 'pw');
define('WP_DEBUG', true);
define('WP_DEBUG_LOG', true);
require_once ABSPATH . 'wp-settings.php';
`
	cfgWriteFile(t, filepath.Join(root, "wp-config.php"), debugCfg)

	findings := checkConfig(Site{Root: root})
	cfgAssertCommon(t, findings)

	f := cfgFind(findings, "config_debug_enabled")
	if f == nil {
		t.Fatalf("want config_debug_enabled, got findings: %+v", findings)
	}
	if f.Severity != model.SevMedium {
		t.Errorf("Severity = %v, want SevMedium", f.Severity)
	}
	if f.AttackType != "config_exposure" {
		t.Errorf("AttackType = %q, want config_exposure", f.AttackType)
	}
	if want := filepath.Join(root, "wp-config.php"); f.Target != want {
		t.Errorf("Target = %q, want %q", f.Target, want)
	}
}

// TestStripComments locks the PHP comment stripper that makes the define() checks
// comment-aware (M3.27a). Comments must be removed, but a //, # or /* inside a
// quoted string literal (a URL value, a password) must be preserved, and a \'
// escape must not end the string early.
func TestStripComments(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"line slashes", "a\n// b('x', true)\nc", "a\n\nc"},
		{"hash", "a\n# define('x', true)\nc", "a\n\nc"},
		{"trailing line comment", "define('x', true); // note", "define('x', true); "},
		{"block", "a/* define('x', true) */b", "ab"},
		{"multiline block", "a/* line1\nline2 */b", "ab"},
		{"slashes in string kept", "define('u', 'http://x/y'); ", "define('u', 'http://x/y'); "},
		{"hash in string kept", "define('p', 'pa#ss');", "define('p', 'pa#ss');"},
		{"escaped quote in string", `define('p', 'a\'b'); // c`, `define('p', 'a\'b'); `},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cfgStripComments(tc.in); got != tc.want {
				t.Errorf("cfgStripComments(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestConfig_CommentedFileEditNotActive is the M3.27a regression guard for the
// comment-blind matcher (FN direction). DISALLOW_FILE_EDIT present only as a
// comment means the built-in editor is NOT disabled, so config_file_edit_allowed
// MUST fire. Pre-fix the commented line matched define(disallow_file_edit,true)
// and wrongly suppressed the finding, hiding a real hardening gap.
func TestConfig_CommentedFileEditNotActive(t *testing.T) {
	root := t.TempDir()
	cfg := `<?php
define('DB_NAME', 'wp');
define('DB_PASSWORD', 's3cr3t');
// define('DISALLOW_FILE_EDIT', true);
require_once ABSPATH . 'wp-settings.php';
`
	cfgWriteFile(t, filepath.Join(root, "wp-config.php"), cfg)

	findings := checkConfig(Site{Root: root})
	if cfgFind(findings, "config_file_edit_allowed") == nil {
		t.Fatalf("a commented-out DISALLOW_FILE_EDIT must still flag the editor as enabled; got %+v", findings)
	}
}

// TestConfig_CommentedDebugNoPhantom is the M3.27a guard for the false-positive
// direction: WP_DEBUG present only in comments must NOT raise config_debug_enabled.
func TestConfig_CommentedDebugNoPhantom(t *testing.T) {
	root := t.TempDir()
	cfg := `<?php
define('DB_NAME', 'wp');
// define('WP_DEBUG', true);
// define('WP_DEBUG_LOG', true);
require_once ABSPATH . 'wp-settings.php';
`
	cfgWriteFile(t, filepath.Join(root, "wp-config.php"), cfg)
	if f := cfgFind(checkConfig(Site{Root: root}), "config_debug_enabled"); f != nil {
		t.Fatalf("commented-out WP_DEBUG must not raise a phantom debug finding: %+v", f)
	}
}

// TestConfig_RealDebugWithCommentedDisplayStillFlagged is the M3.27a guard for the
// dangerous FN direction: debug logging genuinely ON while a stale
// // define('WP_DEBUG_DISPLAY', false) sits commented out. Pre-fix the commented
// line satisfied cfgDefineFalse and suppressed a real debug-leak finding.
func TestConfig_RealDebugWithCommentedDisplayStillFlagged(t *testing.T) {
	root := t.TempDir()
	cfg := `<?php
define('DB_NAME', 'wp');
define('WP_DEBUG', true);
define('WP_DEBUG_LOG', true);
// define('WP_DEBUG_DISPLAY', false);
require_once ABSPATH . 'wp-settings.php';
`
	cfgWriteFile(t, filepath.Join(root, "wp-config.php"), cfg)
	if cfgFind(checkConfig(Site{Root: root}), "config_debug_enabled") == nil {
		t.Fatalf("real debug with a commented-out WP_DEBUG_DISPLAY=false must still be flagged")
	}
}

// TestConfig_ActiveDefinesStillHonoured proves the comment-stripping did not break
// the normal case: ACTIVE defines are still honoured exactly as before — a real
// DISALLOW_FILE_EDIT=true suppresses the editor finding, and a real
// WP_DEBUG_DISPLAY=false suppresses the debug finding.
func TestConfig_ActiveDefinesStillHonoured(t *testing.T) {
	root := t.TempDir()
	cfg := `<?php
define('DB_NAME', 'wp');
define('DISALLOW_FILE_EDIT', true);
define('WP_DEBUG', true);
define('WP_DEBUG_LOG', true);
define('WP_DEBUG_DISPLAY', false);
require_once ABSPATH . 'wp-settings.php';
`
	cfgWriteFile(t, filepath.Join(root, "wp-config.php"), cfg)
	findings := checkConfig(Site{Root: root})
	if f := cfgFind(findings, "config_file_edit_allowed"); f != nil {
		t.Errorf("active DISALLOW_FILE_EDIT must suppress config_file_edit_allowed: %+v", f)
	}
	if f := cfgFind(findings, "config_debug_enabled"); f != nil {
		t.Errorf("explicit WP_DEBUG_DISPLAY=false must suppress config_debug_enabled: %+v", f)
	}
}

func TestConfig_DegradeToEmpty(t *testing.T) {
	// A root that does not exist at all: no wp-config, no backups, no debug.log.
	root := filepath.Join(t.TempDir(), "does-not-exist")

	findings := checkConfig(Site{Root: root})
	if len(findings) != 0 {
		t.Fatalf("nonexistent root should yield no findings, got: %+v", findings)
	}
	// Belt-and-braces: no injection/debug findings even if something surfaced.
	if cfgFind(findings, "config_injection") != nil ||
		cfgFind(findings, "config_debug_enabled") != nil ||
		cfgFind(findings, "debug_log_present") != nil {
		t.Fatalf("degrade-to-empty produced content findings: %+v", findings)
	}
}
