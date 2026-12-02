// config_test.go — white-box tests for checkConfig. The overriding concern is
// CREDENTIAL REDACTION: every fixture embeds the sentinel password cfgTestPassword
// and every credential case asserts that string never appears in ANY field of ANY
// returned finding (see cfgAssertNoSubstr). All findings are driven off a fixture
// tree rooted at t.TempDir(), so the tests never touch a real EyouCMS install.
package eyoucms

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cfgTestPassword is the sentinel secret planted in every fixture. No finding
// field may ever contain it.
const cfgTestPassword = "s3cr3tPASSWORD"

// cfgWriteFile writes content to path, creating parent directories. Fatal on error.
func cfgWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// cfgHasID reports whether findings contains a finding with the given rule id.
func cfgHasID(findings []Finding, id string) bool {
	for _, f := range findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

// cfgFindingFields returns every stringifiable field and map value of a finding,
// so a redaction check can scan the whole surface a credential could leak into.
func cfgFindingFields(f Finding) []string {
	out := []string{f.ID, f.Category, f.Title, f.Detail, f.Evidence, f.Target, f.AttackType}
	for _, v := range f.Entities {
		out = append(out, v)
	}
	for _, v := range f.Data {
		out = append(out, fmt.Sprintf("%v", v))
	}
	return out
}

// cfgAssertNoSubstr fails if sub appears anywhere in any field of any finding.
func cfgAssertNoSubstr(t *testing.T, findings []Finding, sub string) {
	t.Helper()
	for _, f := range findings {
		for _, field := range cfgFindingFields(f) {
			if strings.Contains(field, sub) {
				t.Fatalf("redaction leak: finding %q field %q contains secret %q", f.ID, field, sub)
			}
		}
	}
}

func TestConfig_BackupExposed(t *testing.T) {
	dir := t.TempDir()
	cfgWriteFile(t, filepath.Join(dir, "application", "database.php.bak"),
		"<?php return ['type'=>'mysql','hostname'=>'127.0.0.1','database'=>'ey',"+
			"'username'=>'root','password'=>'"+cfgTestPassword+"','hostport'=>'3306'];")

	findings := checkConfig(Site{Root: dir})

	if !cfgHasID(findings, "ey_config_backup_exposed") {
		t.Fatalf("expected ey_config_backup_exposed, got %+v", findings)
	}
	cfgAssertNoSubstr(t, findings, cfgTestPassword)
}

func TestConfig_Injection(t *testing.T) {
	dir := t.TempDir()
	cfgWriteFile(t, filepath.Join(dir, "application", "database.php"),
		"<?php eval($_POST['x']); return ['hostname'=>'127.0.0.1','password'=>'"+cfgTestPassword+"'];")

	findings := checkConfig(Site{Root: dir})

	if !cfgHasID(findings, "ey_config_injection") {
		t.Fatalf("expected ey_config_injection, got %+v", findings)
	}
	cfgAssertNoSubstr(t, findings, cfgTestPassword)
}

func TestConfig_SQLDumpExposed(t *testing.T) {
	dir := t.TempDir()
	// Fake dump body deliberately embeds the secret; the checker must never read it.
	cfgWriteFile(t, filepath.Join(dir, "data", "sqldata", "backup.sql"),
		"-- MySQL dump\nINSERT INTO ey_admin VALUES('admin','"+cfgTestPassword+"');\n")

	findings := checkConfig(Site{Root: dir})

	if !cfgHasID(findings, "ey_sql_backup_exposed") {
		t.Fatalf("expected ey_sql_backup_exposed, got %+v", findings)
	}
	cfgAssertNoSubstr(t, findings, cfgTestPassword)
}

func TestConfig_DebugEnabled(t *testing.T) {
	dir := t.TempDir()
	cfgWriteFile(t, filepath.Join(dir, "application", "config.php"),
		"<?php return ['app_debug'=>true,'app_trace'=>false];")

	findings := checkConfig(Site{Root: dir})

	if !cfgHasID(findings, "ey_debug_enabled") {
		t.Fatalf("expected ey_debug_enabled, got %+v", findings)
	}
	// app_trace must be reported as a bool in Data, and it was false here.
	for _, f := range findings {
		if f.ID != "ey_debug_enabled" {
			continue
		}
		v, ok := f.Data["app_trace"]
		if !ok {
			t.Fatalf("ey_debug_enabled missing app_trace in Data: %+v", f.Data)
		}
		if b, ok := v.(bool); !ok || b {
			t.Fatalf("app_trace expected bool false, got %#v", v)
		}
	}
}

func TestConfig_DebugDisabledNotFlagged(t *testing.T) {
	dir := t.TempDir()
	cfgWriteFile(t, filepath.Join(dir, "application", "config.php"),
		"<?php return ['app_debug'=>false,'app_trace'=>false];")

	findings := checkConfig(Site{Root: dir})

	if cfgHasID(findings, "ey_debug_enabled") {
		t.Fatalf("app_debug=false must not be flagged, got %+v", findings)
	}
}

func TestConfig_CleanDatabaseNoInjection(t *testing.T) {
	dir := t.TempDir()
	// A pure return-array database.php with credentials but no code sink.
	cfgWriteFile(t, filepath.Join(dir, "application", "database.php"),
		"<?php return ['type'=>'mysql','hostname'=>'127.0.0.1','database'=>'ey',"+
			"'username'=>'root','password'=>'"+cfgTestPassword+"','hostport'=>'3306'];")

	findings := checkConfig(Site{Root: dir})

	if cfgHasID(findings, "ey_config_injection") {
		t.Fatalf("clean database.php must not be flagged as injection, got %+v", findings)
	}
	// The live database.php is not a backup name, so nothing should fire at all.
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a clean live database.php, got %+v", findings)
	}
	cfgAssertNoSubstr(t, findings, cfgTestPassword)
}

func TestConfig_EmptyDirNoFindings(t *testing.T) {
	dir := t.TempDir()
	if findings := checkConfig(Site{Root: dir}); len(findings) != 0 {
		t.Fatalf("non-EyouCMS/empty dir must yield no findings, got %+v", findings)
	}
}
