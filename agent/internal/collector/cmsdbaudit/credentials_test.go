package cmsdbaudit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadTargetStrictEnvelope(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "target.json")
	raw := `{"cms":"wordpress","site_root":"/www/wwwroot/example.test","socket":"/run/mysqld/mysqld.sock","database":"site_db","username":"audit","password":"secret-sentinel","table_prefix":"wp_","expected_admins":["owner"],"expected_active_plugins":["akismet/akismet.php"]}`
	if err := os.WriteFile(filename, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filename, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadTarget(filename)
	if err != nil {
		t.Fatalf("loadTarget() error = %v", err)
	}
	if got.Password != "secret-sentinel" || got.CMS != "wordpress" {
		t.Fatalf("loadTarget() = %+v", got)
	}

	bad := []string{
		strings.Replace(raw, `"cms":"wordpress"`, `"cms":"wordpress","cms":"eyoucms"`, 1),
		raw + `{}`,
		strings.Replace(raw, `"table_prefix":"wp_"`, `"table_prefix":"wp_;DROP"`, 1),
		strings.Replace(raw, `"password":"secret-sentinel"`, `"password":""`, 1),
		`null`,
	}
	for i, value := range bad {
		if err := os.WriteFile(filename, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadTarget(filename); err == nil || strings.Contains(err.Error(), "secret-sentinel") {
			t.Fatalf("bad credential %d error = %v, want fixed rejection", i, err)
		}
	}
}
