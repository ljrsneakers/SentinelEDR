package cmsdbaudit

import (
	"strings"
	"testing"
)

func TestValidateAndFreezeTarget(t *testing.T) {
	valid := target{
		CMS: "wordpress", SiteRoot: "/www/wwwroot/example.test", Socket: "/run/mysqld/mysqld.sock",
		Database: "site_db", Username: "sentineledr_audit", Password: "secret-sentinel",
		TablePrefix: "wp_", ExpectedAdmins: []string{"owner"},
		ExpectedActivePlugins: []string{"akismet/akismet.php"},
	}
	got, err := validateAndFreezeTarget(valid)
	if err != nil {
		t.Fatalf("validateAndFreezeTarget() error = %v", err)
	}
	valid.ExpectedAdmins[0] = "mutated"
	if got.ExpectedAdmins[0] != "owner" {
		t.Fatal("validated target aliases caller-owned expected-admin slice")
	}

	tests := []struct {
		name   string
		mutate func(*target)
	}{
		{"cms", func(v *target) { v.CMS = "drupal" }},
		{"relative-root", func(v *target) { v.SiteRoot = "relative" }},
		{"relative-socket", func(v *target) { v.Socket = "mysql.sock" }},
		{"empty-password", func(v *target) { v.Password = "" }},
		{"nul-password", func(v *target) { v.Password = "bad\x00secret" }},
		{"prefix-injection", func(v *target) { v.TablePrefix = "wp`; DROP TABLE x;--" }},
		{"duplicate-admin", func(v *target) { v.ExpectedAdmins = []string{"owner", "owner"} }},
		{"eyou-plugin", func(v *target) { v.CMS = "eyoucms" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			value := valid
			value.ExpectedAdmins = []string{"owner"}
			value.ExpectedActivePlugins = []string{"akismet/akismet.php"}
			tt.mutate(&value)
			if _, err := validateAndFreezeTarget(value); err == nil || strings.Contains(err.Error(), "secret-sentinel") {
				t.Fatalf("validateAndFreezeTarget() error = %v, want fixed rejection", err)
			}
		})
	}
}

func TestValidateAndFreezeSnapshot(t *testing.T) {
	input := snapshot{
		Accounts:      []account{{ID: 2, Name: "editor", Role: "role:2", Enabled: true}, {ID: 1, Name: "admin", Role: "super_admin", Enabled: true}},
		ActivePlugins: []string{"z/z.php", "a/a.php"},
	}
	got, err := validateAndFreezeSnapshot(input)
	if err != nil {
		t.Fatalf("validateAndFreezeSnapshot() error = %v", err)
	}
	if got.Accounts[0].ID != 1 || got.ActivePlugins[0] != "a/a.php" {
		t.Fatalf("validated snapshot not canonicalized: %+v", got)
	}
	input.ActivePlugins[0] = "mutated"
	if got.ActivePlugins[1] != "z/z.php" {
		t.Fatal("validated snapshot aliases caller-owned plugin slice")
	}

	bad := []snapshot{
		{Accounts: []account{{ID: 0, Name: "admin", Role: "administrator", Enabled: true}}},
		{Accounts: []account{{ID: 1, Name: "admin\n", Role: "administrator", Enabled: true}}},
		{Accounts: []account{{ID: 1, Name: "admin", Role: "owner", Enabled: true}}},
		{Accounts: []account{{ID: 1, Name: "admin", Role: "administrator"}, {ID: 1, Name: "other", Role: "administrator"}}},
		{ActivePlugins: []string{"../escape.php"}},
		{ActivePlugins: []string{"a/a.php", "a/a.php"}},
	}
	for i, value := range bad {
		if _, err := validateAndFreezeSnapshot(value); err == nil {
			t.Fatalf("bad snapshot %d accepted", i)
		}
	}
}

func TestParseActivePlugins(t *testing.T) {
	got, err := parseActivePlugins(`a:2:{i:0;s:19:"akismet/akismet.php";i:1;s:9:"hello.php";}`)
	if err != nil {
		t.Fatalf("parseActivePlugins() error = %v", err)
	}
	if len(got) != 2 || got[0] != "akismet/akismet.php" || got[1] != "hello.php" {
		t.Fatalf("parseActivePlugins() = %#v", got)
	}
	for _, raw := range []string{
		`a:2:{i:1;s:9:"hello.php";i:0;s:19:"akismet/akismet.php";}`,
		`a:1:{i:0;s:10:"hello.php";}`,
		`a:2:{i:0;s:9:"hello.php";i:1;s:9:"hello.php";}`,
		`a:1:{i:0;s:13:"../escape.php";}`,
		`O:8:"stdClass":0:{}`,
	} {
		if _, err := parseActivePlugins(raw); err == nil {
			t.Fatalf("parseActivePlugins(%q) unexpectedly succeeded", raw)
		}
	}
}
