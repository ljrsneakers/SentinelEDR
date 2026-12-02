package siteguard

import (
	"encoding/json"
	pathpkg "path"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// evidencePathGolden is shared verbatim with the FIM, honeypot, process and
// network collectors and the other B-group copies: every collector must render
// the same raw path to the same evidence text.
var evidencePathGolden = []struct {
	name, raw, want string
}{
	{"plain", "/var/www/html/index.php", "/var/www/html/index.php"},
	{"newline", "/var/www/a\nb.php", "/var/www/a�b.php"},
	{"c1 control", "/var/www/a\u0085b.php", "/var/www/a�b.php"},
	{"delete", "/var/www/a\x7f", "/var/www/a�"},
	{"invalid byte", "/var/www/a\xffb.php", "/var/www/a�b.php"},
	{"existing replacement rune", "/var/www/a�b", "/var/www/a�b"},
	{"exact budget", "/" + strings.Repeat("a", 2047), "/" + strings.Repeat("a", 2047)},
	{"over budget", "/" + strings.Repeat("a", 3000), "/" + strings.Repeat("a", 2044) + "…"},
	{"over budget on rune boundary", "/" + strings.Repeat("é", 1500), "/" + strings.Repeat("é", 1022) + "…"},
	{"invalid expansion", "/" + strings.Repeat("\xff", 1000), "/" + strings.Repeat("�", 681) + "…"},
	{"cut after separator", "/" + strings.Repeat("a", 2043) + "/" + strings.Repeat("b", 100), "/" + strings.Repeat("a", 2043) + "/…"},
}

func TestSGDisplayPathGolden(t *testing.T) {
	for _, tc := range evidencePathGolden {
		if got := sgDisplayPath(tc.raw); got != tc.want {
			t.Fatalf("%s: sgDisplayPath = %q (%d bytes), want %q", tc.name, got, len(got), tc.want)
		}
	}
}

func sgWireText(t *testing.T, value string) string {
	t.Helper()
	blob, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var decoded string
	if err := json.Unmarshal(blob, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

// TestSiteguardEventPathEvidenceIsBounded covers tenant-chosen symlink names
// (control character, invalid UTF-8) and an over-long vhost document root.
func TestSiteguardEventPathEvidenceIsBounded(t *testing.T) {
	root := "/www/wwwroot/c.example"
	cases := map[string]Finding{
		"control symlink": {ID: "cross_site_symlink", Category: catIsolation, Title: "Cross-site symlink",
			Target: root + "/ctl\nlink", Domain: "c.example", Peer: "e.example"},
		"invalid symlink": {ID: "cross_site_symlink", Category: catIsolation, Title: "Cross-site symlink",
			Target: root + "/" + strings.Repeat(strings.Repeat("\xff", 250)+"/", 4) + "l", Domain: "c.example", Peer: "e.example"},
		"long doc root": {ID: "nested_docroot", Category: catIsolation, Title: "Nested document root",
			Target: "/www/wwwroot/" + strings.Repeat("Qx7fK2pLm9Zr4tV8", 200), Domain: "d.example", Peer: "c.example"},
	}
	c := New(Config{}, nil)
	for name, f := range cases {
		e := c.event(f)
		file := sgWireText(t, e.Entities["file"])
		target, _ := e.Data["target"].(string)
		if file == "" || len(file) > sgMaxDisplayPathBytes || !utf8.ValidString(file) ||
			!pathpkg.IsAbs(file) || pathpkg.Clean(file) != file || strings.ContainsFunc(file, unicode.IsControl) {
			t.Fatalf("%s: entity %q (%d bytes) violates the evidence path contract", name, file, len(file))
		}
		if file != sgDisplayPath(f.Target) || sgWireText(t, target) != file || sgWireText(t, e.TraceKey) != "site:"+file {
			t.Fatalf("%s: entity %q target %q trace %q disagree", name, file, target, e.TraceKey)
		}
		if !strings.HasSuffix(dedupKey(f), f.Target) {
			t.Fatalf("%s: de-dup key no longer uses the raw target", name)
		}
	}
}

func TestSiteguardEventPathUnchangedForOrdinaryPath(t *testing.T) {
	c := New(Config{}, nil)
	f := Finding{ID: "cross_site_symlink", Category: catIsolation, Title: "Cross-site symlink",
		Target: "/www/wwwroot/c.example/peek", Domain: "c.example", Peer: "e.example"}
	e := c.event(f)
	if e.Entities["file"] != f.Target || e.Data["target"] != f.Target || e.TraceKey != "site:"+f.Target {
		t.Fatalf("ordinary path changed: %#v", e)
	}
	host := Finding{ID: "no_user_separation", Category: catOwnership, Title: "No per-site user separation", SystemUser: "www"}
	if e := c.event(host); e.TraceKey != "site:ownership:no_user_separation" || e.Entities["file"] != "" {
		t.Fatalf("host-level finding changed: %#v", e)
	}
}
