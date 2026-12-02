package eyoucms

import (
	"encoding/json"
	"fmt"
	pathpkg "path"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// evidencePathGolden is shared verbatim with the FIM, honeypot, process, network
// and WordPress collectors: every copy must render the same raw path to the same
// evidence text so the Center keeps correlating events for one file by path.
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

func TestEyDisplayPathGolden(t *testing.T) {
	for _, tc := range evidencePathGolden {
		if got := eyDisplayPath(tc.raw); got != tc.want {
			t.Fatalf("%s: eyDisplayPath = %q (%d bytes), want %q", tc.name, got, len(got), tc.want)
		}
	}
}

func eyWireText(t *testing.T, value string) string {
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

// TestEyouCMSEventPathEvidenceIsBounded is the M4.504a regression for the
// paths an EyouCMS finding emits: an incompressible deep uploads/ path pushed
// the "eyoucms:" trace key past the ix_events_trace B-tree limit (SQLSTATE
// 54000, redelivered forever) and invalid bytes tripled a finding entity past
// the list's 8192-byte cap.
func TestEyouCMSEventPathEvidenceIsBounded(t *testing.T) {
	site := Site{Root: "/www/wwwroot/ey.example", Version: "V1.6.5"}
	deep := site.Root + "/uploads"
	for i := 0; i < 15; i++ {
		deep += "/" + fmt.Sprintf("%02d", i) + strings.Repeat("Qx7fK2pLm9Zr4tV8", 15)
	}
	cases := []struct{ name, raw string }{
		{"incompressible length", deep + "/shell.php"},
		{"invalid utf8 expansion", site.Root + "/uploads/" + strings.Repeat(strings.Repeat("\xff", 250)+"/", 15) + "shell.php"},
		{"control rune", site.Root + "/uploads/a\x01b\nc.php"},
	}
	c := New(Config{}, nil)
	for _, tc := range cases {
		f := uplFinding("ey_uploads_php", "Executable PHP in static upload directory", "d", "critical", tc.raw, "e")
		stampSite(&f, site)
		event := c.event(f)
		file := eyWireText(t, event.Entities["file"])
		if file == "" || len(file) > eyMaxDisplayPathBytes || !utf8.ValidString(file) || !pathpkg.IsAbs(file) ||
			pathpkg.Clean(file) != file || strings.ContainsFunc(file, unicode.IsControl) {
			t.Fatalf("%s: %q (%d bytes) violates the evidence path contract", tc.name, file, len(file))
		}
		target, _ := event.Data["target"].(string)
		siteRoot, _ := event.Data["site"].(string)
		if file != eyDisplayPath(tc.raw) || eyWireText(t, target) != file ||
			eyWireText(t, event.TraceKey) != "eyoucms:"+file || !strings.HasPrefix(file, siteRoot+"/") {
			t.Fatalf("%s: file %q target %q trace %q site %q disagree", tc.name, file, target, event.TraceKey, siteRoot)
		}
		if f.Target != tc.raw || dedupKey(f) != f.Category+"|"+f.ID+"|"+tc.raw {
			t.Fatalf("%s: raw identity changed: %q", tc.name, f.Target)
		}
	}
}

func TestEyouCMSOrdinaryPathUnchanged(t *testing.T) {
	site := Site{Root: "/www/wwwroot/ey.example", Version: "V1.6.5"}
	raw := site.Root + "/uploads/2026/shell.php"
	f := uplFinding("ey_uploads_php", "Executable PHP in static upload directory", "d", "critical", raw, "e")
	stampSite(&f, site)
	event := New(Config{}, nil).event(f)
	if event.Entities["file"] != raw || event.Data["target"] != raw || event.Data["site"] != site.Root ||
		event.TraceKey != "eyoucms:"+raw {
		t.Fatalf("ordinary path changed: %#v", event)
	}
}
