package persist

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"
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

func TestPersistDisplayPathGolden(t *testing.T) {
	for _, tc := range evidencePathGolden {
		if got := persistDisplayPath(tc.raw); got != tc.want {
			t.Fatalf("%s: persistDisplayPath = %q (%d bytes), want %q", tc.name, got, len(got), tc.want)
		}
	}
}

func persistWireText(t *testing.T, value string) string {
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

// TestPersistEventPathEvidenceIsReadable covers planted cron/profile.d names with
// a control character or invalid UTF-8: the file entity, the path part of the
// target and the trace key carry the same evidence path and keep "#L<n>".
func TestPersistEventPathEvidenceIsReadable(t *testing.T) {
	c := New(Config{}, nil)
	for name, raw := range map[string]string{
		"control":      "/etc/cron.d/m4503\nctl",
		"invalid utf8": "/etc/cron.d/" + strings.Repeat("\xff", 250),
	} {
		f := jobFinding("cron_command", "cron_persistence", "Scheduled cron job runs a malicious command", raw, 7, "download piped into a shell")
		e := c.event(f)
		file := persistWireText(t, e.Entities["file"])
		rawTarget, _ := e.Data["target"].(string)
		target := persistWireText(t, rawTarget)
		if file != persistDisplayPath(raw) || strings.ContainsFunc(file, unicode.IsControl) ||
			target != file+"#L7" || persistWireText(t, e.TraceKey) != "persist:"+target {
			t.Fatalf("%s: entity %q target %q trace %q disagree", name, file, target, e.TraceKey)
		}
		if !strings.HasSuffix(dedupKey(f), raw+"#L7") {
			t.Fatalf("%s: de-dup key no longer uses the raw target", name)
		}
	}
}

func TestPersistAccountTargetUnchanged(t *testing.T) {
	f := Finding{ID: "rogue_uid0", Category: "account", Title: "Root-equivalent account (UID 0)",
		Target: "account:hacker", Entities: map[string]string{"file": "/etc/passwd", "user": "hacker"}}
	e := New(Config{}, nil).event(f)
	if e.Data["target"] != "account:hacker" || e.TraceKey != "persist:account:hacker" ||
		e.Entities["file"] != "/etc/passwd" || e.Entities["user"] != "hacker" {
		t.Fatalf("account finding changed: %#v", e)
	}
}
