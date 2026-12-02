package honeypot

import (
	"encoding/json"
	pathpkg "path"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// evidencePathGolden is shared verbatim with the FIM, process and network
// collectors: all four must render the same raw path to the same evidence text.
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

func TestHPDisplayPathGolden(t *testing.T) {
	for _, tc := range evidencePathGolden {
		if got := hpDisplayPath(tc.raw); got != tc.want {
			t.Fatalf("%s: hpDisplayPath = %q (%d bytes), want %q", tc.name, got, len(got), tc.want)
		}
	}
}

func hpWireText(t *testing.T, value string) string {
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

// TestHoneypotEventPathEvidenceIsBounded covers intruder-chosen names: the
// Center honeypot reader rejects control characters and the trace-key index
// rejects long incompressible keys, so the event text must use the bounded form
// while Finding.Target keeps the raw identity.
func TestHoneypotEventPathEvidenceIsBounded(t *testing.T) {
	c := New(Config{Dirs: []string{"/srv/honeypot"}}, nil)
	raws := []string{
		"/srv/honeypot/drop\n.sh",
		"/srv/honeypot/dr\u0085op.sh",
		"/srv/honeypot/" + strings.Repeat(strings.Repeat("\xff", 250)+"/", 4) + strings.Repeat("\xfe", 250),
		"/srv/honeypot/" + strings.Repeat("Qx7fK2pLm9Zr4tV8/", 160) + "x",
	}
	for _, raw := range raws {
		decoy := Decoy{Path: raw, Kind: hpInferKind(raw), Size: 5, MTimeUnix: 1_760_000_000}
		old := decoy
		old.Size = 1
		read := decoy
		read.ATimeUnix = decoy.ATimeUnix + 10
		findings := []Finding{
			watNewFinding(raw, decoy), watWriteFinding(raw, old, decoy),
			watReadFinding(raw, decoy, read), watDeleteFinding(raw, decoy),
		}
		want := hpDisplayPath(raw)
		for _, f := range findings {
			if f.Target != raw {
				t.Fatalf("%s: Target %q lost the raw identity", f.ID, f.Target)
			}
			event := c.event(f)
			file := hpWireText(t, event.Entities["file"])
			if file != want || event.TraceKey != "honeypot:"+want || len(file) > hpMaxDisplayPathBytes ||
				!utf8.ValidString(file) || strings.ContainsFunc(file, unicode.IsControl) ||
				!pathpkg.IsAbs(file) || pathpkg.Clean(file) != file {
				t.Fatalf("%s: file %q trace %q violates the evidence contract", f.ID, file, event.TraceKey)
			}
			if !strings.Contains(event.Message, want) || strings.ContainsAny(event.Message, "\n\u0085") {
				t.Fatalf("%s: message %q does not use the evidence path", f.ID, event.Message)
			}
		}
	}
}
