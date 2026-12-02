package fim

import (
	"encoding/json"
	pathpkg "path"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/sentineledr/agent/internal/model"
)

// evidencePathGolden is shared verbatim with the honeypot, process and network
// collectors: all four must render the same raw path to the same evidence text
// so the Center keeps correlating events for one file by path.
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

func TestFIMDisplayPathGolden(t *testing.T) {
	for _, tc := range evidencePathGolden {
		if got := fimDisplayPath(tc.raw); got != tc.want {
			t.Fatalf("%s: fimDisplayPath = %q (%d bytes), want %q", tc.name, got, len(got), tc.want)
		}
	}
}

// requireEvidencePath mirrors the Center FIM/webshell/honeypot reader contract
// (validFIMPath) plus the trace-key budget.
func requireEvidencePath(t *testing.T, label, got string) {
	t.Helper()
	if got == "" || len(got) > fimMaxDisplayPathBytes || !utf8.ValidString(got) ||
		!pathpkg.IsAbs(got) || pathpkg.Clean(got) != got || strings.ContainsFunc(got, unicode.IsControl) {
		t.Fatalf("%s: %q (%d bytes) violates the evidence path contract", label, got, len(got))
	}
}

// wireText returns a string as the Center sees it after the agent's JSON
// encoding (invalid bytes would surface there as U+FFFD expansions).
func wireText(t *testing.T, value string) string {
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

func TestFIMEventPathEvidenceIsBounded(t *testing.T) {
	c := New(Config{Extensions: []string{".php"}}, nil)
	cases := []struct {
		name, raw string
		sensitive bool
	}{
		{"newline", "/var/www/x\ny.php", true},
		{"c1 control", "/var/www/x\u0085y.txt", false},
		{"invalid utf8 expansion", "/var/www/" + strings.Repeat(strings.Repeat("\xff", 250)+"/", 11) + "z.php", true},
		{"incompressible length", "/var/www/" + strings.Repeat("Qx7fK2pLm9Zr4tV8", 180) + ".txt", false},
	}
	for _, tc := range cases {
		cur := Entry{Path: tc.raw, Size: 1, Mode: 0o644, Inode: 9, MTimeUnix: 1_760_000_000}
		for _, op := range []string{opAdded, opModified, opAttr, opDeleted} {
			event := c.diffEvent(op, cur, cur, nil)
			label := tc.name + "/" + op
			file := wireText(t, event.Entities["file"])
			requireEvidencePath(t, label, file)
			if file != fimDisplayPath(tc.raw) || wireText(t, event.TraceKey) != file {
				t.Fatalf("%s: file %q trace %q, want both %q", label, file, event.TraceKey, fimDisplayPath(tc.raw))
			}
			if !strings.HasPrefix(event.Message, file+" ") || strings.ContainsAny(event.Message, "\n\u0085") {
				t.Fatalf("%s: message %q does not use the evidence path", label, event.Message)
			}
			// Sensitivity is still decided on the raw path.
			if got := event.Data["sensitive"] == true; got != tc.sensitive {
				t.Fatalf("%s: sensitive = %v, want %v", label, got, tc.sensitive)
			}
		}
	}
}

func TestFIMEventPathUnchangedForOrdinaryPath(t *testing.T) {
	c := New(Config{Extensions: []string{".php"}}, nil)
	raw := "/www/wwwroot/site/wp-content/uploads/2026/10/shell.php"
	event := c.diffEvent(opAdded, Entry{Path: raw, Size: 1, Mode: 0o644, Inode: 9}, Entry{}, nil)
	if event.Entities["file"] != raw || event.TraceKey != raw || event.Message != raw+" created" ||
		event.Type != model.EventFIM || event.Title != "New sensitive file created" {
		t.Fatalf("ordinary path changed: %#v", event)
	}
}
