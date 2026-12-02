package privesc

import (
	"encoding/json"
	"io/fs"
	"math/rand"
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

func TestPEDisplayPathGolden(t *testing.T) {
	for _, tc := range evidencePathGolden {
		if got := peDisplayPath(tc.raw); got != tc.want {
			t.Fatalf("%s: peDisplayPath = %q (%d bytes), want %q", tc.name, got, len(got), tc.want)
		}
	}
}

// wireText returns a string as the Center sees it after the agent's JSON
// encoding (an invalid byte would surface there as a 3-byte U+FFFD).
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

func deepPath(prefix string, levels int, component func() string) string {
	p := prefix
	for i := 0; i < levels; i++ {
		p += "/" + component()
	}
	return p + "/s"
}

// TestPrivescEventPathEvidenceIsBounded plants the self-owned setuid shapes any
// local account can create under /tmp and checks the event fields the Center
// indexes (trace key), lists (entity <= 8192 B) and validates (no control rune,
// target == entity, trace == "vuln:"+entity), while detection still runs on the
// raw path.
func TestPrivescEventPathEvidenceIsBounded(t *testing.T) {
	r := rand.New(rand.NewSource(4503))
	noise := func() string {
		const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		b := make([]byte, 250)
		for i := range b {
			b[i] = alphabet[r.Intn(len(alphabet))]
		}
		return string(b)
	}
	cases := map[string]string{
		"incompressible depth":   deepPath("/tmp/x", 11, noise),
		"invalid utf8 expansion": deepPath("/tmp/x", 11, func() string { return strings.Repeat("\xff", 250) }),
		"control character":      "/tmp/x/a\nb",
	}
	c := New(Config{}, nil)
	for name, raw := range cases {
		findings := suidAudit([]privFile{{Path: raw, Mode: 0o755 | fs.ModeSetuid}})
		if len(findings) != 1 || findings[0].ID != "suid_suspicious_path" {
			t.Fatalf("%s: want one suid_suspicious_path finding, got %+v", name, findings)
		}
		f := findings[0]
		e := c.event(f)
		file := wireText(t, e.Entities["file"])
		target, _ := e.Data["target"].(string)
		if file == "" || len(file) > peMaxDisplayPathBytes || !utf8.ValidString(file) ||
			!pathpkg.IsAbs(file) || pathpkg.Clean(file) != file || strings.ContainsFunc(file, unicode.IsControl) {
			t.Fatalf("%s: entity %q (%d bytes) violates the evidence path contract", name, file, len(file))
		}
		if file != peDisplayPath(raw) || wireText(t, target) != file || wireText(t, e.TraceKey) != "vuln:"+file {
			t.Fatalf("%s: entity %q target %q trace %q disagree", name, file, target, e.TraceKey)
		}
		if !strings.HasPrefix(file, "/tmp/") || f.Data["path_reason"] != "a world-writable temporary directory" {
			t.Fatalf("%s: path class lost: %q / %v", name, file, f.Data["path_reason"])
		}
		// Detection and de-dup identity keep the raw path.
		if f.Target != raw || !strings.HasSuffix(dedupKey(f), raw) {
			t.Fatalf("%s: raw identity changed", name)
		}
	}
}

func TestPrivescEventPathUnchangedForOrdinaryPath(t *testing.T) {
	raw := "/usr/local/sbin/m4503-helper"
	f := suidAudit([]privFile{{Path: raw, Mode: 0o755 | fs.ModeSetuid}})[0]
	e := New(Config{}, nil).event(f)
	if e.Entities["file"] != raw || e.Data["target"] != raw || e.TraceKey != "vuln:"+raw {
		t.Fatalf("ordinary path changed: %#v", e)
	}
}
