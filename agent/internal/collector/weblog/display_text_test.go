package weblog

import (
	"math/rand"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/sentineledr/agent/internal/model"
)

// evidencePathGolden is shared verbatim with the FIM, honeypot, process and
// network collectors and the other B-group copies; wlDisplayText applies the
// same algorithm to a log field, so it must render each input identically.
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

func TestWLDisplayTextGolden(t *testing.T) {
	for _, tc := range evidencePathGolden {
		if got := wlDisplayText(tc.raw); got != tc.want {
			t.Fatalf("%s: wlDisplayText = %q (%d bytes), want %q", tc.name, got, len(got), tc.want)
		}
	}
}

// TestNonIPPeerTraceKeyIsBounded logs a peer field written unescaped (a
// forwarding header chosen by the client): 1100 runes of incompressible CJK
// text, an invalid-byte run and a control character. The trace key and ip
// entity stay equal, valid UTF-8, control-free and within the display budget.
func TestNonIPPeerTraceKeyIsBounded(t *testing.T) {
	r := rand.New(rand.NewSource(4503))
	var cjk strings.Builder
	for i := 0; i < 1100; i++ {
		cjk.WriteRune(rune(0x4E00 + r.Intn(0x5000)))
	}
	for name, peer := range map[string]string{
		"incompressible cjk": cjk.String(),
		"invalid bytes":      strings.Repeat("\xff", 1000),
		"control":            "proxy\x01name",
	} {
		var got []model.Event
		line := peer + ` - - [10/Oct/2026:13:55:36 +0800] "GET /.env HTTP/1.1" 404 0 "-" "curl/8"`
		New(Config{}, nil).handleLine(line, "", func(e model.Event) error { got = append(got, e); return nil })
		if len(got) != 1 {
			t.Fatalf("%s: want one event, got %d", name, len(got))
		}
		e := got[0]
		if e.TraceKey != e.Entities["ip"] || len(e.TraceKey) > wlMaxDisplayTextBytes ||
			!utf8.ValidString(e.TraceKey) || strings.ContainsFunc(e.TraceKey, unicode.IsControl) {
			t.Fatalf("%s: trace %q (%d bytes) / ip %q not bounded", name, e.TraceKey, len(e.TraceKey), e.Entities["ip"])
		}
	}
}
