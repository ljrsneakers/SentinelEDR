package weblog

import (
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// Center weblog evidence view (migration 0058) bounds on Event.Data, mirrored
// here so a producer change that would make an event's evidence unreadable
// fails in the agent module.
const (
	centerWebLogQueryCap   = 8192
	centerWebLogRefererCap = 8192
	centerWebLogProtoCap   = 64
	centerWebLogDetailCap  = 32768
)

func evidenceEvent(t *testing.T, line string) model.Event {
	t.Helper()
	var got []model.Event
	New(Config{}, nil).handleLine(line, "", func(e model.Event) error { got = append(got, e); return nil })
	if len(got) != 1 {
		t.Fatalf("want exactly 1 attack event, got %d", len(got))
	}
	return got[0]
}

// detailTextUpperBound over-approximates PostgreSQL's jsonb::text length of the
// stored detail object: encoding/json escapes at least every character jsonb
// output escapes (plus HTML-sensitive runes and invalid UTF-8), and jsonb adds
// one space after each ':' and ','.
func detailTextUpperBound(t *testing.T, data map[string]any) int {
	t.Helper()
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("marshal detail: %v", err)
	}
	return len(b) + 2*len(data)
}

func TestEvidenceDetailFieldsStayWithinCenterViewBounds(t *testing.T) {
	ts := "[10/Oct/2026:13:55:36 +0800]"
	cases := map[string]string{
		"padded query": `45.9.148.99 - - ` + ts + ` "GET /s?q=` + strings.Repeat("A", 9000) +
			`%20union%20select%201 HTTP/1.1" 200 512 "-" "Mozilla/5.0"`,
		"padded referer": `45.9.148.99 - - ` + ts + ` "GET /index HTTP/1.1" 200 512 "http://x/?` +
			strings.Repeat("B", 9000) + `<script>" "Mozilla/5.0"`,
		"oversized protocol": `45.9.148.99 - - ` + ts + ` "GET /?id=1%20union%20select%201 HTTP/` +
			strings.Repeat("9", 100) + `" 400 0 "-" "Mozilla"`,
		// Apache logs a literal backslash as "\\": each field stays under the
		// per-field cap but doubles again under JSON escaping.
		"escape-heavy fields": `45.9.148.99 - - ` + ts + ` "GET /?q=` + strings.Repeat(`\\`, 4090) +
			`union%20select HTTP/1.1" 200 512 "` + strings.Repeat(`\\`, 4090) + `" "Mozilla"`,
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			e := evidenceEvent(t, line)
			query, _ := e.Data["query"].(string)
			referer, _ := e.Data["referer"].(string)
			proto, _ := e.Data["proto"].(string)
			if len(query) > centerWebLogQueryCap {
				t.Errorf("detail.query = %d bytes, exceeds center view cap %d", len(query), centerWebLogQueryCap)
			}
			if len(referer) > centerWebLogRefererCap {
				t.Errorf("detail.referer = %d bytes, exceeds center view cap %d", len(referer), centerWebLogRefererCap)
			}
			if len(proto) > centerWebLogProtoCap {
				t.Errorf("detail.proto = %d bytes, exceeds center view cap %d", len(proto), centerWebLogProtoCap)
			}
			if n := detailTextUpperBound(t, e.Data); n > centerWebLogDetailCap {
				t.Errorf("detail jsonb text ~%d bytes, exceeds center view cap %d", n, centerWebLogDetailCap)
			}
			// Classification ran on the full record, so the detection survives.
			if at, _ := e.Data["attack_type"].(string); at == "" || e.Title != "Web attack: "+at {
				t.Errorf("attack classification lost: title=%q data=%+v", e.Title, e.Data["attack_type"])
			}
		})
	}
}

func TestShortDetailFieldsAreKeptVerbatim(t *testing.T) {
	e := evidenceEvent(t, `45.9.148.99 - - [10/Oct/2026:13:55:36 +0800] "GET /item.php?id=1%20union%20select%201 HTTP/1.1" 200 512 "http://ref.example/p" "Mozilla/5.0"`)
	if got := e.Data["query"]; got != "id=1%20union%20select%201" {
		t.Errorf("query = %q, want verbatim", got)
	}
	if got := e.Data["referer"]; got != "http://ref.example/p" {
		t.Errorf("referer = %q, want verbatim", got)
	}
	if got := e.Data["proto"]; got != "HTTP/1.1" {
		t.Errorf("proto = %q, want verbatim", got)
	}
}

func TestCanonicalRemoteAddr(t *testing.T) {
	ipCases := map[string]string{
		"45.9.148.99":            "45.9.148.99",
		"::ffff:45.9.148.99":     "45.9.148.99",
		"::FFFF:45.9.148.99":     "45.9.148.99",
		"2A01:4F8:C17:1:0:0:0:1": "2a01:4f8:c17:1::1",
		"fe80::1%eth0":           "fe80::1",
	}
	for raw, want := range ipCases {
		got := canonicalRemoteAddr(raw)
		if got != want {
			t.Errorf("canonicalRemoteAddr(%q) = %q, want %q", raw, got, want)
		}
		// The center reader accepts a source IP only when it equals the
		// net.ParseIP canonical spelling.
		if ip := net.ParseIP(got); ip == nil || ip.String() != got {
			t.Errorf("canonicalRemoteAddr(%q) = %q is not reader-canonical", raw, got)
		}
	}
	for _, raw := range []string{"unix:", "proxy.example", "45.9.148.99, 10.0.0.1"} {
		if got := canonicalRemoteAddr(raw); got != raw {
			t.Errorf("non-IP peer %q rewritten to %q, want verbatim", raw, got)
		}
	}
	long := strings.Repeat("h", 5000)
	if got := canonicalRemoteAddr(long); len([]rune(got)) > maxFieldLen+1 {
		t.Errorf("non-IP peer not rune-capped: %d runes", len([]rune(got)))
	}
}

func TestMappedPeerEmittedInCanonicalForm(t *testing.T) {
	e := evidenceEvent(t, `::ffff:45.9.148.99 - - [10/Oct/2026:13:55:36 +0800] "GET /.env HTTP/1.1" 404 0 "-" "curl/8"`)
	if e.Entities["ip"] != "45.9.148.99" || e.TraceKey != "45.9.148.99" {
		t.Fatalf("ip entity %q / trace %q, want canonical 45.9.148.99", e.Entities["ip"], e.TraceKey)
	}
}
