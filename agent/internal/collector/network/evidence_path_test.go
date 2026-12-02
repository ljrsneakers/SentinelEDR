package network

import (
	"encoding/json"
	pathpkg "path"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// evidencePathGolden is shared verbatim with the FIM, honeypot and process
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

// Executable-only cases, identical to the process collector's table.
var executablePathOmitted = []struct {
	name, raw, want string
}{
	{"empty", "", ""},
	{"relative", "tmp/evil", ""},
	{"memfd with parent component", "/memfd:a/../b", ""},
	{"memfd with double slash", "/memfd:a//b", ""},
	{"trailing space", "/tmp/evil ", ""},
	{"control shields trailing space", "/tmp/evil \x01", "/tmp/evil �"},
	{"newline component", "/tmp/x/\n/evil", "/tmp/x/�/evil"},
}

func TestNetworkEvidencePathGolden(t *testing.T) {
	for _, tc := range append(append([]struct{ name, raw, want string }{}, evidencePathGolden...), executablePathOmitted...) {
		if got := networkEvidencePath(tc.raw); got != tc.want {
			t.Fatalf("%s: networkEvidencePath = %q (%d bytes), want %q", tc.name, got, len(got), tc.want)
		}
	}
}

func networkWireText(t *testing.T, value string) string {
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

func requireNetworkEvidenceText(t *testing.T, label, value string, maxBytes int) {
	t.Helper()
	if len(value) > maxBytes || !utf8.ValidString(value) || strings.TrimSpace(value) != value ||
		strings.ContainsFunc(value, unicode.IsControl) {
		t.Fatalf("%s: %q violates the network evidence text contract", label, value)
	}
}

// TestNetworkEventEvidenceSurvivesHostileMetadata: the owning process chooses
// its comm and executable path, so a beaconing implant could otherwise make the
// Center evidence reader reject its event or make the event insert fail on the
// trace-key index.
func TestNetworkEventEvidenceSurvivesHostileMetadata(t *testing.T) {
	c := New(Config{ProcRoot: "/nonexistent-proc"}, nil)
	long := "/tmp/" + strings.Repeat("Qx7fK2pLm9Zr4tV8/", 170) + "evil"
	cases := []struct {
		name, comm, exe, wantComm, wantExe string
	}{
		{"c1 comm", "cu\u0085rl", "/usr/bin/curl", "curl", "/usr/bin/curl"},
		{"control shields space", "\x01 curl", "/usr/bin/curl", "curl", "/usr/bin/curl"},
		{"memfd exe", "b", "/memfd:a/../b", "b", ""},
		{"newline exe", "evil", "/tmp/x/\n/evil", "evil", "/tmp/x/�/evil"},
		{"long exe", "evil", long, "evil", networkEvidencePath(long)},
	}
	for _, tc := range cases {
		conn := ConnInfo{Proto: "tcp", LocalIP: "10.0.0.5", LocalPort: 40000, RemoteIP: "45.9.148.99",
			RemotePort: 4444, State: StateEstablished, UID: 1000, PID: 777, Comm: tc.comm, Exe: tc.exe}
		detections := classify(conn, map[int]bool{})
		if len(detections) == 0 {
			t.Fatalf("%s: detection lost", tc.name)
		}
		for _, d := range detections {
			event := c.event(conn, d)
			label := tc.name + "/" + d.ID
			if comm, _ := event.Data["comm"].(string); comm != tc.wantComm || event.Entities["process"] != tc.wantComm {
				t.Fatalf("%s: comm %q / %q, want %q", label, comm, event.Entities["process"], tc.wantComm)
			}
			requireNetworkEvidenceText(t, label+" comm", networkWireText(t, tc.wantComm), 256)
			exe, hasExe := event.Data["exe"].(string)
			if tc.wantExe == "" {
				if _, hasFile := event.Entities["file"]; hasExe || hasFile || event.TraceKey != "conn:45.9.148.99" {
					t.Fatalf("%s: omitted exe still exposed: %#v", label, event)
				}
				continue
			}
			wire := networkWireText(t, exe)
			requireNetworkEvidenceText(t, label+" exe", wire, networkMaxEvidencePathBytes)
			if exe != tc.wantExe || event.Entities["file"] != exe || event.TraceKey != exe ||
				!pathpkg.IsAbs(wire) || pathpkg.Clean(wire) != wire {
				t.Fatalf("%s: exe %q file %q trace %q, want %q", label, exe, event.Entities["file"], event.TraceKey, tc.wantExe)
			}
		}
	}
}

func TestNetworkCleanMetadataDropsAllControls(t *testing.T) {
	for raw, want := range map[string]string{
		"nginx":        "nginx",
		" \tnginx\n":   "nginx",
		"\x01 nc":      "nc",
		"cu\u0085rl":   "curl",
		"php\u009b":    "php",
		"inv\xffalid":  "inv�alid",
		"\u0085\u0085": "",
	} {
		if got := networkCleanMetadata(raw, 64); got != want {
			t.Fatalf("networkCleanMetadata(%q) = %q, want %q", raw, got, want)
		}
	}
}
