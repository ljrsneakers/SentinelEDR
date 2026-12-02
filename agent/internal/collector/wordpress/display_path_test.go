package wordpress

import (
	"encoding/json"
	"fmt"
	pathpkg "path"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// evidencePathGolden is shared verbatim with the FIM, honeypot, process, network
// and EyouCMS collectors: every copy must render the same raw path to the same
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

func TestWPDisplayPathGolden(t *testing.T) {
	for _, tc := range evidencePathGolden {
		if got := wpDisplayPath(tc.raw); got != tc.want {
			t.Fatalf("%s: wpDisplayPath = %q (%d bytes), want %q", tc.name, got, len(got), tc.want)
		}
	}
}

// wpWireText returns a string as the Center sees it after the agent's JSON
// encoding (an invalid byte would surface there as a 3-byte U+FFFD).
func wpWireText(t *testing.T, value string) string {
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

// wpRequireEvidencePath mirrors the Center evidence-path reader (validFIMPath)
// plus the trace-key budget.
func wpRequireEvidencePath(t *testing.T, label, got string) {
	t.Helper()
	if got == "" || len(got) > wpMaxDisplayPathBytes || !utf8.ValidString(got) ||
		!pathpkg.IsAbs(got) || pathpkg.Clean(got) != got || strings.ContainsFunc(got, unicode.IsControl) {
		t.Fatalf("%s: %q (%d bytes) violates the evidence path contract", label, got, len(got))
	}
}

// TestWordPressEventPathEvidenceIsBounded is the M4.504a regression for the
// paths a WordPress finding emits: a deep uploads/ path is attacker-chosen, and
// before this bound an incompressible ~4 KB path made the trace key exceed the
// ix_events_trace B-tree limit (SQLSTATE 54000, redelivered forever), while
// invalid bytes tripled into a finding entity past the list's 8192-byte cap.
func TestWordPressEventPathEvidenceIsBounded(t *testing.T) {
	site := Site{Root: "/www/wwwroot/site.example", Version: "6.4.2"}
	deep := site.Root + "/wp-content/uploads"
	for i := 0; i < 15; i++ {
		deep += "/" + fmt.Sprintf("%02d", i) + strings.Repeat("Qx7fK2pLm9Zr4tV8", 15)
	}
	cases := []struct{ name, raw string }{
		{"incompressible length", deep + "/shell.php"},
		{"invalid utf8 expansion", site.Root + "/wp-content/uploads/" +
			strings.Repeat(strings.Repeat("\xff", 250)+"/", 15) + "shell.php"},
		{"control rune", site.Root + "/wp-content/uploads/2024/a\x01b\nc.php"},
	}
	c := New(Config{}, nil)
	for _, tc := range cases {
		f := uplPHPFinding(tc.raw)
		stampSite(&f, site)
		event := c.event(f)
		file := wpWireText(t, event.Entities["file"])
		wpRequireEvidencePath(t, tc.name, file)
		target, _ := event.Data["target"].(string)
		siteRoot, _ := event.Data["site"].(string)
		if file != wpDisplayPath(tc.raw) || wpWireText(t, target) != file ||
			wpWireText(t, event.TraceKey) != "wordpress:"+file {
			t.Fatalf("%s: file %q target %q trace %q disagree", tc.name, file, target, event.TraceKey)
		}
		if !strings.HasPrefix(file, siteRoot+"/") {
			t.Fatalf("%s: file %q left the emitted site root %q", tc.name, file, siteRoot)
		}
		// Detection identity keeps the raw path.
		if f.Target != tc.raw || dedupKey(f) != f.Category+"|"+f.ID+"|"+tc.raw {
			t.Fatalf("%s: raw identity changed: %q", tc.name, f.Target)
		}
	}
}

// TestWordPressRootLoaderFileNameMatchesEmittedTarget keeps the core_root_php
// filename aligned with the last element of the emitted target, which the
// Center evidence view compares byte for byte.
func TestWordPressRootLoaderFileNameMatchesEmittedTarget(t *testing.T) {
	requireLinuxInventoryTest(t) // control bytes are legal only in Linux file names
	root := t.TempDir()
	name := "load\x01er.php"
	coreTestWriteFile(t, filepath.Join(root, name), "<?php system($_GET['c']);\n")
	site := Site{Root: root}
	c := New(Config{}, nil)
	for _, f := range checkCore(site) {
		if f.ID != "core_root_php" {
			continue
		}
		stampSite(&f, site)
		event := c.event(f)
		filename, _ := event.Data["filename"].(string)
		if filename == name || filename != pathpkg.Base(event.Entities["file"]) {
			t.Fatalf("filename %q does not match emitted target %q", filename, event.Entities["file"])
		}
		return
	}
	t.Fatal("core_root_php finding missing")
}

func TestWordPressOrdinaryPathUnchanged(t *testing.T) {
	site := Site{Root: "/www/wwwroot/site.example", Version: "6.4.2"}
	raw := site.Root + "/wp-content/uploads/2026/10/shell.php"
	f := uplPHPFinding(raw)
	stampSite(&f, site)
	event := New(Config{}, nil).event(f)
	if event.Entities["file"] != raw || event.Data["target"] != raw || event.Data["site"] != site.Root ||
		event.TraceKey != "wordpress:"+raw {
		t.Fatalf("ordinary path changed: %#v", event)
	}
}
