package wordpress

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

// TestEvidenceSnippetsFlattenControlCharacters locks the M4.504a guard: evidence
// copied from site-controlled bytes (a core/root payload line, a media-directory
// .htaccess directive) must not carry control characters. NUL is the sharp case:
// encoding/json emits it as \u0000, which PostgreSQL jsonb rejects, so a single
// NUL appended to a webshell line made the center's event insert fail forever
// and the detection never persisted.
func TestEvidenceSnippetsFlattenControlCharacters(t *testing.T) {
	root := t.TempDir()
	site := Site{Root: root}
	coreTestWriteFile(t, filepath.Join(root, "wp-includes", "nul.php"),
		"<?php\n@eval(base64_decode($_POST['a'])); //\x00\x01\x7f\u0085\vtail\n")
	coreTestWriteFile(t, filepath.Join(root, "loader.php"), "<?php\nsystem($_GET['c']); //\x00\n")
	coreTestWriteFile(t, filepath.Join(root, "wp-content", "uploads", ".htaccess"),
		"AddHandler application/x-httpd-php .jpg \x00\x1b[31m\n")

	var findings []Finding
	findings = append(findings, checkCore(site)...)
	findings = append(findings, checkContent(site)...)
	want := map[string]string{
		"core_injection":        "obfuscated eval(decoder(...)) payload: @eval(base64_decode($_POST['a'])); //",
		"core_root_php":         "request input passed to a code/command sink: system($_GET['c']); //",
		"uploads_htaccess_exec": "AddHandler application/x-httpd-php .jpg",
	}
	c := New(Config{}, nil)
	seen := map[string]bool{}
	for _, f := range findings {
		prefix, tracked := want[f.ID]
		if !tracked {
			continue
		}
		seen[f.ID] = true
		stampSite(&f, site)
		event := c.event(f)
		evidence, _ := event.Data["evidence"].(string)
		for _, r := range evidence {
			if unicode.IsControl(r) {
				t.Fatalf("%s evidence carries control rune %U: %q", f.ID, r, evidence)
			}
		}
		if !strings.HasPrefix(evidence, prefix) {
			t.Fatalf("%s evidence lost the payload shape: %q", f.ID, evidence)
		}
		raw, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), `\u0000`) {
			t.Fatalf("%s event still encodes NUL: %s", f.ID, raw)
		}
	}
	for id := range want {
		if !seen[id] {
			t.Fatalf("detection %s disappeared; findings=%v", id, coreTestFindingIDs(findings))
		}
	}
}

func TestEvidenceSnippetHelpersFlattenEveryControlRune(t *testing.T) {
	if got := coreSnippet("r", "<?php\neval(x);\x00y\u009b\x7fz\n"); got != "r: eval(x); y  z" {
		t.Fatalf("coreSnippet = %q", got)
	}
	if got := uplSnippet(" \tAddType\x00application/x-httpd-php\r\n"); got != "AddType application/x-httpd-php" {
		t.Fatalf("uplSnippet = %q", got)
	}
	if got := uplSnippet("avatar.php.jpg"); got != "avatar.php.jpg" {
		t.Fatalf("uplSnippet changed a printable name: %q", got)
	}
}
