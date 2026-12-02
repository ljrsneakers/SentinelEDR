package sshkeys

import (
	"encoding/json"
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

func TestAKDisplayPathGolden(t *testing.T) {
	for _, tc := range evidencePathGolden {
		if got := akDisplayPath(tc.raw); got != tc.want {
			t.Fatalf("%s: akDisplayPath = %q (%d bytes), want %q", tc.name, got, len(got), tc.want)
		}
	}
}

func akWireText(t *testing.T, value string) string {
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

// TestSSHKeysEventPathEvidenceIsBounded covers key-file paths derived from a
// deep /etc/passwd home: the file entity, the path part of the target and the
// trace key are bounded together, and any "#…" suffix survives byte-for-byte.
func TestSSHKeysEventPathEvidenceIsBounded(t *testing.T) {
	deep := "/srv/" + strings.Repeat("Qx7fK2pLm9Zr4tV8/", 170) + ".ssh/authorized_keys"
	invalid := "/srv/" + strings.Repeat("\xff", 900) + "/.ssh/authorized_keys"
	const fp = "#SHA256:C/vSVcEUoU7Vh6eOCktBkg7YXOrVdjwWdHO07hpDbcI"
	cases := map[string]Finding{
		"deep file target": {ID: "ssh_authkeys_system_account", Category: "sshkey", Target: deep,
			Entities: map[string]string{"file": deep, "user": "svc"}},
		"deep key target": {ID: "ssh_root_key_unrestricted", Category: "sshkey", Target: deep + fp,
			Entities: map[string]string{"file": deep, "user": "root"}},
		"invalid key target": {ID: "ssh_forced_command_shell", Category: "sshkey", Target: invalid + fp,
			Entities: map[string]string{"file": invalid, "user": "svc"}},
		"control pam target": {ID: "pam_exec_module", Category: "pam", Target: "/etc/pam.d/a\nb#pam_exec:" + strings.Repeat("0", 64),
			Entities: map[string]string{"file": "/etc/pam.d/a\nb", "module": "pam_exec"}},
	}
	c := New(Config{}, nil)
	for name, f := range cases {
		e := c.event(f)
		file := akWireText(t, e.Entities["file"])
		rawTarget, _ := e.Data["target"].(string)
		target := akWireText(t, rawTarget)
		if file == "" || len(file) > akMaxDisplayPathBytes || !utf8.ValidString(file) ||
			!pathpkg.IsAbs(file) || pathpkg.Clean(file) != file || strings.ContainsFunc(file, unicode.IsControl) {
			t.Fatalf("%s: entity %q (%d bytes) violates the evidence path contract", name, file, len(file))
		}
		suffix := f.Target[len(f.Entities["file"]):]
		if file != akDisplayPath(f.Entities["file"]) || target != file+suffix || akWireText(t, e.TraceKey) != "sshkeys:"+target {
			t.Fatalf("%s: entity %q target %q trace %q disagree", name, file, target, e.TraceKey)
		}
		if !strings.HasSuffix(dedupKey(f), f.Target) {
			t.Fatalf("%s: de-dup key no longer uses the raw target", name)
		}
	}
}

func TestSSHKeysEventPathUnchangedForOrdinaryPath(t *testing.T) {
	raw := "/var/www/.ssh/authorized_keys"
	f := Finding{ID: "ssh_authkeys_system_account", Category: "sshkey", Target: raw,
		Entities: map[string]string{"file": raw, "user": "www-data"}}
	e := New(Config{}, nil).event(f)
	if e.Entities["file"] != raw || e.Data["target"] != raw || e.TraceKey != "sshkeys:"+raw {
		t.Fatalf("ordinary path changed: %#v", e)
	}
}
