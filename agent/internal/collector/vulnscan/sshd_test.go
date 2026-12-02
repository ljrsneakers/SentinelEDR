package vulnscan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// sshdWriteConfig lays down root/etc/ssh/sshd_config with the given content and
// returns the root directory. It fails the test on any I/O error.
func sshdWriteConfig(t *testing.T, content string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "etc", "ssh")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sshd_config"), []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return root
}

// sshdIndexByID indexes findings by their stable rule ID for easy assertions.
func sshdIndexByID(findings []Finding) map[string]Finding {
	byID := make(map[string]Finding, len(findings))
	for _, f := range findings {
		byID[f.ID] = f
	}
	return byID
}

// sshdAssertInvariants checks the fields every finding must carry.
func sshdAssertInvariants(t *testing.T, findings []Finding) {
	t.Helper()
	for _, f := range findings {
		if f.Category != "ssh" {
			t.Errorf("finding %s: Category = %q, want \"ssh\"", f.ID, f.Category)
		}
		if f.Title == "" {
			t.Errorf("finding %s: Title is empty", f.ID)
		}
		if f.Target == "" {
			t.Errorf("finding %s: Target is empty", f.ID)
		}
	}
}

func TestSSHD_HardenedConfigNoFindings(t *testing.T) {
	root := sshdWriteConfig(t, `# Hardened sshd_config
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
Protocol 2
X11Forwarding no
GatewayPorts no
MaxAuthTries 3
`)

	findings := checkSSHD(root)
	if len(findings) != 0 {
		t.Fatalf("hardened config produced %d findings, want 0: %+v", len(findings), findings)
	}
}

func TestSSHD_WeakConfigFlagsRules(t *testing.T) {
	root := sshdWriteConfig(t, `PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes
Protocol 2,1
GatewayPorts yes
`)

	findings := checkSSHD(root)
	sshdAssertInvariants(t, findings)
	byID := sshdIndexByID(findings)

	want := map[string]model.Severity{
		"sshd_permit_root_login":      model.SevHigh,
		"sshd_password_auth":          model.SevMedium,
		"sshd_permit_empty_passwords": model.SevCritical,
		"sshd_protocol_1":             model.SevHigh,
		"sshd_gateway_ports":          model.SevMedium,
	}

	for id, sev := range want {
		f, ok := byID[id]
		if !ok {
			t.Errorf("expected finding %s not present", id)
			continue
		}
		if f.Severity != sev {
			t.Errorf("finding %s: Severity = %q, want %q", id, f.Severity, sev)
		}
	}
}

func TestSSHD_CaseInsensitiveAndComments(t *testing.T) {
	// Leading whitespace, mixed case keyword and value, plus a comment line that
	// must NOT be interpreted as a directive.
	root := sshdWriteConfig(t, `# PermitRootLogin no
  permitrootlogin   YES
`)

	findings := checkSSHD(root)
	byID := sshdIndexByID(findings)

	if _, ok := byID["sshd_permit_root_login"]; !ok {
		t.Fatalf("case-insensitive PermitRootLogin YES should be flagged, got %+v", findings)
	}
	// The commented "PermitRootLogin no" must not suppress or duplicate anything.
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
}

func TestSSHD_FirstOccurrenceWins(t *testing.T) {
	root := sshdWriteConfig(t, `PermitRootLogin no
PermitRootLogin yes
`)

	findings := checkSSHD(root)
	if _, ok := sshdIndexByID(findings)["sshd_permit_root_login"]; ok {
		t.Fatalf("first occurrence (no) should win; root login must not be flagged: %+v", findings)
	}
}

func TestSSHD_MaxAuthTriesThreshold(t *testing.T) {
	t.Run("high value flagged", func(t *testing.T) {
		root := sshdWriteConfig(t, "MaxAuthTries 10\n")
		f, ok := sshdIndexByID(checkSSHD(root))["sshd_max_auth_tries"]
		if !ok {
			t.Fatalf("MaxAuthTries 10 should be flagged")
		}
		if f.Severity != model.SevLow {
			t.Errorf("Severity = %q, want %q", f.Severity, model.SevLow)
		}
	})

	t.Run("low value not flagged", func(t *testing.T) {
		root := sshdWriteConfig(t, "MaxAuthTries 3\n")
		if _, ok := sshdIndexByID(checkSSHD(root))["sshd_max_auth_tries"]; ok {
			t.Fatalf("MaxAuthTries 3 should not be flagged")
		}
	})

	t.Run("unparseable ignored", func(t *testing.T) {
		root := sshdWriteConfig(t, "MaxAuthTries notanumber\n")
		if _, ok := sshdIndexByID(checkSSHD(root))["sshd_max_auth_tries"]; ok {
			t.Fatalf("unparseable MaxAuthTries should be ignored")
		}
	})
}

func TestSSHD_MissingFileReturnsNil(t *testing.T) {
	root := t.TempDir() // no etc/ssh at all
	if findings := checkSSHD(root); findings != nil {
		t.Fatalf("missing config should return nil, got %+v", findings)
	}
}

func TestSSHD_EqualsSeparator(t *testing.T) {
	// OpenSSH accepts '=' (with optional surrounding spaces) as the keyword/value
	// delimiter, so `Key=value` and `Key = value` must parse exactly like
	// `Key value`. A scanner that split on whitespace alone would drop the first
	// form entirely and mis-read the second, silently passing a weak host.
	root := sshdWriteConfig(t, "PermitRootLogin=yes\nPasswordAuthentication = yes\n")

	byID := sshdIndexByID(checkSSHD(root))
	if _, ok := byID["sshd_permit_root_login"]; !ok {
		t.Errorf("PermitRootLogin=yes (no spaces) should be flagged")
	}
	if _, ok := byID["sshd_password_auth"]; !ok {
		t.Errorf("PasswordAuthentication = yes (spaced '=') should be flagged")
	}
}

func TestSSHD_IncludeDropIn(t *testing.T) {
	// writeDropIn lays down a *.conf under etc/ssh/sshd_config.d.
	writeDropIn := func(root, name, content string) {
		t.Helper()
		dir := filepath.Join(root, "etc", "ssh", "sshd_config.d")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir drop-in dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write drop-in %s: %v", name, err)
		}
	}

	t.Run("drop-in supplies a weak setting", func(t *testing.T) {
		// Stock Ubuntu/Debian layout: the main file only Includes the drop-in
		// directory and the real settings live in a *.conf, so a weak directive
		// there must be picked up.
		root := sshdWriteConfig(t, "Include /etc/ssh/sshd_config.d/*.conf\n")
		writeDropIn(root, "99-weak.conf", "PermitRootLogin yes\n")

		if _, ok := sshdIndexByID(checkSSHD(root))["sshd_permit_root_login"]; !ok {
			t.Fatalf("PermitRootLogin yes in an Include'd drop-in should be flagged")
		}
	})

	t.Run("drop-in at the Include position beats a later main line", func(t *testing.T) {
		// The Include appears FIRST (as in stock configs), so the drop-in's value
		// takes the Include's position and wins over a later main-file line —
		// sshd's first-occurrence-wins. The drop-in disables root login; the later
		// main line re-enabling it must NOT override.
		root := sshdWriteConfig(t, "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n")
		writeDropIn(root, "10-harden.conf", "PermitRootLogin no\n")

		if _, ok := sshdIndexByID(checkSSHD(root))["sshd_permit_root_login"]; ok {
			t.Fatalf("drop-in PermitRootLogin no precedes the later main line; must not be flagged")
		}
	})

	t.Run("main line before the Include wins", func(t *testing.T) {
		// A keyword set in the main file BEFORE the Include beats the drop-in.
		root := sshdWriteConfig(t, "PermitRootLogin no\nInclude /etc/ssh/sshd_config.d/*.conf\n")
		writeDropIn(root, "99-weak.conf", "PermitRootLogin yes\n")

		if _, ok := sshdIndexByID(checkSSHD(root))["sshd_permit_root_login"]; ok {
			t.Fatalf("main-file PermitRootLogin no precedes the Include; must not be flagged")
		}
	})
}

// TestSSHD_QuotedValueParses locks in that sshd's argument tokenizer, which
// strips a surrounding double-quote pair from a scalar argument, is mirrored by
// the config reader (M4.446a). `PermitRootLogin "yes"` enables direct root login
// on the running daemon, so it must be flagged; a quoted numeric MaxAuthTries
// must still parse as a number; and a quoted "no" must, after unquoting, stay
// unflagged. A reader that compared the raw `"yes"` (quotes intact) against "yes"
// went blind to the (valid) hardening violation.
func TestSSHD_QuotedValueParses(t *testing.T) {
	t.Run("quoted yes flags root login", func(t *testing.T) {
		root := sshdWriteConfig(t, "PermitRootLogin \"yes\"\n")
		if _, ok := sshdIndexByID(checkSSHD(root))["sshd_permit_root_login"]; !ok {
			t.Fatalf("PermitRootLogin \"yes\" (quoted) must be flagged")
		}
	})

	t.Run("quoted equals form flags empty passwords", func(t *testing.T) {
		root := sshdWriteConfig(t, "PermitEmptyPasswords=\"yes\"\n")
		if _, ok := sshdIndexByID(checkSSHD(root))["sshd_permit_empty_passwords"]; !ok {
			t.Fatalf("PermitEmptyPasswords=\"yes\" (quoted) must be flagged")
		}
	})

	t.Run("quoted numeric MaxAuthTries parses", func(t *testing.T) {
		root := sshdWriteConfig(t, "MaxAuthTries \"10\"\n")
		if _, ok := sshdIndexByID(checkSSHD(root))["sshd_max_auth_tries"]; !ok {
			t.Fatalf("MaxAuthTries \"10\" (quoted) must parse and be flagged")
		}
	})

	t.Run("quoted no stays unflagged", func(t *testing.T) {
		// The mirror: quotes stripped, value is "no", so the rule must NOT fire.
		root := sshdWriteConfig(t, "PermitRootLogin \"no\"\n")
		if _, ok := sshdIndexByID(checkSSHD(root))["sshd_permit_root_login"]; ok {
			t.Fatalf("PermitRootLogin \"no\" (quoted) must NOT be flagged")
		}
	})
}
