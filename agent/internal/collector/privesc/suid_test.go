package privesc

import (
	"io/fs"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// suidFindingByTarget runs suidAudit and indexes the result by target for concise
// assertions. A target absent from the map produced no finding (the desired outcome
// for an allowlisted binary in a standard path).
func suidFindingByTarget(files []privFile) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range suidAudit(files) {
		out[f.Target] = f
	}
	return out
}

func TestSuidAuditClassification(t *testing.T) {
	files := []privFile{
		{Path: "/usr/bin/sudo", Mode: 0o755 | fs.ModeSetuid},        // allowlisted setuid -> silent
		{Path: "/usr/local/bin/weird", Mode: 0o755 | fs.ModeSetuid}, // unexpected setuid -> high
		{Path: "/usr/bin/bash", Mode: 0o755 | fs.ModeSetuid},        // setuid shell -> critical
		{Path: "/usr/bin/python3.11", Mode: 0o755 | fs.ModeSetuid},  // setuid python (prefix) -> critical
		{Path: "/tmp/rootbash", Mode: 0o755 | fs.ModeSetuid},        // setuid in /tmp -> critical
		{Path: "/usr/bin/wall", Mode: 0o755 | fs.ModeSetgid},        // allowlisted setgid -> silent
		{Path: "/usr/local/bin/foo", Mode: 0o755 | fs.ModeSetgid},   // unexpected setgid -> medium
		{Path: "/home/u/tool", Mode: 0o755 | fs.ModeSetgid},         // setgid in /home -> high
	}
	got := suidFindingByTarget(files)

	// Allowlisted, standard path -> no finding.
	if _, ok := got["/usr/bin/sudo"]; ok {
		t.Error("/usr/bin/sudo (allowlisted setuid) should be silent")
	}
	if _, ok := got["/usr/bin/wall"]; ok {
		t.Error("/usr/bin/wall (allowlisted setgid) should be silent")
	}

	want := []struct {
		target string
		id     string
		sev    model.Severity
		attack string
	}{
		{"/usr/local/bin/weird", "suid_unexpected", model.SevHigh, attackSUIDUnexpected},
		{"/usr/bin/bash", "suid_shell", model.SevCritical, attackSUIDSuspicious},
		{"/usr/bin/python3.11", "suid_shell", model.SevCritical, attackSUIDSuspicious},
		{"/tmp/rootbash", "suid_suspicious_path", model.SevCritical, attackSUIDSuspicious},
		{"/usr/local/bin/foo", "sgid_unexpected", model.SevMedium, attackSGIDUnexpected},
		{"/home/u/tool", "sgid_suspicious_path", model.SevHigh, attackSGIDUnexpected},
	}
	for _, w := range want {
		f, ok := got[w.target]
		if !ok {
			t.Errorf("%s: expected a finding, got none", w.target)
			continue
		}
		if f.ID != w.id {
			t.Errorf("%s: ID = %q, want %q", w.target, f.ID, w.id)
		}
		if f.Severity != w.sev {
			t.Errorf("%s: Severity = %q, want %q", w.target, f.Severity, w.sev)
		}
		if f.AttackType != w.attack {
			t.Errorf("%s: AttackType = %q, want %q", w.target, f.AttackType, w.attack)
		}
	}
}

// TestSuidAuditLocationAware pins the location-aware allowlist: an allowlisted
// basename silences a privileged binary ONLY when it sits in a standard system
// location. The same name relocated to a non-standard directory (a rename-and-drop
// evasion — /opt/vendor/sudo) must still surface, while a genuine helper shipped
// under a versioned subtree (/usr/lib/policykit-1/...) stays silent.
func TestSuidAuditLocationAware(t *testing.T) {
	files := []privFile{
		// allowlisted setuid name, but relocated outside a standard dir -> flagged
		{Path: "/opt/vendor/sudo", Mode: 0o755 | fs.ModeSetuid},
		// allowlisted setuid helper under a standard versioned subtree -> silent
		{Path: "/usr/lib/policykit-1/polkit-agent-helper-1", Mode: 0o755 | fs.ModeSetuid},
		// allowlisted setgid name relocated outside a standard dir -> flagged
		{Path: "/opt/vendor/crontab", Mode: 0o755 | fs.ModeSetgid},
	}
	got := suidFindingByTarget(files)

	if _, ok := got["/usr/lib/policykit-1/polkit-agent-helper-1"]; ok {
		t.Error("allowlisted helper in a standard /usr/lib subtree should be silent")
	}

	want := []struct {
		target string
		id     string
		sev    model.Severity
		attack string
	}{
		{"/opt/vendor/sudo", "suid_unexpected", model.SevHigh, attackSUIDUnexpected},
		{"/opt/vendor/crontab", "sgid_unexpected", model.SevMedium, attackSGIDUnexpected},
	}
	for _, w := range want {
		f, ok := got[w.target]
		if !ok {
			t.Errorf("%s: expected a finding (allowlisted name outside a standard location), got none", w.target)
			continue
		}
		if f.ID != w.id {
			t.Errorf("%s: ID = %q, want %q", w.target, f.ID, w.id)
		}
		if f.Severity != w.sev {
			t.Errorf("%s: Severity = %q, want %q", w.target, f.Severity, w.sev)
		}
		if f.AttackType != w.attack {
			t.Errorf("%s: AttackType = %q, want %q", w.target, f.AttackType, w.attack)
		}
	}
}

// TestSuStandardLocation exercises the standard-location predicate directly across
// canonical dirs, versioned helper subtrees, and non-standard drop sites.
func TestSuStandardLocation(t *testing.T) {
	in := []string{
		"/usr/bin/sudo", "/bin/su", "/usr/sbin/x", "/sbin/y",
		"/usr/local/bin/z", "/usr/local/sbin/w",
		"/usr/libexec/openssh/ssh-keysign",
		"/usr/lib/policykit-1/polkit-agent-helper-1",
		"/lib64/dbus-1/dbus-daemon-launch-helper",
	}
	for _, p := range in {
		if !suStandardLocation(p) {
			t.Errorf("suStandardLocation(%q) = false, want true", p)
		}
	}
	out := []string{
		"/opt/vendor/sudo", "/home/u/sudo", "/tmp/sudo",
		"/usr/binfoo/sudo",  // must NOT match /usr/bin as a prefix (dir compare, not prefix)
		"/usr/lib64extra/x", // must NOT match /usr/lib64 tree by loose prefix
	}
	for _, p := range out {
		if suStandardLocation(p) {
			t.Errorf("suStandardLocation(%q) = true, want false", p)
		}
	}
}

// TestSuidAuditSetuidWins verifies a file carrying BOTH setuid and setgid is judged
// by its higher-risk setuid bit and produces exactly one finding.
func TestSuidAuditSetuidWins(t *testing.T) {
	files := []privFile{{Path: "/opt/app/helper", Mode: 0o755 | fs.ModeSetuid | fs.ModeSetgid}}
	findings := suidAudit(files)
	if len(findings) != 1 {
		t.Fatalf("both-bit file produced %d findings, want 1", len(findings))
	}
	if findings[0].ID != "suid_unexpected" {
		t.Errorf("ID = %q, want suid_unexpected (setuid branch wins)", findings[0].ID)
	}
	if findings[0].Data["setgid"] != true {
		t.Errorf("Data[setgid] = %v, want true (both bits recorded)", findings[0].Data["setgid"])
	}
}

func TestSuSuspiciousPath(t *testing.T) {
	suspicious := []string{
		"/tmp/x", "/var/tmp/x", "/dev/shm/x",
		"/home/u/x", "/root/x",
		"/www/wwwroot/site/app", "/var/www/html/x", "/srv/www/x",
		"/mnt/disk/x", "/media/usb/x",
		"/opt/.hidden/backdoor", // hidden dir segment
		"/usr/lib/.x/tool",      // hidden dir segment mid-path
	}
	for _, p := range suspicious {
		if _, ok := suSuspiciousPath(p); !ok {
			t.Errorf("suSuspiciousPath(%q) = false, want true", p)
		}
	}
	clean := []string{
		"/usr/bin/sudo", "/bin/ping", "/sbin/mount",
		"/opt/app/helper", "/usr/local/bin/foo",
		"/tmpfoo/x", // must NOT match the /tmp prefix (segment-aware)
	}
	for _, p := range clean {
		if reason, ok := suSuspiciousPath(p); ok {
			t.Errorf("suSuspiciousPath(%q) = true (%q), want false", p, reason)
		}
	}
}

func TestModeString(t *testing.T) {
	cases := []struct {
		mode fs.FileMode
		want string
	}{
		{0o644, "0644"},
		{0o755 | fs.ModeSetuid, "4755"},
		{0o755 | fs.ModeSetgid, "2755"},
		{0o777 | fs.ModeSticky, "1777"},
		{0o755 | fs.ModeSetuid | fs.ModeSetgid, "6755"},
	}
	for _, tc := range cases {
		if got := modeString(tc.mode); got != tc.want {
			t.Errorf("modeString(%v) = %q, want %q", tc.mode, got, tc.want)
		}
	}
}

func TestSuIsShell(t *testing.T) {
	yes := []string{"bash", "sh", "python", "python2", "python3", "python3.11", "perl", "env", "find", "vim"}
	for _, b := range yes {
		if !suIsShell(b) {
			t.Errorf("suIsShell(%q) = false, want true", b)
		}
	}
	no := []string{"sudo", "mount", "ping", "helper", "myapp", "chsh"}
	for _, b := range no {
		if suIsShell(b) {
			t.Errorf("suIsShell(%q) = true, want false", b)
		}
	}
}

// TestSuIsShellVersionedInterpreters is the M3.29a regression: setuid interpreters
// whose on-disk name carries a version suffix (php8.1, ruby3.0, perl5.36, lua5.4,
// tclsh8.6 — the real ELF names on stock distros, since the unversioned name is an
// alternatives symlink discovery never follows) must be treated as shells, exactly
// like the already-handled python family. Names that merely share an interpreter
// prefix but are not versioned interpreters (phpize, luac5.4, php-fpm, python3-config)
// must NOT match, so the version-suffix anchor does not over-fire.
func TestSuIsShellVersionedInterpreters(t *testing.T) {
	yes := []string{
		"php", "php8.1", "php7.4",
		"perl", "perl5.36", "perl5.30",
		"ruby", "ruby3.0", "ruby2.7",
		"lua", "lua5.4",
		"tclsh", "tclsh8.6",
		"python", "python3.11",
	}
	for _, b := range yes {
		if !suIsShell(b) {
			t.Errorf("suIsShell(%q) = false, want true (versioned interpreter is a setuid escalator)", b)
		}
	}
	no := []string{
		"phpize", "phpdbg", "php-fpm", "luatex", "luac5.4",
		"python3-config", "perldoc", "rubygems",
	}
	for _, b := range no {
		if suIsShell(b) {
			t.Errorf("suIsShell(%q) = true, want false (not a versioned interpreter)", b)
		}
	}
}

// TestSuidAuditVersionedInterpreterCritical pins the end-to-end classification: a
// setuid versioned interpreter in a standard path is the critical suid_shell finding,
// not the high suid_unexpected band it fell into before M3.29a.
func TestSuidAuditVersionedInterpreterCritical(t *testing.T) {
	files := []privFile{
		{Path: "/usr/bin/php8.1", Mode: 0o755 | fs.ModeSetuid},
		{Path: "/usr/bin/ruby3.0", Mode: 0o755 | fs.ModeSetuid},
		{Path: "/usr/bin/perl5.36", Mode: 0o755 | fs.ModeSetuid},
	}
	got := suidFindingByTarget(files)
	for _, target := range []string{"/usr/bin/php8.1", "/usr/bin/ruby3.0", "/usr/bin/perl5.36"} {
		f, ok := got[target]
		if !ok {
			t.Errorf("%s: expected a finding, got none", target)
			continue
		}
		if f.ID != "suid_shell" || f.Severity != model.SevCritical || f.AttackType != attackSUIDSuspicious {
			t.Errorf("%s: got ID=%q sev=%q attack=%q, want suid_shell/critical/%s",
				target, f.ID, f.Severity, f.AttackType, attackSUIDSuspicious)
		}
	}
}

func TestSuBasename(t *testing.T) {
	if got := suBasename("/usr/bin/x"); got != "x" {
		t.Errorf("suBasename slash = %q, want x", got)
	}
	if got := suBasename(`a\b\c`); got != "c" {
		t.Errorf("suBasename backslash = %q, want c", got)
	}
}
