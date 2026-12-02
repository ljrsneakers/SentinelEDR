package privesc

import "testing"

// invariants_test.go pins a handful of cross-table structural invariants that the
// privesc classifiers rely on but that no single behavioural test exercises
// directly. Each of these currently holds only by careful construction of the
// package-level allow/deny sets; a future edit that quietly violates one would
// silently corrupt a classification (misrate a legit binary, or — worse — blind
// the collector to a whole finding class) without failing any existing test.
// These characterization tests make such drift fail loudly, in the spirit of the
// supervisor characterization pass (zero production change, tests only).

// TestSuidAllowDisjointFromShellSet guards the ordering assumption in
// suClassifySUID: the setuid-interpreter/shell rule (critical suid_shell) is
// evaluated BEFORE the allowlist silence. If a basename were on BOTH suidAllow and
// the shell set (bare suShells or a versioned-interpreter family), a legitimately
// setuid-root distribution binary would be reported as a critical backdoor on every
// clean host — a false-positive flood. No stock allowlisted binary is an
// interpreter/shell, so the two sets must stay disjoint.
func TestSuidAllowDisjointFromShellSet(t *testing.T) {
	for base := range suidAllow {
		if suIsShell(base) {
			t.Errorf("suidAllow basename %q is also classified as a shell/interpreter; "+
				"suClassifySUID would rate this legit setuid binary critical suid_shell on every host", base)
		}
	}
	// Symmetric intent for setgid: an sgidAllow basename that is a shell is not
	// mis-rated (suClassifySGID has no shell rule), but a shell has no business in
	// the setgid allowlist either — flag it so the baseline stays auditable.
	for base := range sgidAllow {
		if suShells[base] {
			t.Errorf("sgidAllow basename %q is a shell/interpreter; unexpected in the setgid baseline", base)
		}
	}
}

// TestCapDangerousBenignDisjoint guards capAudit's three-way split
// (dangerous / benign / unexpected). capFilterUnexpected treats "dangerous OR
// benign" as the excluded middle; if a capability sat in BOTH sets the split would
// be incoherent (capFilterDangerous would still surface it, but the intent that a
// cap has exactly one tier would be broken and the benign-silence path could mask
// it). The two tiers must be disjoint.
func TestCapDangerousBenignDisjoint(t *testing.T) {
	for name := range capDangerous {
		if capBenign[name] {
			t.Errorf("capability %q is in both capDangerous and capBenign; tiers must be disjoint", name)
		}
	}
}

// TestCapTierNamesAreDecodable guards against a typo in the danger/benign tables:
// every name they list must be a name decodeCaps can actually emit (a value in
// capNames). A misspelled entry like "cap_setuidx" would sit inert in the danger
// set — a decoded "cap_setuid" would never match it — silently downgrading a
// root-granting capability to "unexpected"/medium. Pin that every tier name is a
// real, decodable capability name.
func TestCapTierNamesAreDecodable(t *testing.T) {
	known := make(map[string]bool, len(capNames))
	for _, name := range capNames {
		known[name] = true
	}
	for name := range capDangerous {
		if !known[name] {
			t.Errorf("capDangerous name %q is not a decodable capability name (not in capNames); it can never match a decoded cap", name)
		}
	}
	for name := range capBenign {
		if !known[name] {
			t.Errorf("capBenign name %q is not a decodable capability name (not in capNames)", name)
		}
	}
}

// TestSudoTagBoundaryNoPasswdIsNotPasswd is the highest-stakes invariant here.
// sudoParseGrant skips any grant where BOTH NOPASSWD: and PASSWD: tags appear
// (order-sensitive, not modelled). "NOPASSWD" contains "PASSWD" as a substring, so
// sudoContainsTag MUST require a tag-word boundary before the needle — otherwise a
// pure "NOPASSWD: ALL" grant would look like it also carries a PASSWD: tag, the
// mixed-tag guard would fire, and the collector would silently miss EVERY
// passwordless-root grant on the host. Pin the boundary directly.
func TestSudoTagBoundaryNoPasswdIsNotPasswd(t *testing.T) {
	if sudoContainsTag("NOPASSWD: ALL", "PASSWD") {
		t.Fatal("sudoContainsTag matched PASSWD inside NOPASSWD; the mixed-tag guard would skip every pure-NOPASSWD root grant")
	}
	if !sudoContainsTag("NOPASSWD: ALL", "NOPASSWD") {
		t.Fatal("sudoContainsTag failed to find NOPASSWD in a NOPASSWD grant")
	}
	if !sudoContainsTag("PASSWD: /bin/ls", "PASSWD") {
		t.Fatal("sudoContainsTag failed to find a standalone PASSWD tag")
	}
	// A genuinely mixed list must still be detected as carrying both.
	mixed := "NOPASSWD: /bin/a, PASSWD: /bin/b"
	carriesBoth := sudoContainsTag(mixed, "NOPASSWD") && sudoContainsTag(mixed, "PASSWD")
	if !carriesBoth {
		t.Fatal("sudoContainsTag missed a genuinely mixed NOPASSWD/PASSWD list; the order-sensitive guard would not engage")
	}
}
