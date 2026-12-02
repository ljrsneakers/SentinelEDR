package sshkeys

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// uniqueBlob is a distinctive fake base64 key body. Every redaction assertion
// checks this substring never reaches an emitted event: it stands in for the
// secret-adjacent raw key blob that must always be replaced by a fingerprint.
const uniqueBlob = "AAAAC3NzaC1lZDI1NTE5AAAAIUNIQUEKEYBLOBMARKER00000000000000000000000"

// akWrite lays down a fixture file under root/rel, creating parent dirs. It fails
// the test loudly on any I/O error, since a broken fixture makes assertions
// meaningless.
func akWrite(t *testing.T, root, rel, content string) string {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

// akFind returns the first finding with the given ID, or ok=false.
func akFind(findings []Finding, id string) (Finding, bool) {
	for _, f := range findings {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

// akCount counts findings with the given ID.
func akCount(findings []Finding, id string) int {
	n := 0
	for _, f := range findings {
		if f.ID == id {
			n++
		}
	}
	return n
}

func TestAuthorizedKeys_SystemAccountKey(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd",
		"root:x:0:0:root:/root:/bin/bash\n"+
			"backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"+
			"alice:x:1000:1000:Alice:/home/alice:/bin/bash\n")
	akWrite(t, root, "var/backups/.ssh/authorized_keys",
		"ssh-ed25519 "+uniqueBlob+" COMMENT_SECRET_6e1\n")

	findings := checkAuthorizedKeys(root)
	f, ok := akFind(findings, "ssh_authkeys_system_account")
	if !ok {
		t.Fatalf("expected ssh_authkeys_system_account, got %+v", findings)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("severity = %q, want high", f.Severity)
	}
	if f.Category != "sshkey" {
		t.Errorf("category = %q, want sshkey", f.Category)
	}
	if f.Entities["user"] != "backup" {
		t.Errorf("user = %q, want backup", f.Entities["user"])
	}
	if f.Data["technique"] != "T1098.004" {
		t.Errorf("technique = %v, want T1098.004", f.Data["technique"])
	}
	assertNoBlob(t, f)
	if strings.Contains(f.Evidence, "COMMENT_SECRET_6e1") {
		t.Errorf("evidence leaks the key comment: %q", f.Evidence)
	}
}

func TestAuthorizedKeys_NormalUserNotFlaggedAsSystem(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd",
		"root:x:0:0:root:/root:/bin/bash\n"+
			"alice:x:1000:1000:Alice:/home/alice:/bin/bash\n")
	// alice has a normal restricted key: no system-account, no unrestricted-root.
	akWrite(t, root, "home/alice/.ssh/authorized_keys",
		"from=\"10.0.0.0/8\" ssh-ed25519 "+uniqueBlob+" alice@laptop\n")

	if f, ok := akFind(checkAuthorizedKeys(root), "ssh_authkeys_system_account"); ok {
		t.Fatalf("normal login user should not be flagged: %+v", f)
	}
}

func TestAuthorizedKeys_ForcedCommandShell(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	akWrite(t, root, "root/.ssh/authorized_keys",
		"command=\"API_TOKEN=FORCED_SECRET_8b2 /bin/bash\",no-pty ssh-rsa "+uniqueBlob+" root@backdoor\n")

	findings := checkAuthorizedKeys(root)
	f, ok := akFind(findings, "ssh_forced_command_shell")
	if !ok {
		t.Fatalf("expected ssh_forced_command_shell, got %+v", findings)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("severity = %q, want high", f.Severity)
	}
	if strings.Contains(f.Detail, "FORCED_SECRET_8b2") || strings.Contains(f.Evidence, "FORCED_SECRET_8b2") {
		t.Errorf("finding leaks the forced-command value: detail=%q evidence=%q", f.Detail, f.Evidence)
	}
	// A forced-command key is restricted, so it must NOT also fire the
	// unrestricted-root rule.
	if _, ok := akFind(findings, "ssh_root_key_unrestricted"); ok {
		t.Errorf("forced-command key should not also be flagged unrestricted")
	}
	assertNoBlob(t, f)
}

func TestAuthorizedKeys_LegitimateForcedCommandNotFlagged(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	// A real rsync-only forced command with spaces in the value.
	akWrite(t, root, "root/.ssh/authorized_keys",
		"command=\"/usr/bin/rrsync /srv/backup\",no-pty,no-agent-forwarding ssh-ed25519 "+uniqueBlob+" backup@host\n")

	findings := checkAuthorizedKeys(root)
	if _, ok := akFind(findings, "ssh_forced_command_shell"); ok {
		t.Errorf("a locked rrsync command must not be flagged as a shell")
	}
	if _, ok := akFind(findings, "ssh_root_key_unrestricted"); ok {
		t.Errorf("a command=-restricted key must not be flagged unrestricted")
	}
}

func TestAuthorizedKeys_UnrestrictedRootKey(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	akWrite(t, root, "root/.ssh/authorized_keys",
		"ssh-ed25519 "+uniqueBlob+" ops@laptop\n"+
			"from=\"192.0.2.1\" ssh-ed25519 QUJDMTIzUkVTVFJJQ1RFRA== admin@jump\n")

	findings := checkAuthorizedKeys(root)
	if n := akCount(findings, "ssh_root_key_unrestricted"); n != 1 {
		t.Fatalf("expected exactly 1 unrestricted-root finding, got %d (%+v)", n, findings)
	}
	f, _ := akFind(findings, "ssh_root_key_unrestricted")
	if f.Severity != model.SevMedium {
		t.Errorf("severity = %q, want medium", f.Severity)
	}
	assertNoBlob(t, f)
}

func TestAuthorizedKeys_Redaction(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd",
		"svc:x:40:40:svc:/var/lib/svc:/usr/sbin/nologin\n")
	akWrite(t, root, "var/lib/svc/.ssh/authorized_keys",
		"ssh-ed25519 "+uniqueBlob+" svc@planted\n")

	// Drive the full collector so the assertion covers the actually-emitted event.
	c := New(Config{Root: root}, nil)
	var events []model.Event
	c.scan(func(e model.Event) error { events = append(events, e); return nil })

	if len(events) == 0 {
		t.Fatal("expected at least one emitted event")
	}
	for _, e := range events {
		if eventContains(e, uniqueBlob) {
			t.Fatalf("raw key blob leaked into event: %+v", e)
		}
		// The redacted fingerprint must be present instead.
		if fp, _ := e.Data["fingerprint"].(string); fp != "" && !strings.HasPrefix(fp, "SHA256:") {
			t.Errorf("fingerprint %q is not an OpenSSH SHA256 digest", fp)
		}
	}
	// Fingerprint of the key must not simply echo the blob.
	fp := akFingerprint(uniqueBlob)
	if strings.Contains(fp, uniqueBlob) || !strings.HasPrefix(fp, "SHA256:") {
		t.Errorf("fingerprint %q leaks or malforms", fp)
	}
}

func TestAuthorizedKeys_WritableTamper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not represented on windows")
	}
	root := t.TempDir()
	akWrite(t, root, "etc/passwd", "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n")
	keyPath := akWrite(t, root, "home/alice/.ssh/authorized_keys",
		"ssh-ed25519 "+uniqueBlob+" alice@laptop\n")
	if err := os.Chmod(keyPath, 0o666); err != nil {
		t.Fatalf("chmod key: %v", err)
	}

	f, ok := akFind(checkAuthorizedKeys(root), "ssh_authkeys_writable")
	if !ok {
		t.Fatalf("expected ssh_authkeys_writable for world-writable key file")
	}
	if f.Severity != model.SevHigh {
		t.Errorf("severity = %q, want high", f.Severity)
	}

	// A 0600 key file must not be flagged.
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("chmod key back: %v", err)
	}
	if _, ok := akFind(checkAuthorizedKeys(root), "ssh_authkeys_writable"); ok {
		t.Errorf("0600 key file should not be flagged writable")
	}
}

func TestAuthorizedKeys_WritableSSHDirTamper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not represented on windows")
	}
	root := t.TempDir()
	akWrite(t, root, "etc/passwd", "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n")
	keyPath := akWrite(t, root, "home/alice/.ssh/authorized_keys",
		"ssh-ed25519 "+uniqueBlob+" alice@laptop\n")
	if err := os.Chmod(filepath.Dir(keyPath), 0o777); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}

	if _, ok := akFind(checkAuthorizedKeys(root), "ssh_sshdir_writable"); !ok {
		t.Fatalf("expected ssh_sshdir_writable for world-writable .ssh dir")
	}
}

func TestAuthorizedKeys_AuthorizedKeysFileOverride(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd",
		"svc:x:40:40:svc:/var/lib/svc:/usr/sbin/nologin\n")
	// Override adds a non-default key filename; the collector must honour it.
	akWrite(t, root, "etc/ssh/sshd_config",
		"# hardening handled by vulnscan; we only read the key-file location\n"+
			"AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys_extra\n")
	akWrite(t, root, "var/lib/svc/.ssh/authorized_keys_extra",
		"ssh-ed25519 "+uniqueBlob+" svc@planted\n")

	f, ok := akFind(checkAuthorizedKeys(root), "ssh_authkeys_system_account")
	if !ok {
		t.Fatalf("override key file not honoured; no finding produced")
	}
	if !strings.HasSuffix(f.Target, "authorized_keys_extra") {
		t.Errorf("finding target = %q, want the overridden key file", f.Target)
	}
}

func TestAuthorizedKeys_AbsoluteOverridePath(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	akWrite(t, root, "etc/ssh/sshd_config",
		"AuthorizedKeysFile /etc/ssh/authkeys/%u\n")
	akWrite(t, root, "etc/ssh/authkeys/root",
		"command=\"/bin/bash -i\" ssh-rsa "+uniqueBlob+" root@backdoor\n")

	f, ok := akFind(checkAuthorizedKeys(root), "ssh_forced_command_shell")
	if !ok {
		t.Fatalf("absolute AuthorizedKeysFile override not honoured")
	}
	if !strings.Contains(f.Target, "authkeys/root") && !strings.Contains(f.Target, "authkeys\\root") {
		t.Errorf("target = %q, want the absolute override path", f.Target)
	}
}

func TestAuthorizedKeys_MalformedNoPanicNoFinding(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd",
		"root:x:0:0:root:/root:/bin/bash\n"+
			"garbage line without enough fields\n"+
			"weird:x:notanumber:0:x:/root:/bin/bash\n")
	akWrite(t, root, "root/.ssh/authorized_keys",
		"# only a comment\n"+
			"\n"+
			"this is not a key line at all\n"+
			"ssh-ed25519\n") // keytype with no blob -> skipped

	// Must not panic; a comment/blank/malformed-only file yields no key findings.
	findings := checkAuthorizedKeys(root)
	for _, f := range findings {
		if f.Category != "sshkey" {
			t.Errorf("unexpected finding category %q", f.Category)
		}
	}
	if _, ok := akFind(findings, "ssh_root_key_unrestricted"); ok {
		t.Errorf("no valid key present; should not flag unrestricted root key")
	}
}

func TestAuthorizedKeys_MissingReturnsNil(t *testing.T) {
	root := t.TempDir()
	if got := checkAuthorizedKeys(root); got != nil {
		t.Fatalf("empty root should return nil, got %+v", got)
	}
	// passwd present but no key files anywhere -> still nil.
	akWrite(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	if got := checkAuthorizedKeys(root); got != nil {
		t.Fatalf("no key files should return nil, got %+v", got)
	}
}

func TestParseKeyLine_OptionsWithSpaces(t *testing.T) {
	k, ok := akParseKeyLine(`command="/usr/bin/logger hi there",no-pty ssh-ed25519 ` + uniqueBlob + ` note@host`)
	if !ok {
		t.Fatal("expected a parsed key")
	}
	if k.keyType != "ssh-ed25519" {
		t.Errorf("keyType = %q, want ssh-ed25519", k.keyType)
	}
	if k.command != "/usr/bin/logger hi there" {
		t.Errorf("command = %q, want the full quoted value", k.command)
	}
	if !k.restricted {
		t.Errorf("a command= key must be marked restricted")
	}
	if k.comment != "note@host" {
		t.Errorf("comment = %q, want note@host", k.comment)
	}
	if strings.Contains(akKeyEvidence(k), uniqueBlob) {
		t.Errorf("evidence leaks the raw blob: %q", akKeyEvidence(k))
	}
}

// TestParseOptions_NonASCIINoPanic locks the fix for an attacker-triggerable
// slice-bounds panic. strings.ToLower is not length-preserving ('Ⱥ' U+023A is
// 2 bytes but lower-cases to 'ⱥ' U+2C65, 3 bytes), so the pre-fix code — which
// took a byte offset from the lower-cased copy and sliced the original options
// string — could index past the end of that string and panic. Because
// authorized_keys is parsed for every user in /etc/passwd, an unprivileged user
// could plant such a line in their own ~/.ssh/authorized_keys and crash the
// root-run scanner on every scan, permanently blinding the SSH-key + PAM backdoor
// detector for the whole host. akParseOptions must extract command= correctly and
// never panic, regardless of multibyte content preceding the marker.
func TestParseOptions_NonASCIINoPanic(t *testing.T) {
	cases := []struct {
		name string
		opts string
		want string // expected extracted command value
	}{
		// Exact repro from the audit: two 'Ⱥ' before command="" panicked [15:14].
		{"expanding runes, empty command", "ȺȺcommand=\"\"", ""},
		{"expanding rune, real command", "environment=\"Ⱥ\",command=\"/bin/id\"", "/bin/id"},
		{"expanding runes, spaced command", "ȾȾcommand=\"/x y\",no-pty", "/x y"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd, restricted := akParseOptions(tc.opts) // must not panic
			if cmd != tc.want {
				t.Errorf("command = %q, want %q", cmd, tc.want)
			}
			if !restricted {
				t.Errorf("a command= option must mark the key restricted")
			}
		})
	}
}

// TestParseKeyLine_NonASCIIOptionsNoPanic drives the panic-triggering shape
// through the top-level line parser exactly as checkAuthorizedKeys would, proving
// a hostile authorized_keys line yields a sane, redacted key instead of crashing
// gather() (and it still never surfaces the raw blob).
func TestParseKeyLine_NonASCIIOptionsNoPanic(t *testing.T) {
	line := `ȺȺcommand="" ssh-ed25519 ` + uniqueBlob + ` u@h`
	k, ok := akParseKeyLine(line) // must not panic
	if !ok {
		t.Fatal("expected the hostile line to still parse")
	}
	if k.keyType != "ssh-ed25519" {
		t.Errorf("keyType = %q, want ssh-ed25519", k.keyType)
	}
	if !k.restricted {
		t.Error("a command= key must be marked restricted")
	}
	if strings.Contains(akKeyEvidence(k), uniqueBlob) {
		t.Errorf("evidence leaks the raw blob: %q", akKeyEvidence(k))
	}
}

// TestIndexFold locks akIndexFold's contract: ASCII-case-insensitive, and always
// returning an offset valid for indexing the ORIGINAL (possibly multibyte) string
// — the property that makes the slice in akParseOptions panic-proof.
func TestIndexFold(t *testing.T) {
	cases := []struct {
		s, sub string
		want   int
	}{
		{"command=\"x\"", "command=\"", 0},
		{"COMMAND=\"x\"", "command=\"", 0}, // case-folded
		{"env,Command=\"x\"", "command=\"", 4},
		{"ȺȺcommand=\"\"", "command=\"", 4}, // offset skips the 4 raw bytes of two 2-byte runes
		{"no-match-here", "command=\"", -1},
		{"", "command=\"", -1},
	}
	for _, tc := range cases {
		if got := akIndexFold(tc.s, tc.sub); got != tc.want {
			t.Errorf("akIndexFold(%q, %q) = %d, want %d", tc.s, tc.sub, got, tc.want)
		}
		// The returned offset must always be a legal slice bound on s.
		if got := akIndexFold(tc.s, tc.sub); got >= 0 {
			_ = tc.s[got:] // would panic if akIndexFold ever returned an out-of-range index
		}
	}
}

func TestIsNoLogin(t *testing.T) {
	cases := map[string]bool{
		"/usr/sbin/nologin": true,
		"/sbin/nologin":     true,
		"/bin/false":        true,
		"":                  true,
		"/bin/sync":         true,
		"/bin/bash":         false,
		"/usr/bin/zsh":      false,
	}
	for shell, want := range cases {
		if got := akIsNoLogin(shell); got != want {
			t.Errorf("akIsNoLogin(%q) = %v, want %v", shell, got, want)
		}
	}
}

// TestSplitOptions locks the quote-aware options/keytype boundary used by
// akParseKeyLine (the M3.27a fix). Each case gives the raw line and the expected
// (opts, rest) split. The quoted cases are the security-relevant ones: whitespace
// inside a "…" value must not end the options field, and an escaped \" must not
// toggle quoting.
func TestSplitOptions(t *testing.T) {
	cases := []struct {
		name, line, opts, rest string
	}{
		{"no options", "ssh-ed25519 AAAA user@h", "", "ssh-ed25519 AAAA user@h"},
		{"no options ecdsa", "ecdsa-sha2-nistp256 AAAA u@h", "", "ecdsa-sha2-nistp256 AAAA u@h"},
		{"simple option", "no-pty ssh-rsa AAAA c", "no-pty", "ssh-rsa AAAA c"},
		{"quoted spaces", `command="a b c" ssh-rsa AAAA c`, `command="a b c"`, "ssh-rsa AAAA c"},
		{"quoted keytype-looking word", `command="x ecdsa-sha2-nistp256; y" ssh-rsa AAAA c`, `command="x ecdsa-sha2-nistp256; y"`, "ssh-rsa AAAA c"},
		{"two quoted options", `environment="A B",from="10.0.0.0/8" ssh-ed25519 AAAA c`, `environment="A B",from="10.0.0.0/8"`, "ssh-ed25519 AAAA c"},
		{"escaped quote in value", `command="a\"b c" ssh-rsa AAAA c`, `command="a\"b c"`, "ssh-rsa AAAA c"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts, rest := akSplitOptions(tc.line)
			if opts != tc.opts {
				t.Errorf("opts = %q, want %q", opts, tc.opts)
			}
			if rest != tc.rest {
				t.Errorf("rest = %q, want %q", rest, tc.rest)
			}
		})
	}
}

// TestIsKeyType_RejectsDirtyPrefixToken locks the tightened family-prefix
// fallback: a token that merely starts with a known algorithm prefix but carries
// non-identifier characters (a quoted option fragment) must NOT be accepted as a
// keytype. Exact known types and clean future variants still pass.
func TestIsKeyType_RejectsDirtyPrefixToken(t *testing.T) {
	cases := map[string]bool{
		"ssh-ed25519":                    true,  // exact
		"ecdsa-sha2-nistp256":            true,  // exact
		"ecdsa-sha2-nistp999":            true,  // clean future variant via prefix
		"sk-ssh-ed25519@openssh.com":     true,  // exact sk-
		`ecdsa-sha2-nistp256;`:           false, // trailing shell operator
		`ecdsa-sha2-nistp256"`:           false, // trailing quote
		"ecdsa-sha2-nistp256\",from=\"x": false, // option fragment
		"sk-ssh-evil/payload":            false, // slash
		"":                               false,
	}
	for tok, want := range cases {
		if got := akIsKeyType(tok); got != want {
			t.Errorf("akIsKeyType(%q) = %v, want %v", tok, got, want)
		}
	}
}

func TestSafeKeyTypeCollapsesAttackerControlledFutureVariant(t *testing.T) {
	const raw = "ecdsa-sha2-KEYTYPE_SECRET_5d6"
	if !akIsKeyType(raw) {
		t.Fatal("fixture must exercise the accepted future-family branch")
	}
	if got := akSafeKeyType(raw); got != "ecdsa-sha2-unknown" || strings.Contains(got, "KEYTYPE_SECRET_5d6") {
		t.Fatalf("akSafeKeyType(%q) = %q", raw, got)
	}
}

func TestFingerprintOversizedBlobStaysBoundedAndRedacted(t *testing.T) {
	blob := strings.Repeat("QUJD", 1<<16)
	fingerprint := akFingerprint(blob)
	if !strings.HasPrefix(fingerprint, "SHA256:") || len(fingerprint) > 64 || strings.Contains(fingerprint, blob[:32]) {
		t.Fatalf("oversized blob fingerprint is not bounded and redacted: %q", fingerprint)
	}
}

// TestParseKeyLine_QuotedOptionValueNotMistakenForKeytype locks the M3.27a fix
// for the quote-blind option boundary. A forced command whose quoted value
// contains a word that looks like a keytype ("ecdsa-sha2-nistp256;") must not
// shift the options/keytype boundary: the real keytype is ssh-rsa and the full
// shell command must be recovered. Pre-fix, strings.Fields split the quoted value
// and akIsKeyType's lenient prefix branch matched the bogus word, so the command
// collapsed to "echo" and the trailing /bin/bash forced shell was missed.
func TestParseKeyLine_QuotedOptionValueNotMistakenForKeytype(t *testing.T) {
	line := `command="echo ecdsa-sha2-nistp256; /bin/bash" ssh-rsa ` + uniqueBlob + ` root@evil`
	k, ok := akParseKeyLine(line)
	if !ok {
		t.Fatal("expected the line to parse")
	}
	if k.keyType != "ssh-rsa" {
		t.Errorf("keyType = %q, want ssh-rsa (a quoted value must not shift the boundary)", k.keyType)
	}
	if k.command != "echo ecdsa-sha2-nistp256; /bin/bash" {
		t.Errorf("command = %q, want the full quoted value", k.command)
	}
	if !k.restricted {
		t.Error("a command= key must be marked restricted")
	}
	if k.comment != "root@evil" {
		t.Errorf("comment = %q, want root@evil", k.comment)
	}
	if strings.Contains(akKeyEvidence(k), uniqueBlob) {
		t.Errorf("evidence leaks the raw blob: %q", akKeyEvidence(k))
	}
}

// TestAuthorizedKeys_ForcedCommandShellHiddenInQuotedValue drives the same
// evasion through the full collector: a root key whose command= value smuggles a
// keytype-looking word before the real "; /bin/bash" must still raise
// ssh_forced_command_shell. This is the missed-backdoor the M3.27a boundary fix
// closes.
func TestAuthorizedKeys_ForcedCommandShellHiddenInQuotedValue(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	akWrite(t, root, "root/.ssh/authorized_keys",
		`command="echo ecdsa-sha2-nistp256; /bin/bash" ssh-rsa `+uniqueBlob+" root@evil\n")

	findings := checkAuthorizedKeys(root)
	if _, ok := akFind(findings, "ssh_forced_command_shell"); !ok {
		t.Fatalf("a shell hidden after a keytype-looking word must still be flagged, got %+v", findings)
	}
}

// TestAuthorizedKeys_SourceRestrictedKeyNotUnrestricted locks the mirror false
// positive fix: a root key restricted by from="…" whose EARLIER quoted option
// value happens to contain a keytype-looking word must still be read as
// restricted. Pre-fix the boundary landed inside the environment="…" value,
// dropping the from= restriction, so a source-locked key was wrongly flagged
// ssh_root_key_unrestricted (alert fatigue on a hardened key).
func TestAuthorizedKeys_SourceRestrictedKeyNotUnrestricted(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	akWrite(t, root, "root/.ssh/authorized_keys",
		`environment="LANG=C ecdsa-sha2-nistp256",from="10.0.0.0/8" ssh-ed25519 `+uniqueBlob+" admin@jump\n")

	if f, ok := akFind(checkAuthorizedKeys(root), "ssh_root_key_unrestricted"); ok {
		t.Fatalf("a from=-restricted root key must not be flagged unrestricted: %+v", f)
	}
}

// TestAkStripQuotedValues pins the value-content stripper that makes the
// access-limiting scan quote-aware: the CONTENT of every quoted value is removed
// (with \" consumed as part of the value, never a toggle) while option names, '='
// and the unquoted comma structure survive.
func TestAkStripQuotedValues(t *testing.T) {
	cases := map[string]string{
		"":                               "",
		"no-pty":                         "no-pty",
		"restrict":                       "restrict",
		`command="/bin/id"`:              "command=",
		`environment="X=from=Y"`:         "environment=",
		`environment="A B",from="1/8"`:   "environment=,from=",
		`command="a\"from=\"b"`:          "command=",     // escaped quotes stay inside the value
		`ȺȺcommand=""`:                   "ȺȺcommand=",   // empty value: command= survives in the name structure
		`environment="please restrict!"`: "environment=", // "restrict" only inside the value disappears
	}
	for in, want := range cases {
		if got := akStripQuotedValues(in); got != want {
			t.Errorf("akStripQuotedValues(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestAkParseOptionsValueSubstringDoesNotFakeRestriction is the unit-level guard
// for the evasion: an access-limiting keyword appearing only INSIDE a quoted
// option value (environment="X=from=Y", environment="…restrict…") must NOT mark a
// key restricted, while a REAL command=/from=/restrict option still must. Before
// the fix, the quote-blind strings.Contains scan over the whole options field
// matched the value substring and suppressed the unrestricted-root finding.
func TestAkParseOptionsValueSubstringDoesNotFakeRestriction(t *testing.T) {
	notRestricted := []string{
		`environment="X=from=Y"`,
		`environment="please do not restrict me"`,
		`environment="cmd=command=foo"`,
		`no-pty`,
	}
	for _, opts := range notRestricted {
		if _, restricted := akParseOptions(opts); restricted {
			t.Errorf("akParseOptions(%q): restricted = true, want false (value substring must not fake an option)", opts)
		}
	}
	restricted := []string{
		`from="10.0.0.0/8"`,
		`command="/bin/id"`,
		`restrict`,
		`restrict,pty`,
		`environment="X",from="10.0.0.0/8"`,
		`command="/bin/id",no-pty`,
	}
	for _, opts := range restricted {
		if _, r := akParseOptions(opts); !r {
			t.Errorf("akParseOptions(%q): restricted = false, want true (a real access-limiting option)", opts)
		}
	}
}

// TestAuthorizedKeys_UnrestrictedRootKeyHiddenByValueSubstring drives the evasion
// through the full collector: a root key carrying only a benign environment="…"
// option whose VALUE happens to contain "from=" must still raise
// ssh_root_key_unrestricted. environment= is not access-limiting (and sshd ignores
// it under the default PermitUserEnvironment no), so the key is a wide-open root
// login. Pre-fix the from= substring inside the value marked the key restricted
// and the unconstrained root key went completely unreported.
func TestAuthorizedKeys_UnrestrictedRootKeyHiddenByValueSubstring(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	akWrite(t, root, "root/.ssh/authorized_keys",
		`environment="X=from=Y" ssh-ed25519 `+uniqueBlob+" root@evil\n")

	findings := checkAuthorizedKeys(root)
	f, ok := akFind(findings, "ssh_root_key_unrestricted")
	if !ok {
		t.Fatalf("an unrestricted root key hidden behind a value-substring must still be flagged, got %+v", findings)
	}
	if f.Severity != model.SevMedium {
		t.Errorf("severity = %q, want medium", f.Severity)
	}
	assertNoBlob(t, f)
}

// TestAuthorizedKeys_OversizedUsernameTruncated locks the findings-list poison
// fix. /etc/passwd field 0 is read raw up to akMaxRead (1 MiB), so a root-level
// attacker (or hostile scan root) can pad a username past the center's per-field
// finding read caps (entity value 8192, message 65536 bytes). Left un-truncated it
// flows verbatim into every finding's Entities["user"] and Detail, turning the
// collector's own High-severity SSH-backdoor detection into a finding the center
// cannot render and fail-closing the tenant's whole findings list. akCheckFile must
// cap the display username while still emitting the detection — and without
// disturbing the raw u.name used for %u path expansion (the key file is still
// located via the account's home, so the finding still fires).
func TestAuthorizedKeys_OversizedUsernameTruncated(t *testing.T) {
	root := t.TempDir()
	huge := "evil" + strings.Repeat("A", 20000)
	akWrite(t, root, "etc/passwd",
		"root:x:0:0:root:/root:/bin/bash\n"+
			huge+":x:34:34:svc:/var/backups:/usr/sbin/nologin\n")
	akWrite(t, root, "var/backups/.ssh/authorized_keys",
		"ssh-ed25519 "+uniqueBlob+" svc@planted\n")

	f, ok := akFind(checkAuthorizedKeys(root), "ssh_authkeys_system_account")
	if !ok {
		t.Fatalf("expected ssh_authkeys_system_account despite the oversized username")
	}

	const centerEntityValueCap = 8 << 10
	const centerDescriptionCap = 64 << 10
	user := f.Entities["user"]
	if n := len([]rune(user)); n > akMaxUserLen+1 {
		t.Errorf("user entity = %d runes, want <= %d", n, akMaxUserLen+1)
	}
	if len(user) > centerEntityValueCap {
		t.Errorf("user entity = %d bytes, exceeds center cap %d", len(user), centerEntityValueCap)
	}
	if len(f.Detail) > centerDescriptionCap {
		t.Errorf("detail = %d bytes, exceeds center cap %d", len(f.Detail), centerDescriptionCap)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("severity = %q, want high", f.Severity)
	}
	if !strings.HasPrefix(user, "evil") {
		t.Errorf("truncated user dropped the account-name prefix (len=%d)", len(user))
	}
	assertNoBlob(t, f)
}

// assertNoBlob checks a single finding never surfaces the raw key blob.
func assertNoBlob(t *testing.T, f Finding) {
	t.Helper()
	if strings.Contains(f.Evidence, uniqueBlob) {
		t.Errorf("finding %s evidence leaks raw blob: %q", f.ID, f.Evidence)
	}
	if strings.Contains(f.Detail, uniqueBlob) {
		t.Errorf("finding %s detail leaks raw blob: %q", f.ID, f.Detail)
	}
	for k, v := range f.Data {
		if s, ok := v.(string); ok && strings.Contains(s, uniqueBlob) {
			t.Errorf("finding %s data[%q] leaks raw blob: %q", f.ID, k, s)
		}
	}
}

// eventContains reports whether any human-visible field of an event contains sub.
func eventContains(e model.Event, sub string) bool {
	if strings.Contains(e.Title, sub) || strings.Contains(e.Message, sub) {
		return true
	}
	for _, v := range e.Entities {
		if strings.Contains(v, sub) {
			return true
		}
	}
	for _, v := range e.Data {
		if s, ok := v.(string); ok && strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
