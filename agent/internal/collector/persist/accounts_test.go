package persist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// acctWriteFixture writes content to <root>/<rel>, creating parent dirs. Test
// helper only: it is fine to fail the test loudly if the fixture cannot be laid
// down, since a broken fixture makes the assertions meaningless.
func acctWriteFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func TestAccounts_RogueUID0(t *testing.T) {
	root := t.TempDir()
	acctWriteFixture(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\nhax:x:0:0:pwn:/home/hax:/bin/bash\n")

	var got []Finding
	for _, f := range checkAccounts(root) {
		if f.ID == "rogue_uid0" {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 rogue_uid0 finding, got %d", len(got))
	}
	f := got[0]
	if f.Severity != model.SevCritical {
		t.Errorf("severity = %v, want SevCritical", f.Severity)
	}
	if f.Category != "account" {
		t.Errorf("category = %q, want \"account\"", f.Category)
	}
	if f.Entities["user"] != "hax" {
		t.Errorf("entities user = %q, want \"hax\"", f.Entities["user"])
	}
	if f.Target != "account:hax" {
		t.Errorf("target = %q, want \"account:hax\"", f.Target)
	}
}

func TestAccounts_OnlyRootIsClean(t *testing.T) {
	root := t.TempDir()
	acctWriteFixture(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000:User:/home/user:/bin/bash\n")

	for _, f := range checkAccounts(root) {
		if f.ID == "rogue_uid0" {
			t.Fatalf("unexpected rogue_uid0 finding: %+v", f)
		}
	}
}

func TestAccounts_EmptyPassword(t *testing.T) {
	root := t.TempDir()
	acctWriteFixture(t, root, "etc/shadow", "victim::19000:0:99999:7:::\n")

	var got []Finding
	for _, f := range checkAccounts(root) {
		if f.ID == "empty_password" {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 empty_password finding, got %d", len(got))
	}
	f := got[0]
	if f.Severity != model.SevCritical {
		t.Errorf("severity = %v, want SevCritical", f.Severity)
	}
	if !strings.Contains(f.Evidence, "victim") {
		t.Errorf("evidence %q should identify the account", f.Evidence)
	}
	// Redaction contract: never echo raw shadow content. Synthesized evidence
	// must not carry a hash marker ("$") or the raw line's date fields.
	for _, leak := range []string{"$", "19000"} {
		if strings.Contains(f.Evidence, leak) {
			t.Errorf("evidence %q leaks raw shadow content %q", f.Evidence, leak)
		}
	}
}

func TestAccounts_LockedNotFlagged(t *testing.T) {
	root := t.TempDir()
	acctWriteFixture(t, root, "etc/shadow", "alice:!:19000:0:99999:7:::\nbob:*:19000:0:99999:7:::\ncarol:$6$abc$def:19000:0:99999:7:::\n")

	for _, f := range checkAccounts(root) {
		if f.ID == "empty_password" {
			t.Fatalf("unexpected empty_password finding: %+v", f)
		}
	}
}

func TestAccounts_MissingFiles(t *testing.T) {
	root := t.TempDir()
	if got := checkAccounts(root); got != nil {
		t.Fatalf("expected nil for empty root, got %+v", got)
	}
}

// TestAccounts_OversizedUsernameTruncated locks the findings-list poison fix. A
// root-level attacker (or a hostile scan root) can plant a passwd line whose
// username field is padded far past the center's per-field finding read caps
// (entity value 8192, message 65536 bytes). Left un-truncated that username flows
// verbatim into the finding's Entities["user"] and Detail, turning the collector's
// own Critical rogue-UID-0 detection into a finding the center cannot render and
// fail-closing the tenant's whole findings list — and, since the finding IS the
// detection of the planted account, blinding the console to it. checkAccounts must
// cap the username while still emitting the detection.
func TestAccounts_OversizedUsernameTruncated(t *testing.T) {
	root := t.TempDir()
	huge := "evil" + strings.Repeat("A", 20000)
	acctWriteFixture(t, root, "etc/passwd",
		"root:x:0:0:root:/root:/bin/bash\n"+huge+":x:0:0:pwn:/home/x:/bin/bash\n")

	var got []Finding
	for _, f := range checkAccounts(root) {
		if f.ID == "rogue_uid0" {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 rogue_uid0 finding, got %d", len(got))
	}
	f := got[0]

	// The entity value must clear the center's 8192-byte read cap, and the rune cap
	// must hold with at most one trailing ellipsis rune.
	const centerEntityValueCap = 8 << 10
	const centerDescriptionCap = 64 << 10
	user := f.Entities["user"]
	if n := len([]rune(user)); n > acctMaxUser+1 {
		t.Errorf("user entity = %d runes, want <= %d", n, acctMaxUser+1)
	}
	if len(user) > centerEntityValueCap {
		t.Errorf("user entity = %d bytes, exceeds center cap %d", len(user), centerEntityValueCap)
	}
	// Detail becomes the finding Message (Title+": "+Detail), read-capped at 65536.
	if len(f.Detail) > centerDescriptionCap {
		t.Errorf("detail = %d bytes, exceeds center cap %d", len(f.Detail), centerDescriptionCap)
	}
	// The detection must survive truncation: still Critical, still names the account.
	if f.Severity != model.SevCritical {
		t.Errorf("severity = %v, want SevCritical", f.Severity)
	}
	if !strings.HasPrefix(user, "evil") {
		t.Errorf("truncated user dropped the account-name prefix (len=%d)", len(user))
	}
}
