package privesc

import (
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// capBlobRev1 builds a revision-1 vfs_cap_data blob (single 32-bit word) with the
// given permitted set.
func capBlobRev1(permitted uint32) []byte {
	b := make([]byte, 12)
	binary.LittleEndian.PutUint32(b[0:4], capRevision1)
	binary.LittleEndian.PutUint32(b[4:8], permitted)
	return b
}

// capBlobRev2 builds a revision-2 vfs_cap_data blob (two interleaved words) with
// the given low/high permitted words.
func capBlobRev2(lo, hi uint32) []byte {
	b := make([]byte, 20)
	binary.LittleEndian.PutUint32(b[0:4], capRevision2)
	binary.LittleEndian.PutUint32(b[4:8], lo)   // permitted[0]
	binary.LittleEndian.PutUint32(b[12:16], hi) // permitted[1]
	return b
}

// capBlobRev3 builds a revision-3 blob: the rev2 layout plus a trailing rootid word
// (which decodeCaps ignores).
func capBlobRev3(lo, hi uint32) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b[0:4], capRevision3)
	binary.LittleEndian.PutUint32(b[4:8], lo)
	binary.LittleEndian.PutUint32(b[12:16], hi)
	binary.LittleEndian.PutUint32(b[20:24], 0) // rootid
	return b
}

func TestDecodeCapsRevisions(t *testing.T) {
	cases := []struct {
		name string
		blob []byte
		want []string
	}{
		{"rev1_setuid", capBlobRev1(1 << 7), []string{"cap_setuid"}},
		{"rev2_two_low", capBlobRev2((1<<1)|(1<<13), 0), []string{"cap_dac_override", "cap_net_raw"}},
		{"rev2_high_word_bpf", capBlobRev2(0, 1<<(39-32)), []string{"cap_bpf"}},
		{"rev3_setuid_admin", capBlobRev3((1<<7)|(1<<21), 0), []string{"cap_setuid", "cap_sys_admin"}},
		{"rev2_unknown_bit", capBlobRev2(0, 1<<(50-32)), []string{"cap_50"}},
	}
	for _, tc := range cases {
		if got := decodeCaps(tc.blob); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: decodeCaps = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDecodeCapsMalformed(t *testing.T) {
	bad := [][]byte{
		nil,
		{},
		{0x00, 0x00, 0x00},        // < 4 bytes
		capBlobRev2(1<<7, 0)[:12], // rev2 magic but truncated to 12 bytes
		{0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0, 0, 0, 0}, // rev 0x04 (unknown) magic
	}
	for i, b := range bad {
		if got := decodeCaps(b); got != nil {
			t.Errorf("case %d: decodeCaps(%v) = %v, want nil", i, b, got)
		}
	}
}

func TestCapNameFor(t *testing.T) {
	if got := capNameFor(7); got != "cap_setuid" {
		t.Errorf("capNameFor(7) = %q, want cap_setuid", got)
	}
	if got := capNameFor(99); got != "cap_99" {
		t.Errorf("capNameFor(99) = %q, want cap_99", got)
	}
}

func TestCapFilterDangerous(t *testing.T) {
	got := capFilterDangerous([]string{"cap_net_raw", "cap_setuid", "cap_sys_admin"})
	want := []string{"cap_setuid", "cap_sys_admin"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("capFilterDangerous = %v, want %v", got, want)
	}
	if got := capFilterDangerous([]string{"cap_net_raw", "cap_net_bind_service"}); got != nil {
		t.Errorf("capFilterDangerous(benign only) = %v, want nil", got)
	}
}

// capFindingByTarget runs capAudit and indexes by target for concise assertions.
func capFindingByTarget(files []privFile) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range capAudit(files) {
		out[f.Target] = f
	}
	return out
}

func TestCapAuditClassification(t *testing.T) {
	files := []privFile{
		{Path: "/usr/bin/dangeroustool", Mode: 0o755, Caps: []string{"cap_setuid"}},     // dangerous, standard -> high
		{Path: "/tmp/evil", Mode: 0o755, Caps: []string{"cap_dac_override"}},            // dangerous, suspicious -> critical
		{Path: "/usr/bin/ping", Mode: 0o755, Caps: []string{"cap_net_raw"}},             // benign, standard -> silent
		{Path: "/tmp/ping", Mode: 0o755, Caps: []string{"cap_net_raw"}},                 // benign, suspicious -> medium
		{Path: "/usr/bin/nocaps", Mode: 0o755, Caps: nil},                               // no caps -> skipped
		{Path: "/usr/bin/mixed", Mode: 0o755, Caps: []string{"cap_net_raw", "cap_bpf"}}, // mixed -> high (dangerous present)
	}
	got := capFindingByTarget(files)

	if _, ok := got["/usr/bin/ping"]; ok {
		t.Error("/usr/bin/ping (benign cap, standard path) should be silent")
	}
	if _, ok := got["/usr/bin/nocaps"]; ok {
		t.Error("file with no caps should be silent")
	}

	want := []struct {
		target    string
		sev       model.Severity
		id        string
		dangerous bool
	}{
		{"/usr/bin/dangeroustool", model.SevHigh, "cap_dangerous", true},
		{"/tmp/evil", model.SevCritical, "cap_dangerous", true},
		{"/tmp/ping", model.SevMedium, "cap_suspicious_path", false},
		{"/usr/bin/mixed", model.SevHigh, "cap_dangerous", true},
	}
	for _, w := range want {
		f, ok := got[w.target]
		if !ok {
			t.Errorf("%s: expected a finding, got none", w.target)
			continue
		}
		if f.Severity != w.sev {
			t.Errorf("%s: Severity = %q, want %q", w.target, f.Severity, w.sev)
		}
		// The ID is tier-aware (M3.29a) so the dedup key encodes the danger tier.
		if f.ID != w.id || f.Category != catCap || f.AttackType != attackCapEscalation {
			t.Errorf("%s: unexpected finding shape: got ID=%q, want ID=%q: %+v", w.target, f.ID, w.id, f)
		}
		_, hasDanger := f.Data["dangerous_caps"]
		if hasDanger != w.dangerous {
			t.Errorf("%s: dangerous_caps present = %v, want %v", w.target, hasDanger, w.dangerous)
		}
	}

	// The mixed file must record only the dangerous cap in dangerous_caps.
	if dc, ok := got["/usr/bin/mixed"].Data["dangerous_caps"].([]string); !ok || !reflect.DeepEqual(dc, []string{"cap_bpf"}) {
		t.Errorf("/usr/bin/mixed dangerous_caps = %v, want [cap_bpf]", got["/usr/bin/mixed"].Data["dangerous_caps"])
	}
}

// TestCapAuditUnexpectedCaps pins the three-way classification's middle tier: a
// capability that is neither in capDangerous nor capBenign is anomalous even on a
// standard path and must surface at medium (recorded in unexpected_caps, not
// dangerous_caps); a dangerous cap on the same standard path stays high (recorded in
// dangerous_caps, not unexpected_caps). This guards against a regression back to the
// old two-way "dangerous vs. silently-benign" split that dropped caps like
// cap_sys_chroot / cap_setpcap on system binaries.
func TestCapAuditUnexpectedCaps(t *testing.T) {
	files := []privFile{
		// cap_sys_chroot is neither dangerous nor benign -> unexpected, medium.
		{Path: "/usr/bin/chrooter", Mode: 0o755, Caps: []string{"cap_sys_chroot"}},
		// cap_setpcap was promoted into capDangerous -> high, in dangerous_caps.
		{Path: "/usr/bin/pcaphandout", Mode: 0o755, Caps: []string{"cap_setpcap"}},
	}
	got := capFindingByTarget(files)

	un, ok := got["/usr/bin/chrooter"]
	if !ok {
		t.Fatal("/usr/bin/chrooter (unexpected cap on standard path) should surface a finding")
	}
	if un.Severity != model.SevMedium {
		t.Errorf("/usr/bin/chrooter Severity = %q, want %q", un.Severity, model.SevMedium)
	}
	if un.ID != "cap_unexpected" {
		t.Errorf("/usr/bin/chrooter ID = %q, want cap_unexpected", un.ID)
	}
	if uc, ok := un.Data["unexpected_caps"].([]string); !ok || !reflect.DeepEqual(uc, []string{"cap_sys_chroot"}) {
		t.Errorf("/usr/bin/chrooter unexpected_caps = %v, want [cap_sys_chroot]", un.Data["unexpected_caps"])
	}
	if _, has := un.Data["dangerous_caps"]; has {
		t.Error("/usr/bin/chrooter must not record dangerous_caps for an unexpected-only cap")
	}

	dg, ok := got["/usr/bin/pcaphandout"]
	if !ok {
		t.Fatal("/usr/bin/pcaphandout (cap_setpcap) should surface a finding")
	}
	if dg.Severity != model.SevHigh {
		t.Errorf("/usr/bin/pcaphandout Severity = %q, want %q", dg.Severity, model.SevHigh)
	}
	if dg.ID != "cap_dangerous" {
		t.Errorf("/usr/bin/pcaphandout ID = %q, want cap_dangerous", dg.ID)
	}
	if dc, ok := dg.Data["dangerous_caps"].([]string); !ok || !reflect.DeepEqual(dc, []string{"cap_setpcap"}) {
		t.Errorf("/usr/bin/pcaphandout dangerous_caps = %v, want [cap_setpcap]", dg.Data["dangerous_caps"])
	}
	if _, has := dg.Data["unexpected_caps"]; has {
		t.Error("/usr/bin/pcaphandout must not record unexpected_caps for a dangerous cap")
	}
}

// TestCapEscalationReAlertsOnSamePath is the M3.29a regression for the dedup
// asymmetry between the setuid and capability sides. The capability finding's ID now
// encodes the danger tier (cap_suspicious_path / cap_unexpected / cap_dangerous), so a
// file whose capabilities escalate on a FIXED path — a benign network cap replaced by
// a root-granting cap_setuid, as an attacker would do with `setcap cap_setuid+ep` —
// re-alerts instead of being suppressed as a duplicate of the earlier, lower-tier
// finding. Before the fix the constant "file_capability" ID gave both scans one dedup
// key and the critical escalation was silently swallowed.
func TestCapEscalationReAlertsOnSamePath(t *testing.T) {
	c := New(Config{}, nil)
	var got []model.Event
	emit := func(e model.Event) error { got = append(got, e); return nil }

	// Scan A: a benign network capability in a world-writable path -> medium finding.
	c.emitFindings(capAudit([]privFile{{Path: "/tmp/x", Mode: 0o755, Caps: []string{"cap_net_raw"}}}), emit)
	if len(got) != 1 {
		t.Fatalf("scan A emitted %d events, want 1", len(got))
	}
	if got[0].Severity != model.SevMedium {
		t.Fatalf("scan A severity = %q, want medium", got[0].Severity)
	}

	// Scan B: the attacker adds cap_setuid on the SAME path -> critical. The danger
	// tier changed, so a new event must fire despite the identical target. Before the
	// fix this was a dedup no-op and the escalation was lost.
	got = nil
	c.emitFindings(capAudit([]privFile{{Path: "/tmp/x", Mode: 0o755, Caps: []string{"cap_setuid"}}}), emit)
	if len(got) != 1 {
		t.Fatalf("scan B emitted %d events, want 1 (tier escalation must re-alert)", len(got))
	}
	if got[0].Severity != model.SevCritical {
		t.Fatalf("scan B severity = %q, want critical", got[0].Severity)
	}

	// Scan C: the critical weakness is unchanged -> deduped, so it alerts only once.
	got = nil
	c.emitFindings(capAudit([]privFile{{Path: "/tmp/x", Mode: 0o755, Caps: []string{"cap_setuid"}}}), emit)
	if len(got) != 0 {
		t.Fatalf("scan C emitted %d events, want 0 (standing weakness dedups)", len(got))
	}
}
