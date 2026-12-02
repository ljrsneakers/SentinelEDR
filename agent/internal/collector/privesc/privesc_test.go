package privesc

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

func TestNewDefaults(t *testing.T) {
	c := New(Config{}, nil)
	if c.cfg.ScanInterval != defaultScanInterval {
		t.Errorf("ScanInterval = %v, want %v", c.cfg.ScanInterval, defaultScanInterval)
	}
	if c.cfg.MaxEntries != defaultMaxEntries {
		t.Errorf("MaxEntries = %d, want %d", c.cfg.MaxEntries, defaultMaxEntries)
	}
	if len(c.cfg.Roots) != len(defaultRoots) {
		t.Errorf("Roots = %v, want defaultRoots", c.cfg.Roots)
	}
	if c.cfg.SystemRoot != "/" {
		t.Errorf("SystemRoot = %q, want /", c.cfg.SystemRoot)
	}
	if c.Name() != "privesc" {
		t.Errorf("Name() = %q, want privesc", c.Name())
	}
	if c.seen == nil {
		t.Error("seen map not initialised")
	}
}

func TestNewHonoursConfig(t *testing.T) {
	c := New(Config{Roots: []string{"/fixture"}, MaxEntries: 10, SystemRoot: "/host"}, nil)
	if len(c.cfg.Roots) != 1 || c.cfg.Roots[0] != "/fixture" {
		t.Errorf("Roots = %v, want [/fixture]", c.cfg.Roots)
	}
	if c.cfg.MaxEntries != 10 {
		t.Errorf("MaxEntries = %d, want 10", c.cfg.MaxEntries)
	}
	if c.cfg.SystemRoot != "/host" {
		t.Errorf("SystemRoot = %q, want /host", c.cfg.SystemRoot)
	}
}

func TestScoreForSeverity(t *testing.T) {
	cases := []struct {
		sev  model.Severity
		want int
	}{
		{model.SevCritical, scoreCritical},
		{model.SevHigh, scoreHigh},
		{model.SevMedium, scoreMedium},
		{model.SevLow, scoreLow},
		{model.SevInfo, scoreLow},
		{model.Severity("garbage"), scoreLow},
	}
	for _, tc := range cases {
		if got := scoreForSeverity(tc.sev); got != tc.want {
			t.Errorf("scoreForSeverity(%q) = %d, want %d", tc.sev, got, tc.want)
		}
	}
}

func TestNormalizeSeverity(t *testing.T) {
	for _, sev := range []model.Severity{model.SevInfo, model.SevLow, model.SevMedium, model.SevHigh, model.SevCritical} {
		if got := normalizeSeverity(sev); got != sev {
			t.Errorf("normalizeSeverity(%q) = %q, want unchanged", sev, got)
		}
	}
	if got := normalizeSeverity(model.Severity("weird")); got != model.SevMedium {
		t.Errorf("normalizeSeverity(weird) = %q, want medium", got)
	}
}

func TestTraceKey(t *testing.T) {
	if got := traceKey(Finding{Target: "/usr/bin/foo"}); got != "vuln:/usr/bin/foo" {
		t.Errorf("traceKey with target = %q", got)
	}
	if got := traceKey(Finding{Category: catSUID, ID: "suid_unexpected"}); got != "vuln:suid:suid_unexpected" {
		t.Errorf("traceKey without target = %q", got)
	}
}

func TestDedupKey(t *testing.T) {
	a := Finding{Category: catSUID, ID: "suid_unexpected", Target: "/opt/x"}
	b := Finding{Category: catSUID, ID: "suid_unexpected", Target: "/opt/x"}
	if dedupKey(a) != dedupKey(b) {
		t.Error("identical findings should share a dedup key")
	}
	c := Finding{Category: catSUID, ID: "suid_unexpected", Target: "/opt/y"}
	if dedupKey(a) == dedupKey(c) {
		t.Error("different targets must not collapse")
	}
	// Same target, different category (suid vs capability) must not collapse.
	d := Finding{Category: catCap, ID: "file_capability", Target: "/opt/x"}
	if dedupKey(a) == dedupKey(d) {
		t.Error("suid and capability findings on one path must stay distinct")
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("hello", 10); got != "hello" {
		t.Errorf("truncate short = %q", got)
	}
	if got := truncate("hello", 3); got != "he…" {
		t.Errorf("truncate long = %q, want he…", got)
	}
}

// TestEventShaping verifies a critical finding maps to a critical vuln event with
// the binary as file entity + TraceKey, the attack_type stamped, and Data merged.
func TestEventShaping(t *testing.T) {
	c := New(Config{}, nil)
	f := Finding{
		ID:         "suid_shell",
		Category:   catSUID,
		Title:      "Setuid interpreter/shell",
		Severity:   model.SevCritical,
		Target:     "/tmp/rootbash",
		Detail:     "setuid on shell yields a root shell",
		Evidence:   "/tmp/rootbash mode 4755",
		AttackType: attackSUIDSuspicious,
		Data:       map[string]any{"setuid": true},
	}
	e := c.event(f)

	if e.Type != model.EventVuln {
		t.Errorf("Type = %v, want vuln", e.Type)
	}
	if e.Severity != model.SevCritical || e.Score != scoreCritical {
		t.Errorf("Severity/Score = %v/%d, want critical/%d", e.Severity, e.Score, scoreCritical)
	}
	if e.TraceKey != "vuln:/tmp/rootbash" {
		t.Errorf("TraceKey = %q", e.TraceKey)
	}
	if e.Entities["file"] != "/tmp/rootbash" {
		t.Errorf("Entities[file] = %q", e.Entities["file"])
	}
	if e.Data["attack_type"] != attackSUIDSuspicious {
		t.Errorf("Data[attack_type] = %v, want %q", e.Data["attack_type"], attackSUIDSuspicious)
	}
	if e.Data["category"] != catSUID || e.Data["rule"] != "suid_shell" {
		t.Errorf("Data core fields wrong: %v", e.Data)
	}
	if e.Data["setuid"] != true {
		t.Errorf("Data[setuid] merged = %v, want true", e.Data["setuid"])
	}
	if e.Message != "Setuid interpreter/shell: setuid on shell yields a root shell" {
		t.Errorf("Message = %q", e.Message)
	}
}

// TestEventAttackTypeDefault verifies a finding with no explicit AttackType stamps
// the unmapped priv_baseline fallback rather than an empty string.
func TestEventAttackTypeDefault(t *testing.T) {
	c := New(Config{}, nil)
	e := c.event(Finding{ID: "x", Category: catSUID, Title: "t", Severity: model.SevHigh, Target: "/opt/x"})
	if e.Data["attack_type"] != attackDefault {
		t.Errorf("Data[attack_type] = %v, want %q", e.Data["attack_type"], attackDefault)
	}
}

// TestEventDataDoesNotOverrideCore ensures a checker's Data cannot clobber the
// reserved core keys the event layer owns.
func TestEventDataDoesNotOverrideCore(t *testing.T) {
	c := New(Config{}, nil)
	e := c.event(Finding{
		ID: "z", Category: catCap, Title: "t", Severity: model.SevLow, Target: "/x",
		Data: map[string]any{"rule": "evil", "category": "evil", "extra": "kept"},
	})
	if e.Data["rule"] != "z" || e.Data["category"] != catCap {
		t.Errorf("reserved keys were overridden: %v", e.Data)
	}
	if e.Data["extra"] != "kept" {
		t.Errorf("non-reserved Data key dropped: %v", e.Data)
	}
}

// TestEmitFindingsDedupAndPrune drives the dedup/prune logic directly (no
// filesystem): a standing finding emits once across scans; a finding that
// disappears frees its key so its return re-emits.
func TestEmitFindingsDedupAndPrune(t *testing.T) {
	c := New(Config{}, nil)
	suid := Finding{ID: "suid_unexpected", Category: catSUID, Title: "u", Severity: model.SevHigh, Target: "/opt/x"}
	cap := Finding{ID: "file_capability", Category: catCap, Title: "c", Severity: model.SevHigh, Target: "/opt/y"}

	var got []model.Event
	emit := func(e model.Event) error { got = append(got, e); return nil }

	c.emitFindings([]Finding{suid, cap}, emit)
	if len(got) != 2 {
		t.Fatalf("scan 1 emitted %d, want 2", len(got))
	}

	got = nil
	c.emitFindings([]Finding{suid, cap}, emit)
	if len(got) != 0 {
		t.Fatalf("scan 2 emitted %d, want 0 (dedup)", len(got))
	}

	// suid fixed (absent): its key is pruned, still silent this scan.
	got = nil
	c.emitFindings([]Finding{cap}, emit)
	if len(got) != 0 {
		t.Fatalf("scan 3 emitted %d, want 0", len(got))
	}
	if c.seen[dedupKey(suid)] {
		t.Error("fixed suid finding should have been pruned from seen")
	}

	// suid regresses -> re-emitted because its key was pruned.
	got = nil
	c.emitFindings([]Finding{suid, cap}, emit)
	if len(got) != 1 || got[0].Title != "u" {
		t.Fatalf("scan 4 emitted %d, want 1 (suid regression)", len(got))
	}
}

func TestEmitFindingsPanicDoesNotCommitButStillPrunes(t *testing.T) {
	var logs bytes.Buffer
	c := New(Config{}, slog.New(slog.NewTextHandler(&logs, nil)))
	old := Finding{ID: "old", Category: catSUID, Title: "old", Target: "/old"}
	fresh := Finding{ID: "fresh", Category: catSUID, Title: "fresh", Target: "/fresh"}
	c.seen[dedupKey(old)] = true

	if c.emitFindings([]Finding{fresh}, func(model.Event) error { panic("PRIVESC_DELIVERY_SECRET") }) {
		t.Fatal("panic delivery reported complete")
	}
	if c.seen[dedupKey(fresh)] || c.seen[dedupKey(old)] {
		t.Fatalf("panic delivery changed commit state: %v", c.seen)
	}
	if strings.Contains(logs.String(), "PRIVESC_DELIVERY_SECRET") {
		t.Fatalf("panic value leaked through logs: %q", logs.String())
	}

	var events []model.Event
	if !c.emitFindings([]Finding{fresh}, func(event model.Event) error { events = append(events, event); return nil }) {
		t.Fatal("healthy retry reported incomplete")
	}
	if len(events) != 1 || !c.seen[dedupKey(fresh)] || c.seen[dedupKey(old)] {
		t.Fatalf("healthy retry did not commit: events=%d seen=%v", len(events), c.seen)
	}
}

func TestEmitFindingsPartialScanReportsButDoesNotPrune(t *testing.T) {
	c := New(Config{}, nil)
	old := Finding{ID: "old", Category: catSUID, Title: "old", Target: "/old"}
	fresh := Finding{ID: "fresh", Category: catSUID, Title: "fresh", Target: "/fresh"}
	c.seen[dedupKey(old)] = true

	var events []model.Event
	if !c.emitFindingsMode([]Finding{fresh}, func(event model.Event) error { events = append(events, event); return nil }, false) {
		t.Fatal("healthy partial delivery reported incomplete")
	}
	if len(events) != 1 || !c.seen[dedupKey(fresh)] || !c.seen[dedupKey(old)] {
		t.Fatalf("partial scan did not preserve old state: events=%d seen=%v", len(events), c.seen)
	}
}

func TestEmitFindingsNilEmitterDoesNotCommit(t *testing.T) {
	c := New(Config{}, nil)
	f := Finding{ID: "fresh", Category: catSUID, Title: "fresh", Target: "/fresh"}
	if c.emitFindings([]Finding{f}, nil) || len(c.seen) != 0 {
		t.Fatalf("nil emitter committed state: %v", c.seen)
	}
}

// TestScanCleanHostEmitsNothing points the collector at an empty root; with no
// privileged files present discovery yields nil and scan emits nothing.
func TestScanCleanHostEmitsNothing(t *testing.T) {
	c := New(Config{Roots: []string{t.TempDir()}, SystemRoot: t.TempDir()}, nil)
	var got []model.Event
	c.scan(func(e model.Event) error { got = append(got, e); return nil })
	if len(got) != 0 {
		t.Errorf("clean host emitted %d events, want 0", len(got))
	}
}
