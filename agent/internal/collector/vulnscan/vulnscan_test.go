package vulnscan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

func TestNewDefaults(t *testing.T) {
	c := New(Config{}, nil)
	if c.cfg.ScanInterval != defaultScanInterval {
		t.Errorf("ScanInterval = %v, want %v", c.cfg.ScanInterval, defaultScanInterval)
	}
	if c.cfg.Root != defaultRoot {
		t.Errorf("Root = %q, want %q", c.cfg.Root, defaultRoot)
	}
	if c.Name() != "vulnscan" {
		t.Errorf("Name() = %q, want vulnscan", c.Name())
	}
	if c.seen == nil {
		t.Error("seen map not initialised")
	}
}

func TestNewHonoursConfig(t *testing.T) {
	c := New(Config{Root: "/fixture"}, nil)
	if c.cfg.Root != "/fixture" {
		t.Errorf("Root = %q, want /fixture", c.cfg.Root)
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
	if got := normalizeSeverity(model.Severity("")); got != model.SevMedium {
		t.Errorf("normalizeSeverity(empty) = %q, want medium", got)
	}
	if got := normalizeSeverity(model.Severity("weird")); got != model.SevMedium {
		t.Errorf("normalizeSeverity(weird) = %q, want medium", got)
	}
}

func TestTraceKey(t *testing.T) {
	if got := traceKey(Finding{Target: "/etc/redis/redis.conf"}); got != "vuln:/etc/redis/redis.conf" {
		t.Errorf("traceKey with target = %q", got)
	}
	if got := traceKey(Finding{Category: "ssh", ID: "permit_root"}); got != "vuln:ssh:permit_root" {
		t.Errorf("traceKey without target = %q", got)
	}
}

func TestDedupKey(t *testing.T) {
	a := Finding{Category: "datastore", ID: "redis_no_auth", Target: "/etc/redis/redis.conf"}
	b := Finding{Category: "datastore", ID: "redis_no_auth", Target: "/etc/redis/redis.conf"}
	if dedupKey(a) != dedupKey(b) {
		t.Error("identical findings should share a dedup key")
	}
	c := Finding{Category: "datastore", ID: "redis_no_auth", Target: "/etc/redis/6380.conf"}
	if dedupKey(a) == dedupKey(c) {
		t.Error("different targets must not collapse")
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("hello", 10); got != "hello" {
		t.Errorf("truncate short = %q", got)
	}
	if got := truncate("hello", 3); got != "hel…" {
		t.Errorf("truncate long = %q, want hel…", got)
	}
}

// TestEventShapingCritical verifies a critical checker finding maps to a
// critical vuln event with the target as file entity + TraceKey and the detail
// merged into Data.
func TestEventShapingCritical(t *testing.T) {
	c := New(Config{}, nil)
	f := Finding{
		ID:       "redis_no_auth",
		Category: "datastore",
		Title:    "Redis exposed without authentication",
		Severity: model.SevCritical,
		Target:   "/etc/redis/redis.conf",
		Detail:   "no requirepass and bound to 0.0.0.0",
		Evidence: "bind 0.0.0.0",
		Data:     map[string]any{"port": 6379},
	}
	e := c.event(f)

	if e.Type != model.EventVuln {
		t.Errorf("Type = %v, want vuln", e.Type)
	}
	if e.Severity != model.SevCritical {
		t.Errorf("Severity = %v, want critical", e.Severity)
	}
	if e.Score != scoreCritical {
		t.Errorf("Score = %d, want %d (severity-band default)", e.Score, scoreCritical)
	}
	if e.Title != "Redis exposed without authentication" {
		t.Errorf("Title = %q", e.Title)
	}
	if e.TraceKey != "vuln:/etc/redis/redis.conf" {
		t.Errorf("TraceKey = %q", e.TraceKey)
	}
	if e.Entities["file"] != "/etc/redis/redis.conf" {
		t.Errorf("Entities[file] = %q", e.Entities["file"])
	}
	if e.Data["attack_type"] != "misconfig" || e.Data["category"] != "datastore" || e.Data["rule"] != "redis_no_auth" {
		t.Errorf("Data core fields wrong: %v", e.Data)
	}
	if e.Data["detail"] != "no requirepass and bound to 0.0.0.0" {
		t.Errorf("Data[detail] = %v", e.Data["detail"])
	}
	if e.Data["evidence"] != "bind 0.0.0.0" {
		t.Errorf("Data[evidence] = %v", e.Data["evidence"])
	}
	if e.Data["port"] != 6379 {
		t.Errorf("Data[port] merged = %v, want 6379", e.Data["port"])
	}
	if e.Message != "Redis exposed without authentication: no requirepass and bound to 0.0.0.0" {
		t.Errorf("Message = %q", e.Message)
	}
}

// TestEventShapingDefaults verifies a zero-Score finding derives its score from
// severity and an unset severity defaults to medium.
func TestEventShapingDefaults(t *testing.T) {
	c := New(Config{}, nil)
	e := c.event(Finding{ID: "x", Category: "perms", Title: "t", Severity: model.SevHigh, Target: "/etc/shadow"})
	if e.Score != scoreHigh {
		t.Errorf("derived Score = %d, want %d", e.Score, scoreHigh)
	}

	e2 := c.event(Finding{ID: "y", Category: "ssh", Title: "t2"})
	if e2.Severity != model.SevMedium {
		t.Errorf("unset severity => %v, want medium", e2.Severity)
	}
	if e2.Message != "t2" {
		t.Errorf("Message without detail = %q, want title only", e2.Message)
	}
}

// TestEventDataDoesNotOverrideCore ensures a checker's Data cannot clobber the
// reserved core keys the event layer owns.
func TestEventDataDoesNotOverrideCore(t *testing.T) {
	c := New(Config{}, nil)
	e := c.event(Finding{
		ID: "z", Category: "ssh", Title: "t", Severity: model.SevLow, Target: "/x",
		Data: map[string]any{"rule": "evil", "category": "evil", "extra": "kept"},
	})
	if e.Data["rule"] != "z" || e.Data["category"] != "ssh" {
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
	redis := Finding{ID: "redis_no_auth", Category: "datastore", Title: "r", Severity: model.SevCritical, Target: "/etc/redis/redis.conf"}
	shadow := Finding{ID: "shadow_world_readable", Category: "perms", Title: "s", Severity: model.SevCritical, Target: "/etc/shadow"}

	var got []model.Event
	emit := func(e model.Event) error { got = append(got, e); return nil }

	// Scan 1: both new -> two events.
	c.emitFindings([]Finding{redis, shadow}, emit)
	if len(got) != 2 {
		t.Fatalf("scan 1 emitted %d, want 2", len(got))
	}

	// Scan 2: same two standing findings -> no new events.
	got = nil
	c.emitFindings([]Finding{redis, shadow}, emit)
	if len(got) != 0 {
		t.Fatalf("scan 2 emitted %d, want 0 (dedup)", len(got))
	}

	// Scan 3: redis fixed (absent), shadow remains -> redis key pruned, still silent.
	got = nil
	c.emitFindings([]Finding{shadow}, emit)
	if len(got) != 0 {
		t.Fatalf("scan 3 emitted %d, want 0", len(got))
	}
	if c.seen[dedupKey(redis)] {
		t.Error("fixed redis finding should have been pruned from seen")
	}

	// Scan 4: redis regresses -> re-emitted because its key was pruned.
	got = nil
	c.emitFindings([]Finding{redis, shadow}, emit)
	if len(got) != 1 || got[0].Title != "r" {
		t.Fatalf("scan 4 emitted %d, want 1 (redis regression)", len(got))
	}
}

func TestEmitFindingsDeliveryFailureDoesNotCommitButStillPrunes(t *testing.T) {
	c := New(Config{}, nil)
	old := Finding{ID: "old", Category: "ssh", Title: "old", Target: "/old"}
	fresh := Finding{ID: "fresh", Category: "ssh", Title: "fresh", Target: "/fresh"}
	c.seen[dedupKey(old)] = true

	if c.emitFindings([]Finding{fresh}, func(model.Event) error { panic("VULNSCAN_DELIVERY_SECRET") }) {
		t.Fatal("panicking delivery reported success")
	}
	if c.seen[dedupKey(fresh)] {
		t.Fatal("failed delivery committed the fresh finding")
	}
	if c.seen[dedupKey(old)] {
		t.Fatal("complete observation pass kept an absent finding after a failed delivery")
	}
}

func TestEmitFindingsPartialScanRetainsAbsenceState(t *testing.T) {
	c := New(Config{}, nil)
	old := Finding{ID: "old", Category: "ssh", Title: "old", Target: "/old"}
	fresh := Finding{ID: "fresh", Category: "ssh", Title: "fresh", Target: "/fresh"}
	c.seen[dedupKey(old)] = true
	var events []model.Event

	if !c.emitFindingsMode([]Finding{fresh}, func(event model.Event) error { events = append(events, event); return nil }, false) {
		t.Fatal("healthy delivery from partial scan failed")
	}
	if len(events) != 1 || !c.seen[dedupKey(fresh)] {
		t.Fatalf("partial scan did not report positive fact: events=%d seen=%v", len(events), c.seen)
	}
	if !c.seen[dedupKey(old)] {
		t.Fatal("partial scan pruned an absent finding")
	}
}

func TestOversizedSSHDConfigIsIncomplete(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, sshdConfigRelPath)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, vsMaxConfigBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	findings, complete := checkSSHDComplete(root)
	if complete || len(findings) != 0 {
		t.Fatalf("oversized config: complete=%v findings=%d", complete, len(findings))
	}
}

func TestMySQLIncludeEscapeIsIncomplete(t *testing.T) {
	root := t.TempDir()
	files, complete := dsMySQLIncludeFilesComplete(root, "!include ../../outside.cnf\n")
	if complete || len(files) != 0 {
		t.Fatalf("escaping include: complete=%v files=%v", complete, files)
	}
}

// TestScanCleanHostEmitsNothing points the collector at an empty root; with no
// config/paths present every checker returns nil and scan emits nothing. This
// holds for the skeleton stubs and after the real checkers land.
func TestScanCleanHostEmitsNothing(t *testing.T) {
	c := New(Config{Root: t.TempDir()}, nil)
	var got []model.Event
	c.scan(func(e model.Event) error { got = append(got, e); return nil })
	if len(got) != 0 {
		t.Errorf("clean host emitted %d events, want 0", len(got))
	}
}
