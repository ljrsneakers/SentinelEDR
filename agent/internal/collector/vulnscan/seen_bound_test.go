package vulnscan

import (
	"context"
	"log/slog"
	"strconv"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// boundTestFindings returns n distinct world-writable cron drop-in findings,
// numbered from first, so every finding carries its own dedup key.
func boundTestFindings(first, n int) []Finding {
	findings := make([]Finding, n)
	for i := range findings {
		findings[i] = Finding{
			ID: "crontab_world_writable", Category: "perms", Title: "World-writable cron drop-in",
			Severity: model.SevHigh, Target: "/etc/cron.d/job-" + strconv.Itoa(first+i),
		}
	}
	return findings
}

// vulnscanPanicHandler is a slog handler whose every record panics, standing in
// for a broken diagnostic sink.
type vulnscanPanicHandler struct{}

func (vulnscanPanicHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (vulnscanPanicHandler) Handle(context.Context, slog.Record) error { panic("VULNSCAN_LOG_SECRET") }
func (h vulnscanPanicHandler) WithAttrs([]slog.Attr) slog.Handler      { return h }
func (h vulnscanPanicHandler) WithGroup(string) slog.Handler           { return h }

// TestEmitFindingsIncompleteSeenStaysBounded is the D-24 regression: a
// persistently incomplete scan that keeps observing fresh findings (removed
// drop-ins are never re-observed) must not grow the de-dup table past
// maxSeenKeys, while every fresh finding is still reported exactly once and every
// key observed in the current scan survives the bound.
func TestEmitFindingsIncompleteSeenStaysBounded(t *testing.T) {
	c := New(Config{}, nil)
	const batch = vsMaxDirEntries
	rounds := maxSeenKeys/batch + 3 // cumulative distinct keys well past the bound
	for r := 0; r < rounds; r++ {
		findings := boundTestFindings(1+r*batch, batch)
		emitted := 0
		if !c.emitFindingsMode(findings, func(model.Event) error { emitted++; return nil }, false) {
			t.Fatalf("round %d: healthy incomplete delivery failed", r)
		}
		if emitted != batch {
			t.Fatalf("round %d: emitted %d fresh findings, want %d", r, emitted, batch)
		}
		if len(c.seen) > maxSeenKeys {
			t.Fatalf("round %d: seen holds %d keys, bound is %d", r, len(c.seen), maxSeenKeys)
		}
		for _, f := range findings {
			if !c.seen[dedupKey(f)] {
				t.Fatalf("round %d: key observed in this scan was dropped", r)
			}
		}
	}
}

// TestEmitFindingsIncompleteBoundDropsOnlyUnobserved pins the over-bound policy
// at its exact edge: at the bound an incomplete scan still retains absence state
// as before; one key past it keeps only the keys observed in that scan without
// re-emitting them; and a dropped finding seen again re-alerts once (a
// duplicate, never a miss). A panicking log sink must not disturb any of it.
func TestEmitFindingsIncompleteBoundDropsOnlyUnobserved(t *testing.T) {
	c := New(Config{}, slog.New(vulnscanPanicHandler{}))
	stale := boundTestFindings(1, maxSeenKeys)
	for _, f := range stale {
		c.seen[dedupKey(f)] = true
	}
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitFindingsMode(nil, emit, false) {
		t.Fatal("empty incomplete scan failed")
	}
	if emitted != 0 || len(c.seen) != maxSeenKeys {
		t.Fatalf("at the bound: emitted=%d seen=%d, want 0 and %d (absence state retained)", emitted, len(c.seen), maxSeenKeys)
	}

	keep := stale[0]
	fresh := boundTestFindings(maxSeenKeys+1, 1)[0]
	if !c.emitFindingsMode([]Finding{keep, fresh}, emit, false) {
		t.Fatal("over-bound incomplete scan failed despite a panicking log sink")
	}
	if emitted != 1 {
		t.Fatalf("over-bound scan emitted %d, want only the fresh finding", emitted)
	}
	if len(c.seen) != 2 || !c.seen[dedupKey(keep)] || !c.seen[dedupKey(fresh)] {
		t.Fatalf("over-bound scan left %d keys, want exactly the 2 observed in it", len(c.seen))
	}

	emitted = 0
	if !c.emitFindingsMode([]Finding{stale[1], keep, fresh}, emit, false) {
		t.Fatal("post-bound incomplete scan failed")
	}
	if emitted != 1 || !c.seen[dedupKey(stale[1])] {
		t.Fatalf("dropped finding seen again: emitted=%d, want exactly 1 re-alert", emitted)
	}
}

// TestEmitFindingsIncompleteLiveSetAboveBoundIsNotReemitted characterizes why
// the bound drops only unobserved keys instead of clearing the table: when the
// live finding set alone exceeds maxSeenKeys (four maxed-out directory listings
// plus fixed targets), a clear-all policy would re-emit the whole live set on
// every incomplete tick. Observed keys must instead stay committed, so the next
// identical scan is silent.
func TestEmitFindingsIncompleteLiveSetAboveBoundIsNotReemitted(t *testing.T) {
	c := New(Config{}, nil)
	live := boundTestFindings(1, maxSeenKeys+64)
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitFindingsMode(live, emit, false) || emitted != len(live) {
		t.Fatalf("first incomplete scan emitted %d, want %d", emitted, len(live))
	}
	emitted = 0
	if !c.emitFindingsMode(live, emit, false) {
		t.Fatal("second incomplete scan failed")
	}
	if emitted != 0 || len(c.seen) != len(live) {
		t.Fatalf("second identical incomplete scan: emitted=%d seen=%d, want 0 and %d", emitted, len(c.seen), len(live))
	}
}

// TestEmitFindingsCompleteScanUnaffectedByBound pins that the bound only governs
// incomplete scans: a complete scan keeps every live key even above
// maxSeenKeys, stays silent on a repeat, and still prunes absent keys.
func TestEmitFindingsCompleteScanUnaffectedByBound(t *testing.T) {
	c := New(Config{}, nil)
	live := boundTestFindings(1, maxSeenKeys+64)
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitFindingsMode(live, emit, true) || emitted != len(live) || len(c.seen) != len(live) {
		t.Fatalf("complete scan: emitted=%d seen=%d, want %d both", emitted, len(c.seen), len(live))
	}
	emitted = 0
	if !c.emitFindingsMode(live, emit, true) || emitted != 0 || len(c.seen) != len(live) {
		t.Fatalf("repeat complete scan: emitted=%d seen=%d, want 0 and %d", emitted, len(c.seen), len(live))
	}
	if !c.emitFindingsMode(live[:10], emit, true) || emitted != 0 || len(c.seen) != 10 {
		t.Fatalf("shrunk complete scan: emitted=%d seen=%d, want 0 and 10", emitted, len(c.seen))
	}
}
