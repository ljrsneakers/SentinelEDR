package privesc

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// boundTestFinding returns the i-th synthetic setuid finding. Every index yields
// its own target path, hence its own dedup key.
func boundTestFinding(i int) Finding {
	return Finding{
		ID: "suid_suspicious_path", Category: catSUID, Title: "bound",
		Severity: model.SevCritical, Target: "/tmp/bound-" + strconv.Itoa(i),
	}
}

// boundTestFindings returns n findings with consecutive indexes from first.
func boundTestFindings(first, n int) []Finding {
	out := make([]Finding, n)
	for i := range out {
		out[i] = boundTestFinding(first + i)
	}
	return out
}

// boundTestCollector builds a collector whose diagnostics are discarded.
func boundTestCollector() *Collector {
	return New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// privescPanicHandler is a slog handler whose every record panics, standing in
// for a broken diagnostic sink.
type privescPanicHandler struct{}

func (privescPanicHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (privescPanicHandler) Handle(context.Context, slog.Record) error { panic("PRIVESC_LOG_SECRET") }
func (h privescPanicHandler) WithAttrs([]slog.Attr) slog.Handler      { return h }
func (h privescPanicHandler) WithGroup(string) slog.Handler           { return h }

// TestEmitFindingsIncompleteSeenStaysBounded is the D-24 regression: a
// persistently incomplete pass that keeps observing fresh findings (removed
// targets are never re-observed) must not grow the de-dup table past
// maxSeenKeys, while every fresh finding is still reported exactly once, every
// key observed in the current pass survives the bound, and the drop is logged
// with a fixed message carrying no target path.
func TestEmitFindingsIncompleteSeenStaysBounded(t *testing.T) {
	var logs bytes.Buffer
	c := New(Config{}, slog.New(slog.NewTextHandler(&logs, nil)))
	const batch = 1024
	rounds := maxSeenKeys/batch + 3 // cumulative distinct keys well past the bound
	for r := 0; r < rounds; r++ {
		findings := boundTestFindings(r*batch, batch)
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
				t.Fatalf("round %d: key observed in this pass was dropped", r)
			}
		}
	}
	out := logs.String()
	if !strings.Contains(out, "privesc dedup state reached bound on incomplete scan; unobserved keys dropped") {
		t.Fatalf("bound drop was not logged: %q", out)
	}
	if strings.Contains(out, "/tmp/bound-") {
		t.Fatalf("bound log carried a target path: %q", out)
	}
}

// TestEmitFindingsIncompleteBoundDropsOnlyUnobserved pins the over-bound policy
// at its exact edge: at the bound an incomplete pass still retains absence state
// as before; one key past it keeps only the keys observed in that pass without
// re-emitting them; and a dropped finding seen again re-alerts once (a
// duplicate, never a miss). A panicking log sink must not disturb any of it.
func TestEmitFindingsIncompleteBoundDropsOnlyUnobserved(t *testing.T) {
	c := New(Config{}, slog.New(privescPanicHandler{}))
	stale := boundTestFindings(0, maxSeenKeys)
	for _, f := range stale {
		c.seen[dedupKey(f)] = true
	}
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitFindingsMode(nil, emit, false) {
		t.Fatal("empty incomplete pass failed")
	}
	if emitted != 0 || len(c.seen) != maxSeenKeys {
		t.Fatalf("at the bound: emitted=%d seen=%d, want 0 and %d (absence state retained)", emitted, len(c.seen), maxSeenKeys)
	}

	keep := stale[0]
	fresh := boundTestFinding(maxSeenKeys)
	if !c.emitFindingsMode([]Finding{keep, fresh}, emit, false) {
		t.Fatal("over-bound incomplete pass failed despite a panicking log sink")
	}
	if emitted != 1 {
		t.Fatalf("over-bound pass emitted %d, want only the fresh finding", emitted)
	}
	if len(c.seen) != 2 || !c.seen[dedupKey(keep)] || !c.seen[dedupKey(fresh)] {
		t.Fatalf("over-bound pass left %d keys, want exactly the 2 observed in it", len(c.seen))
	}

	emitted = 0
	if !c.emitFindingsMode([]Finding{stale[1], keep, fresh}, emit, false) {
		t.Fatal("post-bound incomplete pass failed")
	}
	if emitted != 1 || !c.seen[dedupKey(stale[1])] {
		t.Fatalf("dropped finding seen again: emitted=%d, want exactly 1 re-alert", emitted)
	}
}

// TestEmitFindingsIncompleteLiveSetAboveBoundIsNotReemitted characterizes why
// the bound drops only unobserved keys instead of clearing the table: when the
// live finding set alone exceeds maxSeenKeys, a clear-all policy would re-emit
// the whole live set on every incomplete tick. Observed keys must instead stay
// committed, so the next identical pass is silent.
func TestEmitFindingsIncompleteLiveSetAboveBoundIsNotReemitted(t *testing.T) {
	c := boundTestCollector()
	live := boundTestFindings(0, maxSeenKeys+64)
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitFindingsMode(live, emit, false) || emitted != len(live) {
		t.Fatalf("first incomplete pass emitted %d, want %d", emitted, len(live))
	}
	emitted = 0
	if !c.emitFindingsMode(live, emit, false) {
		t.Fatal("second incomplete pass failed")
	}
	if emitted != 0 || len(c.seen) != len(live) {
		t.Fatalf("second identical incomplete pass: emitted=%d seen=%d, want 0 and %d", emitted, len(c.seen), len(live))
	}
}

// TestEmitFindingsCompleteScanUnaffectedByBound pins that the bound only governs
// incomplete passes: a complete pass keeps every live key even above
// maxSeenKeys, stays silent on a repeat, and still prunes absent keys.
func TestEmitFindingsCompleteScanUnaffectedByBound(t *testing.T) {
	c := boundTestCollector()
	live := boundTestFindings(0, maxSeenKeys+64)
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitFindings(live, emit) || emitted != len(live) || len(c.seen) != len(live) {
		t.Fatalf("complete pass: emitted=%d seen=%d, want %d both", emitted, len(c.seen), len(live))
	}
	emitted = 0
	if !c.emitFindings(live, emit) || emitted != 0 || len(c.seen) != len(live) {
		t.Fatalf("repeat complete pass: emitted=%d seen=%d, want 0 and %d", emitted, len(c.seen), len(live))
	}
	if !c.emitFindings(live[:10], emit) || emitted != 0 || len(c.seen) != 10 {
		t.Fatalf("shrunk complete pass: emitted=%d seen=%d, want 0 and 10", emitted, len(c.seen))
	}
}
