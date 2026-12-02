package process

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// boundTestDetection is the single rule every boundTestMiners process fires.
var boundTestDetection = Detection{ID: "miner"}

// boundTestMiners returns n processes with consecutive PIDs starting at
// firstPID. Each carries only a known miner comm (no exe, cmdline or parent),
// so every process fires exactly one miner detection with its own dedup key.
func boundTestMiners(firstPID, n int) map[int]ProcInfo {
	procs := make(map[int]ProcInfo, n)
	for pid := firstPID; pid < firstPID+n; pid++ {
		procs[pid] = ProcInfo{PID: pid, Comm: "xmrig"}
	}
	return procs
}

// boundTestCollector builds a collector whose diagnostics are discarded.
func boundTestCollector() *Collector {
	return New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// processPanicHandler is a slog handler whose every record panics, standing in
// for a broken diagnostic sink.
type processPanicHandler struct{}

func (processPanicHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (processPanicHandler) Handle(context.Context, slog.Record) error { panic("PROCESS_LOG_SECRET") }
func (h processPanicHandler) WithAttrs([]slog.Attr) slog.Handler      { return h }
func (h processPanicHandler) WithGroup(string) slog.Handler           { return h }

// TestEmitProcessesIncompleteSeenStaysBounded is the D-24 regression: a
// persistently incomplete census that keeps observing fresh detections (exited
// PIDs are never re-observed) must not grow the de-dup table past maxSeenKeys,
// while every fresh detection is still reported exactly once, every key observed
// in the current scan survives the bound, and the drop is logged with a fixed
// message carrying no process metadata.
func TestEmitProcessesIncompleteSeenStaysBounded(t *testing.T) {
	var logs bytes.Buffer
	c := New(Config{}, slog.New(slog.NewTextHandler(&logs, nil)))
	const batch = 4096
	rounds := maxSeenKeys/batch + 3 // cumulative distinct keys well past the bound
	for r := 0; r < rounds; r++ {
		procs := boundTestMiners(1+r*batch, batch)
		emitted := 0
		if !c.emitProcesses(procs, func(model.Event) error { emitted++; return nil }, false) {
			t.Fatalf("round %d: healthy incomplete delivery failed", r)
		}
		if emitted != batch {
			t.Fatalf("round %d: emitted %d fresh detections, want %d", r, emitted, batch)
		}
		if len(c.seen) > maxSeenKeys {
			t.Fatalf("round %d: seen holds %d keys, bound is %d", r, len(c.seen), maxSeenKeys)
		}
		for _, p := range procs {
			if !c.seen[dedupKey(p, boundTestDetection)] {
				t.Fatalf("round %d: key observed in this scan was dropped", r)
			}
		}
	}
	out := logs.String()
	if !strings.Contains(out, "process dedup state reached bound on incomplete snapshot; unobserved keys dropped") {
		t.Fatalf("bound drop was not logged: %q", out)
	}
	if strings.Contains(out, "xmrig") {
		t.Fatalf("bound log carried dynamic process metadata: %q", out)
	}
}

// TestEmitProcessesIncompleteBoundDropsOnlyUnobserved pins the over-bound policy
// at its exact edge: at the bound an incomplete scan still retains absence state
// as before; one key past it keeps only the keys observed in that scan without
// re-emitting them; and a dropped detection seen again re-alerts once (a
// duplicate, never a miss). A panicking log sink must not disturb any of it.
func TestEmitProcessesIncompleteBoundDropsOnlyUnobserved(t *testing.T) {
	c := New(Config{}, slog.New(processPanicHandler{}))
	stale := boundTestMiners(1, maxSeenKeys)
	for _, p := range stale {
		c.seen[dedupKey(p, boundTestDetection)] = true
	}
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitProcesses(nil, emit, false) {
		t.Fatal("empty incomplete scan failed")
	}
	if emitted != 0 || len(c.seen) != maxSeenKeys {
		t.Fatalf("at the bound: emitted=%d seen=%d, want 0 and %d (absence state retained)", emitted, len(c.seen), maxSeenKeys)
	}

	keep := stale[1]
	fresh := ProcInfo{PID: maxSeenKeys + 1, Comm: "xmrig"}
	if !c.emitProcesses(map[int]ProcInfo{keep.PID: keep, fresh.PID: fresh}, emit, false) {
		t.Fatal("over-bound incomplete scan failed despite a panicking log sink")
	}
	if emitted != 1 {
		t.Fatalf("over-bound scan emitted %d, want only the fresh detection", emitted)
	}
	if len(c.seen) != 2 || !c.seen[dedupKey(keep, boundTestDetection)] || !c.seen[dedupKey(fresh, boundTestDetection)] {
		t.Fatalf("over-bound scan left %d keys, want exactly the 2 observed in it", len(c.seen))
	}

	emitted = 0
	again := stale[2]
	if !c.emitProcesses(map[int]ProcInfo{again.PID: again, keep.PID: keep, fresh.PID: fresh}, emit, false) {
		t.Fatal("post-bound incomplete scan failed")
	}
	if emitted != 1 || !c.seen[dedupKey(again, boundTestDetection)] {
		t.Fatalf("dropped detection seen again: emitted=%d, want exactly 1 re-alert", emitted)
	}
}

// TestEmitProcessesIncompleteLiveSetAboveBoundIsNotReemitted characterizes why
// the bound drops only unobserved keys instead of clearing the table: when the
// live detection set alone exceeds maxSeenKeys, a clear-all policy would re-emit
// the whole live set on every incomplete tick. Observed keys must instead stay
// committed, so the next identical scan is silent.
func TestEmitProcessesIncompleteLiveSetAboveBoundIsNotReemitted(t *testing.T) {
	c := boundTestCollector()
	live := boundTestMiners(1, maxSeenKeys+64)
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitProcesses(live, emit, false) || emitted != len(live) {
		t.Fatalf("first incomplete scan emitted %d, want %d", emitted, len(live))
	}
	emitted = 0
	if !c.emitProcesses(live, emit, false) {
		t.Fatal("second incomplete scan failed")
	}
	if emitted != 0 || len(c.seen) != len(live) {
		t.Fatalf("second identical incomplete scan: emitted=%d seen=%d, want 0 and %d", emitted, len(c.seen), len(live))
	}
}

// TestEmitProcessesCompleteSnapshotUnaffectedByBound pins that the bound only
// governs incomplete scans: a complete census keeps every live key even above
// maxSeenKeys, stays silent on a repeat, and still prunes absent keys.
func TestEmitProcessesCompleteSnapshotUnaffectedByBound(t *testing.T) {
	c := boundTestCollector()
	live := boundTestMiners(1, maxSeenKeys+64)
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitProcesses(live, emit, true) || emitted != len(live) || len(c.seen) != len(live) {
		t.Fatalf("complete scan: emitted=%d seen=%d, want %d both", emitted, len(c.seen), len(live))
	}
	emitted = 0
	if !c.emitProcesses(live, emit, true) || emitted != 0 || len(c.seen) != len(live) {
		t.Fatalf("repeat complete scan: emitted=%d seen=%d, want 0 and %d", emitted, len(c.seen), len(live))
	}
	if !c.emitProcesses(boundTestMiners(1, 10), emit, true) || emitted != 0 || len(c.seen) != 10 {
		t.Fatalf("shrunk complete scan: emitted=%d seen=%d, want 0 and 10", emitted, len(c.seen))
	}
}
