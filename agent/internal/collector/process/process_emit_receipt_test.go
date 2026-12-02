package process

import (
	"io"
	"log/slog"
	"testing"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// M4.517a: the process collector commits a dedup key only after the pipeline
// accepts its event (D-30 stage 1), stops offering after the first rejection,
// and still finishes the observation pass (pruning and the #394 bound).

// receiptEmitter accepts the first limit offers (all when limit < 0) and
// rejects every later one with err.
type receiptEmitter struct {
	limit    int
	err      error
	offers   int
	accepted []model.Event
}

func (r *receiptEmitter) emit(e model.Event) error {
	r.offers++
	if r.limit >= 0 && len(r.accepted) >= r.limit {
		return r.err
	}
	r.accepted = append(r.accepted, e)
	return nil
}

func receiptPIDs(t *testing.T, events []model.Event) map[int]bool {
	t.Helper()
	pids := make(map[int]bool, len(events))
	for _, e := range events {
		pid, ok := e.Data["pid"].(int)
		if !ok || pids[pid] {
			t.Fatalf("event pid %v missing or delivered twice", e.Data["pid"])
		}
		pids[pid] = true
	}
	return pids
}

func TestEmitProcessesRejectedEventsRetriedNextScan(t *testing.T) {
	for _, rejection := range []error{collector.ErrQueueFull, collector.ErrStopping} {
		t.Run(rejection.Error(), func(t *testing.T) {
			c := New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			stale := ProcInfo{PID: 99, Comm: "xmrig"}
			c.seen[dedupKey(stale, Detection{ID: "miner"})] = true
			procs := boundTestMiners(1, 5)

			first := &receiptEmitter{limit: 2, err: rejection}
			if c.emitProcesses(procs, first.emit, true) {
				t.Fatal("rejected pass reported full delivery")
			}
			if first.offers != 3 {
				t.Fatalf("offers after first rejection = %d, want 3 (stop emitting)", first.offers)
			}
			delivered := receiptPIDs(t, first.accepted)
			if len(c.seen) != 2 {
				t.Fatalf("seen=%d after rejection, want only the 2 accepted keys (stale pruned)", len(c.seen))
			}
			for pid := range delivered {
				if !c.seen[dedupKey(procs[pid], Detection{ID: "miner"})] {
					t.Fatalf("accepted pid %d not committed", pid)
				}
			}

			second := &receiptEmitter{limit: -1}
			if !c.emitProcesses(procs, second.emit, true) {
				t.Fatal("healthy retry reported failure")
			}
			retried := receiptPIDs(t, second.accepted)
			if len(retried) != 3 {
				t.Fatalf("retry delivered %d, want the 3 rejected/unsent", len(retried))
			}
			for pid := range retried {
				if delivered[pid] {
					t.Fatalf("pid %d delivered twice", pid)
				}
			}
			if len(c.seen) != 5 {
				t.Fatalf("seen=%d, want all 5", len(c.seen))
			}
			third := &receiptEmitter{limit: -1}
			c.emitProcesses(procs, third.emit, true)
			if third.offers != 0 {
				t.Fatalf("converged scan offered %d events", third.offers)
			}
		})
	}
}

// TestEmitProcessesRejectingIncompleteScansStayBounded: a persistently rejecting
// pipeline on incomplete censuses with fresh detections every round must still
// apply maxSeenKeys (the abort path runs the bound too, #394).
func TestEmitProcessesRejectingIncompleteScansStayBounded(t *testing.T) {
	c := boundTestCollector()
	const batch, accept = 4200, 4096
	rounds := maxSeenKeys/accept + 3
	committed := 0
	for r := 0; r < rounds; r++ {
		procs := boundTestMiners(1+r*batch, batch)
		em := &receiptEmitter{limit: accept, err: collector.ErrQueueFull}
		if c.emitProcesses(procs, em.emit, false) {
			t.Fatalf("round %d: rejecting pass reported delivery", r)
		}
		committed += len(em.accepted)
		if len(c.seen) > maxSeenKeys {
			t.Fatalf("round %d: seen=%d exceeds bound %d", r, len(c.seen), maxSeenKeys)
		}
		for pid := range receiptPIDs(t, em.accepted) {
			if !c.seen[dedupKey(procs[pid], boundTestDetection)] {
				t.Fatalf("round %d: accepted key dropped by the bound", r)
			}
		}
	}
	if committed <= maxSeenKeys {
		t.Fatalf("test never crossed the bound: committed=%d", committed)
	}
}

func TestEmitProcessesNilEmitterCommitsNothing(t *testing.T) {
	c := boundTestCollector()
	if c.emitProcesses(boundTestMiners(1, 3), nil, true) || len(c.seen) != 0 {
		t.Fatalf("nil emitter committed %d keys", len(c.seen))
	}
}
