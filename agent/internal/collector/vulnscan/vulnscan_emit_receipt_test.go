package vulnscan

import (
	"io"
	"log/slog"
	"strconv"
	"testing"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// M4.517a: vulnscan dedup keys are committed only after the pipeline accepts the
// event; the first rejection stops offering while the pass still prunes and
// applies maxSeenKeys (#394).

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

func receiptFindings(first, n int) []Finding {
	out := make([]Finding, n)
	for i := range out {
		out[i] = Finding{
			ID: "crontab_world_writable", Category: "perms", Title: "receipt",
			Severity: model.SevHigh, Target: "/etc/cron.d/receipt-" + strconv.Itoa(first+i),
		}
	}
	return out
}

func receiptCollector() *Collector {
	return New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestEmitFindingsRejectedEventsRetriedNextScan(t *testing.T) {
	for _, rejection := range []error{collector.ErrQueueFull, collector.ErrStopping} {
		for _, complete := range []bool{true, false} {
			t.Run(rejection.Error()+"/complete="+strconv.FormatBool(complete), func(t *testing.T) {
				c := receiptCollector()
				stale := receiptFindings(1000, 1)[0]
				c.seen[dedupKey(stale)] = true
				findings := receiptFindings(1, 5)

				first := &receiptEmitter{limit: 2, err: rejection}
				if c.emitFindingsMode(findings, first.emit, complete) {
					t.Fatal("rejected pass reported delivery")
				}
				if first.offers != 3 || len(first.accepted) != 2 {
					t.Fatalf("offers=%d accepted=%d, want 3/2", first.offers, len(first.accepted))
				}
				if c.seen[dedupKey(stale)] == complete {
					t.Fatalf("stale key kept=%v on complete=%v pass after rejection", c.seen[dedupKey(stale)], complete)
				}
				for i, f := range findings {
					if c.seen[dedupKey(f)] != (i < 2) {
						t.Fatalf("finding %d committed=%v, want only accepted ones", i, c.seen[dedupKey(f)])
					}
				}

				second := &receiptEmitter{limit: -1}
				if !c.emitFindingsMode(findings, second.emit, complete) || len(second.accepted) != 3 {
					t.Fatalf("retry accepted %d, want the 3 unsent", len(second.accepted))
				}
				for i, e := range second.accepted {
					if e.TraceKey != c.event(findings[i+2]).TraceKey {
						t.Fatalf("retry %d = %q, want finding %d", i, e.TraceKey, i+2)
					}
				}
				third := &receiptEmitter{limit: -1}
				c.emitFindingsMode(findings, third.emit, complete)
				if third.offers != 0 {
					t.Fatalf("converged scan offered %d", third.offers)
				}
			})
		}
	}
}

func TestEmitFindingsRejectingIncompleteScansStayBounded(t *testing.T) {
	c := receiptCollector()
	accept := maxSeenKeys / 4
	batch := accept + 64
	rounds := maxSeenKeys/accept + 3
	committed := 0
	for r := 0; r < rounds; r++ {
		findings := receiptFindings(1+r*batch, batch)
		em := &receiptEmitter{limit: accept, err: collector.ErrQueueFull}
		if c.emitFindingsMode(findings, em.emit, false) {
			t.Fatalf("round %d: rejecting pass reported delivery", r)
		}
		committed += len(em.accepted)
		if len(c.seen) > maxSeenKeys {
			t.Fatalf("round %d: seen=%d exceeds bound %d", r, len(c.seen), maxSeenKeys)
		}
		for _, f := range findings[:accept] {
			if !c.seen[dedupKey(f)] {
				t.Fatalf("round %d: accepted key dropped", r)
			}
		}
	}
	if committed <= maxSeenKeys {
		t.Fatalf("never crossed the bound: committed=%d", committed)
	}
}
