package siteguard

import (
	"io"
	"log/slog"
	"strconv"
	"testing"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// M4.517a: siteguard commits a dedup key only after the pipeline accepts the event,
// stops offering after the first rejection, and still prunes keys absent from
// the observation pass.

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
			ID: "docroot_world_writable", Category: catPermission, Title: "receipt",
			Severity: model.SevHigh, Target: "/www/wwwroot/receipt-" + strconv.Itoa(first+i),
		}
	}
	return out
}

func TestEmitFindingsRejectedEventsRetriedNextScan(t *testing.T) {
	for _, rejection := range []error{collector.ErrQueueFull, collector.ErrStopping} {
		t.Run(rejection.Error(), func(t *testing.T) {
			c := New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			stale := receiptFindings(1000, 1)[0]
			c.seen[dedupKey(stale)] = true
			findings := receiptFindings(1, 5)

			first := &receiptEmitter{limit: 2, err: rejection}
			if c.emitFindings(findings, first.emit) {
				t.Fatal("rejected pass reported delivery")
			}
			if first.offers != 3 || len(first.accepted) != 2 {
				t.Fatalf("offers=%d accepted=%d, want 3/2 (stop after the first rejection)", first.offers, len(first.accepted))
			}
			if c.seen[dedupKey(stale)] {
				t.Fatal("observation pass kept an absent key after a rejection")
			}
			for i, f := range findings {
				if c.seen[dedupKey(f)] != (i < 2) {
					t.Fatalf("finding %d committed=%v, want only accepted ones", i, c.seen[dedupKey(f)])
				}
			}

			second := &receiptEmitter{limit: -1}
			if !c.emitFindings(findings, second.emit) || len(second.accepted) != 3 {
				t.Fatalf("retry accepted %d, want the 3 unsent", len(second.accepted))
			}
			for i, e := range second.accepted {
				if e.TraceKey != c.event(findings[i+2]).TraceKey {
					t.Fatalf("retry %d = %q, want finding %d", i, e.TraceKey, i+2)
				}
			}
			third := &receiptEmitter{limit: -1}
			c.emitFindings(findings, third.emit)
			if third.offers != 0 || len(c.seen) != len(findings) {
				t.Fatalf("converged scan offers=%d seen=%d", third.offers, len(c.seen))
			}
		})
	}
}

// TestEmitFindingsPersistentRejectionStaysBounded: a pipeline that keeps
// rejecting cannot grow the dedup table past what one pass observes.
func TestEmitFindingsPersistentRejectionStaysBounded(t *testing.T) {
	c := New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for r := 0; r < 20; r++ {
		findings := receiptFindings(r*100, 100)
		em := &receiptEmitter{limit: 10, err: collector.ErrQueueFull}
		c.emitFindings(findings, em.emit)
		if len(c.seen) != 10 {
			t.Fatalf("round %d: seen=%d, want only this pass's 10 accepted keys", r, len(c.seen))
		}
	}
}

// TestRejectedSiteInventoryCensusResentNextScan: the site_inventory census key
// never changes across scans, so committing it before acceptance would withhold
// the Center site registry until restart. A rejected census is re-sent.
func TestRejectedSiteInventoryCensusResentNextScan(t *testing.T) {
	c := New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	sites := []Site{{Domain: "a.example", DocRoot: "/www/wwwroot/a.example", Source: "nginx"}}
	findings := []Finding{c.inventoryFinding(sites)}

	rejected := &receiptEmitter{limit: 0, err: collector.ErrQueueFull}
	if c.emitFindings(findings, rejected.emit) || rejected.offers != 1 || len(c.seen) != 0 {
		t.Fatalf("rejected census: offers=%d seen=%d", rejected.offers, len(c.seen))
	}
	resend := &receiptEmitter{limit: -1}
	if !c.emitFindings(findings, resend.emit) || len(resend.accepted) != 1 ||
		resend.accepted[0].Data["site_count"] != 1 {
		t.Fatalf("census not re-sent: %+v", resend.accepted)
	}
	quiet := &receiptEmitter{limit: -1}
	c.emitFindings(findings, quiet.emit)
	if quiet.offers != 0 {
		t.Fatalf("accepted census re-sent %d times", quiet.offers)
	}
}
