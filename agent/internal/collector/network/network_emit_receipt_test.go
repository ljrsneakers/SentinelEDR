package network

import (
	"io"
	"log/slog"
	"testing"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// M4.517a: network dedup keys are committed only after acceptance; the first
// rejection stops offering while the pass still prunes and bounds (#394).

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

// receiptC2Conns returns n established outbound connections to a C2 port, each
// with its own PID and so its own c2_port dedup key.
func receiptC2Conns(firstPID, n int) []ConnInfo {
	conns := make([]ConnInfo, n)
	for i := range conns {
		conns[i] = ConnInfo{
			Proto: "tcp", LocalPort: 40000 + i%20000, RemoteIP: "45.9.148.99", RemotePort: 4444,
			PID: firstPID + i, State: StateEstablished,
		}
	}
	return conns
}

func receiptC2Key(c ConnInfo) string { return dedupKey(c, Detection{ID: "c2_port"}) }

func TestEmitConnectionsRejectedEventsRetriedNextScan(t *testing.T) {
	for _, rejection := range []error{collector.ErrQueueFull, collector.ErrStopping} {
		t.Run(rejection.Error(), func(t *testing.T) {
			c := New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			stale := ConnInfo{Proto: "tcp", LocalPort: 1337, PID: 7, State: StateListen, Comm: "nc"}
			staleKey := dedupKey(stale, Detection{ID: "backdoor_listener"})
			c.seen[staleKey] = true
			conns := receiptC2Conns(100, 5)

			first := &receiptEmitter{limit: 2, err: rejection}
			if c.emitConnections(conns, first.emit, true) {
				t.Fatal("rejected pass reported delivery")
			}
			if first.offers != 3 || len(first.accepted) != 2 {
				t.Fatalf("offers=%d accepted=%d, want 3/2", first.offers, len(first.accepted))
			}
			if c.seen[staleKey] {
				t.Fatal("complete pass kept an absent key after a rejection")
			}
			for i, conn := range conns {
				if c.seen[receiptC2Key(conn)] != (i < 2) {
					t.Fatalf("conn %d committed=%v, want only accepted ones", i, c.seen[receiptC2Key(conn)])
				}
			}

			second := &receiptEmitter{limit: -1}
			if !c.emitConnections(conns, second.emit, true) || len(second.accepted) != 3 {
				t.Fatalf("retry accepted %d, want the 3 unsent", len(second.accepted))
			}
			for _, e := range second.accepted {
				if e.Data["pid"] == conns[0].PID || e.Data["pid"] == conns[1].PID {
					t.Fatalf("accepted connection re-emitted: %v", e.Data["pid"])
				}
			}
			third := &receiptEmitter{limit: -1}
			c.emitConnections(conns, third.emit, true)
			if third.offers != 0 || len(c.seen) != 5 {
				t.Fatalf("converged scan offers=%d seen=%d", third.offers, len(c.seen))
			}
		})
	}
}

func TestEmitConnectionsRejectingIncompleteScansStayBounded(t *testing.T) {
	c := New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	const batch, accept = 4200, 4096
	rounds := maxSeenKeys/accept + 3
	committed := 0
	for r := 0; r < rounds; r++ {
		conns := receiptC2Conns(1+r*batch, batch)
		em := &receiptEmitter{limit: accept, err: collector.ErrQueueFull}
		if c.emitConnections(conns, em.emit, false) {
			t.Fatalf("round %d: rejecting pass reported delivery", r)
		}
		committed += len(em.accepted)
		if len(c.seen) > maxSeenKeys {
			t.Fatalf("round %d: seen=%d exceeds bound %d", r, len(c.seen), maxSeenKeys)
		}
		for _, conn := range conns[:accept] {
			if !c.seen[receiptC2Key(conn)] {
				t.Fatalf("round %d: accepted key dropped", r)
			}
		}
	}
	if committed <= maxSeenKeys {
		t.Fatalf("never crossed the bound: committed=%d", committed)
	}
}
