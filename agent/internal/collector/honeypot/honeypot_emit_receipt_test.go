package honeypot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// M4.517a: honeypot commits per path — a path whose tripwire was accepted (or
// that raised none) advances, a path whose tripwire was rejected keeps its old
// entry — falls back to the whole old baseline when restoring would exceed
// MaxDecoys, keeps a rejected cold summary pending, and keeps running after a
// rejected first scan.

type receiptEmitter struct {
	mu       sync.Mutex
	limit    int
	err      error
	offers   int
	accepted []model.Event
}

func (r *receiptEmitter) emit(e model.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.offers++
	if r.limit >= 0 && len(r.accepted) >= r.limit {
		return r.err
	}
	r.accepted = append(r.accepted, e)
	return nil
}

func (r *receiptEmitter) offerCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.offers
}

// receiptStore is an in-memory baseline store that counts SaveAll calls.
type receiptStore struct {
	hpMemStore
	saves int
}

func (s *receiptStore) SaveAll(m map[string]Decoy) error {
	s.saves++
	return s.hpMemStore.SaveAll(m)
}

func receiptWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func receiptBaseline(c *Collector) map[string]Decoy {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]Decoy, len(c.baseline))
	for k, v := range c.baseline {
		out[k] = v
	}
	return out
}

func receiptColdCollector(t *testing.T, cfg Config) (*Collector, *receiptStore) {
	t.Helper()
	c := New(cfg, nil)
	store := &receiptStore{hpMemStore: hpMemStore{m: map[string]Decoy{}}}
	c.store = store
	if err := c.scan(context.Background(), func(model.Event) error { return nil }, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	return c, store
}

func TestScanCommitsPerPathAfterPartialDelivery(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, ".env"), filepath.Join(dir, "id_rsa")
	receiptWrite(t, first, "seed")
	receiptWrite(t, second, "seed")
	c, store := receiptColdCollector(t, Config{Dirs: []string{dir}})
	old := receiptBaseline(c)

	receiptWrite(t, first, "tampered with more bytes")
	receiptWrite(t, second, "tampered with more bytes")
	partial := &receiptEmitter{limit: 1, err: collector.ErrQueueFull}
	savesBefore := store.saves
	if err := c.scan(context.Background(), partial.emit, false); !errors.Is(err, errHPEventDeliveryFailed) {
		t.Fatalf("scan = %v, want errHPEventDeliveryFailed", err)
	}
	if partial.offers != 2 || len(partial.accepted) != 1 || partial.accepted[0].Data["access_kind"] != accessWrite {
		t.Fatalf("offers=%d accepted=%+v", partial.offers, partial.accepted)
	}
	now := receiptBaseline(c)
	// checkWatch orders findings by path, so ".env" is offered first.
	if now[first].Size == old[first].Size {
		t.Fatal("accepted tripwire path did not advance")
	}
	if now[second] != old[second] {
		t.Fatal("rejected tripwire path advanced past its unsent event")
	}
	if store.saves != savesBefore+1 || store.m[second] != old[second] {
		t.Fatalf("persisted baseline does not match the per-path commit (saves=%d)", store.saves-savesBefore)
	}

	retry := &receiptEmitter{limit: -1}
	if err := c.scan(context.Background(), retry.emit, false); err != nil {
		t.Fatalf("retry scan: %v", err)
	}
	if len(retry.accepted) != 1 || retry.accepted[0].Entities["file"] != hpDisplayPath(second) {
		t.Fatalf("retry events %+v, want only the rejected path", retry.accepted)
	}
	quiet := &receiptEmitter{limit: -1}
	if err := c.scan(context.Background(), quiet.emit, false); err != nil || quiet.offers != 0 {
		t.Fatalf("converged scan offers=%d err=%v", quiet.offers, err)
	}
}

// TestScanMaxDecoysOverflowKeepsOldBaseline: with MaxDecoys=2, restoring a
// rejected deletion beside an accepted intruder would leave three entries, which
// the next load rejects. The whole previous baseline is kept and not persisted;
// the delivered intruder repeats (a duplicate) and the deletion is not lost.
func TestScanMaxDecoysOverflowKeepsOldBaseline(t *testing.T) {
	dir := t.TempDir()
	keep, deleted, intruder := filepath.Join(dir, ".env"), filepath.Join(dir, "z-decoy"), filepath.Join(dir, "a-intruder")
	receiptWrite(t, keep, "seed")
	receiptWrite(t, deleted, "seed")
	c, store := receiptColdCollector(t, Config{Dirs: []string{dir}, MaxDecoys: 2})
	old := receiptBaseline(c)
	if len(old) != 2 {
		t.Fatalf("cold baseline has %d decoys, want 2", len(old))
	}

	if err := os.Remove(deleted); err != nil {
		t.Fatal(err)
	}
	receiptWrite(t, intruder, "dropped")
	partial := &receiptEmitter{limit: 1, err: collector.ErrQueueFull}
	savesBefore := store.saves
	if err := c.scan(context.Background(), partial.emit, false); !errors.Is(err, errHPEventDeliveryFailed) {
		t.Fatalf("scan = %v, want errHPEventDeliveryFailed", err)
	}
	if len(partial.accepted) != 1 || partial.accepted[0].Data["access_kind"] != accessNew {
		t.Fatalf("accepted %+v, want the intruder first", partial.accepted)
	}
	if now := receiptBaseline(c); len(now) != 2 || now[keep] != old[keep] || now[deleted] != old[deleted] {
		t.Fatalf("baseline = %v, want the previous baseline kept whole", now)
	}
	if store.saves != savesBefore {
		t.Fatal("overflowing per-path commit was persisted")
	}

	retry := &receiptEmitter{limit: -1}
	if err := c.scan(context.Background(), retry.emit, false); err != nil {
		t.Fatalf("retry scan: %v", err)
	}
	kinds := map[any]int{}
	for _, e := range retry.accepted {
		kinds[e.Data["access_kind"]]++
	}
	if len(retry.accepted) != 2 || kinds[accessNew] != 1 || kinds[accessDelete] != 1 {
		t.Fatalf("retry events %+v, want the repeated intruder and the deletion", retry.accepted)
	}
	if now := receiptBaseline(c); len(now) != 2 || now[intruder].Path == "" {
		t.Fatalf("baseline after retry = %v", now)
	}
}

func TestColdSummaryStaysPendingAndBlocksCommit(t *testing.T) {
	dir := t.TempDir()
	decoy := filepath.Join(dir, ".env")
	receiptWrite(t, decoy, "seed")
	c := New(Config{Dirs: []string{dir}}, nil)

	cold := &receiptEmitter{limit: 0, err: collector.ErrQueueFull}
	if err := c.scan(context.Background(), cold.emit, true); !errors.Is(err, errHPEventDeliveryFailed) {
		t.Fatalf("cold scan = %v", err)
	}
	old := receiptBaseline(c)
	if !c.summaryPending || c.summaryDecoys != 1 || len(old) != 1 {
		t.Fatalf("pending=%v decoys=%d baseline=%d, want baseline established and summary pending",
			c.summaryPending, c.summaryDecoys, len(old))
	}

	receiptWrite(t, decoy, "tampered with more bytes")
	again := &receiptEmitter{limit: 0, err: collector.ErrQueueFull}
	if err := c.scan(context.Background(), again.emit, false); !errors.Is(err, errHPEventDeliveryFailed) {
		t.Fatalf("warm scan = %v", err)
	}
	if again.offers != 1 || receiptBaseline(c)[decoy] != old[decoy] {
		t.Fatal("rejected summary did not block the tripwire commit")
	}

	ok := &receiptEmitter{limit: -1}
	if err := c.scan(context.Background(), ok.emit, false); err != nil {
		t.Fatal(err)
	}
	if len(ok.accepted) != 2 || ok.accepted[0].Severity != model.SevInfo || ok.accepted[1].Data["access_kind"] != accessWrite {
		t.Fatalf("events %+v, want the summary then the write tripwire", ok.accepted)
	}
	if c.summaryPending {
		t.Fatal("accepted summary still pending")
	}
}

func TestRunKeepsRunningAfterRejectedFirstScan(t *testing.T) {
	dir := t.TempDir()
	receiptWrite(t, filepath.Join(dir, ".env"), "seed")
	c := New(Config{Dirs: []string{dir}, ScanInterval: 5 * time.Millisecond}, nil)
	em := &receiptEmitter{limit: 0, err: collector.ErrQueueFull}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, em.emit) }()
	deadline := time.After(2 * time.Second)
	for em.offerCount() < 3 {
		select {
		case err := <-done:
			t.Fatalf("Run returned %v after a rejected first scan", err)
		case <-deadline:
			t.Fatalf("summary re-offered %d times, want retries on the ticker", em.offerCount())
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
}
