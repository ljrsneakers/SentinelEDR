package fim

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

// M4.517a: FIM saves or deletes a baseline entry only after every event of that
// mutation was accepted, keeps a rejected cold-start summary pending, and keeps
// running after a rejected first scan instead of returning to Supervisor.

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

func receiptStoreHas(s *failingBaselineStore, path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.entries[path]
	return ok
}

func receiptBaselineHas(c *Collector, path string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.baseline[path]
	return ok
}

func receiptWarmCollector(t *testing.T, dir string) (*Collector, *failingBaselineStore) {
	t.Helper()
	store := &failingBaselineStore{entries: map[string]Entry{}}
	c := New(Config{Paths: []string{dir}}, testLogger())
	c.store = store
	if err := c.scan(context.Background(), func(model.Event) error { return nil }, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	return c, store
}

func TestScanRejectedMutationIsNotSavedAndIsReReported(t *testing.T) {
	for _, rejection := range []error{collector.ErrQueueFull, collector.ErrStopping} {
		t.Run(rejection.Error(), func(t *testing.T) {
			dir := t.TempDir()
			c, store := receiptWarmCollector(t, dir)
			a, b := filepath.Join(dir, "a.txt"), filepath.Join(dir, "b.txt")
			writeFile(t, a, "alpha")
			writeFile(t, b, "bravo")

			first := &receiptEmitter{limit: 1, err: rejection}
			if err := c.scan(context.Background(), first.emit, false); !errors.Is(err, errEventDeliveryFailed) {
				t.Fatalf("scan = %v, want errEventDeliveryFailed", err)
			}
			if first.offers != 2 || len(first.accepted) != 1 {
				t.Fatalf("offers=%d accepted=%d, want 2/1", first.offers, len(first.accepted))
			}
			sent := first.accepted[0].TraceKey
			unsent := a
			if sent == a {
				unsent = b
			}
			if !receiptStoreHas(store, sent) || !receiptBaselineHas(c, sent) {
				t.Fatal("accepted mutation was not saved and committed")
			}
			if receiptStoreHas(store, unsent) || receiptBaselineHas(c, unsent) {
				t.Fatal("rejected mutation was saved or committed")
			}

			second := &receiptEmitter{limit: -1}
			if err := c.scan(context.Background(), second.emit, false); err != nil {
				t.Fatalf("retry scan: %v", err)
			}
			if len(second.accepted) != 1 || second.accepted[0].TraceKey != unsent {
				t.Fatalf("retry events %+v, want only the unsent %s", second.accepted, unsent)
			}
			if !receiptStoreHas(store, unsent) || !receiptBaselineHas(c, unsent) {
				t.Fatal("retried mutation was not committed after acceptance")
			}
		})
	}
}

func TestScanRejectedDeletionIsNotDeleted(t *testing.T) {
	dir := t.TempDir()
	gone := filepath.Join(dir, "gone.txt")
	writeFile(t, gone, "here")
	c, store := receiptWarmCollector(t, dir)
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	rejected := &receiptEmitter{limit: 0, err: collector.ErrQueueFull}
	if err := c.scan(context.Background(), rejected.emit, false); !errors.Is(err, errEventDeliveryFailed) {
		t.Fatalf("scan = %v", err)
	}
	if !receiptStoreHas(store, gone) || !receiptBaselineHas(c, gone) {
		t.Fatal("rejected deletion removed the baseline entry")
	}
	accepted := &receiptEmitter{limit: -1}
	if err := c.scan(context.Background(), accepted.emit, false); err != nil {
		t.Fatal(err)
	}
	if len(accepted.accepted) != 1 || accepted.accepted[0].Data["op"] != opDeleted {
		t.Fatalf("retry events %+v, want the deletion", accepted.accepted)
	}
	if receiptStoreHas(store, gone) || receiptBaselineHas(c, gone) {
		t.Fatal("accepted deletion was not applied")
	}
}

// TestColdBaselineSummaryStaysPending: the cold baseline is established before
// its summary is offered; a rejected summary stays pending and is re-offered
// first, and while it is rejected nothing else is committed.
func TestColdBaselineSummaryStaysPending(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "one.txt"), "one")
	writeFile(t, filepath.Join(dir, "two.txt"), "two")
	store := &failingBaselineStore{entries: map[string]Entry{}}
	c := New(Config{Paths: []string{dir}}, testLogger())
	c.store = store

	cold := &receiptEmitter{limit: 0, err: collector.ErrQueueFull}
	if err := c.scan(context.Background(), cold.emit, true); !errors.Is(err, errEventDeliveryFailed) {
		t.Fatalf("cold scan = %v", err)
	}
	if !c.summaryPending || c.summaryFiles != 2 || !receiptStoreHas(store, filepath.Join(dir, "one.txt")) {
		t.Fatalf("pending=%v files=%d, want baseline established and summary pending", c.summaryPending, c.summaryFiles)
	}

	added := filepath.Join(dir, "added.txt")
	writeFile(t, added, "added after cold start")
	again := &receiptEmitter{limit: 0, err: collector.ErrQueueFull}
	if err := c.scan(context.Background(), again.emit, false); !errors.Is(err, errEventDeliveryFailed) {
		t.Fatalf("warm scan = %v", err)
	}
	if again.offers != 1 || receiptStoreHas(store, added) || !c.summaryPending {
		t.Fatalf("offers=%d saved=%v pending=%v, want only the summary offered and nothing committed",
			again.offers, receiptStoreHas(store, added), c.summaryPending)
	}

	ok := &receiptEmitter{limit: -1}
	if err := c.scan(context.Background(), ok.emit, false); err != nil {
		t.Fatal(err)
	}
	if len(ok.accepted) != 2 || ok.accepted[0].Title != "FIM baseline established" ||
		ok.accepted[0].Data["file_count"] != 2 || ok.accepted[1].TraceKey != added {
		t.Fatalf("events %+v, want summary first then the added file", ok.accepted)
	}
	if c.summaryPending {
		t.Fatal("accepted summary still pending")
	}
	quiet := &receiptEmitter{limit: -1}
	if err := c.scan(context.Background(), quiet.emit, false); err != nil || quiet.offers != 0 {
		t.Fatalf("converged scan offers=%d err=%v", quiet.offers, err)
	}
}

// TestRunKeepsRunningAfterRejectedFirstScan: a rejected cold-start summary is
// logged and retried by the ticker; Run does not return it to Supervisor.
func TestRunKeepsRunningAfterRejectedFirstScan(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "a")
	c := New(Config{Paths: []string{dir}, ScanInterval: 5 * time.Millisecond}, testLogger())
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
