package buffer

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

func TestHealthyDequeueDoesNotTakeWriterMutex(t *testing.T) {
	b, _ := openTemp(t, 10)
	mustEnqueue(t, b, model.Event{Title: "healthy"})

	b.writeMu.Lock()
	done := make(chan error, 1)
	go func() {
		events, err := b.Dequeue(1)
		if err == nil && (len(events) != 1 || events[0].Seq != 1) {
			err = errors.New("healthy dequeue returned the wrong event")
		}
		done <- err
	}()
	select {
	case err := <-done:
		b.writeMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		b.writeMu.Unlock()
		t.Fatal("healthy Dequeue blocked on the writer mutex")
	}
}

// TestEnqueueDoesNotEvictBelowCapDuringAck is the M3.35a regression: it forces
// the exact interleaving that used to silently drop an accepted-but-unshipped
// event while the queue was actually below capacity.
//
// The queue is filled to cap (3). A goroutine Acks the oldest key; the
// ackCommitHook parks that Ack *after* its transaction has committed the delete
// but *before* it decrements the in-memory count — the window in which count is
// stale-HIGH. A second goroutine Enqueues a fresh event during that window.
//
// Before the fix, the Enqueue's evictOldest read the stale-high count, computed
// live = count+1 > cap, and evicted the oldest surviving (never-shipped) event
// even though real occupancy was below cap — permanent evidence loss counted as
// a capacity eviction. With writeMu the Enqueue blocks until the Ack fully
// completes (count already decremented), so evictOldest sees the true occupancy
// and evicts nothing.
func TestEnqueueDoesNotEvictBelowCapDuringAck(t *testing.T) {
	b, _ := openTemp(t, 3)

	// Fill to cap: seqs 1,2,3.
	for i := 0; i < 3; i++ {
		mustEnqueue(t, b, model.Event{Title: "seed"})
	}
	if b.Len() != 3 || b.Dropped() != 0 {
		t.Fatalf("precondition: Len=%d Dropped=%d, want 3/0", b.Len(), b.Dropped())
	}

	atSeam := make(chan struct{})
	release := make(chan struct{})
	ackCommitHook = func() {
		close(atSeam)
		<-release
	}
	t.Cleanup(func() { ackCommitHook = nil })

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := b.Ack(1); err != nil {
			t.Errorf("ack: %v", err)
		}
	}()

	// Ack has committed the delete of key 1 (real occupancy now 2) but has NOT yet
	// decremented count — count is stale-high at 3.
	<-atSeam

	var enqSeq uint64
	wg.Add(1)
	go func() {
		defer wg.Done()
		s, err := b.Enqueue(model.Event{Title: "fresh"})
		if err != nil {
			t.Errorf("enqueue: %v", err)
			return
		}
		enqSeq = s
	}()

	// Give the Enqueue goroutine time to either (buggy) over-evict during the
	// stale-high window, or (fixed) block on writeMu until the Ack completes.
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()

	// The fresh event is seq 4; real occupancy went 3 -> (Ack) 2 -> (Enqueue) 3,
	// never exceeding cap, so nothing may be evicted.
	if enqSeq != 4 {
		t.Fatalf("fresh enqueue seq = %d, want 4", enqSeq)
	}
	if got := b.Dropped(); got != 0 {
		t.Fatalf("below-cap eviction leaked: Dropped=%d, want 0", got)
	}
	if got := b.Len(); got != 3 {
		t.Fatalf("Len=%d, want 3 (seqs 2,3,4 retained)", got)
	}
	evs, err := b.Dequeue(10)
	if err != nil {
		t.Fatalf("dequeue: %v", err)
	}
	gotSeqs := make([]uint64, len(evs))
	for i, e := range evs {
		gotSeqs[i] = e.Seq
	}
	want := []uint64{2, 3, 4}
	if len(gotSeqs) != len(want) {
		t.Fatalf("survivor seqs = %v, want %v", gotSeqs, want)
	}
	for i := range want {
		if gotSeqs[i] != want[i] {
			t.Fatalf("survivor seqs = %v, want %v (seq %d lost below cap)", gotSeqs, want, want[i])
		}
	}
}

// TestEnqueueDoesNotEvictBelowCapDuringPoisonCleanup is the poison-path sibling
// of the M3.35a Ack regression above: it forces the same stale-high window on
// Dequeue's poison-cleanup path, which the original M3.35a fix did not cover.
//
// The queue is filled to cap (3) and its oldest record is corrupted into poison.
// A goroutine Dequeues; the dequeueCommitHook parks that cleanup *after* its
// transaction has committed the poison delete but *before* it decrements the
// in-memory count — the window in which count is stale-HIGH. A second goroutine
// Enqueues a fresh event during that window.
//
// Before the fix (count decrement outside writeMu), the Enqueue's evictOldest
// read the stale-high count (3), computed live = count+1 = 4 > cap, and evicted
// the oldest surviving (peeked-but-never-shipped) event even though real
// occupancy was 2 — permanent evidence loss counted as a capacity eviction. With
// the decrement held under writeMu the Enqueue blocks until the cleanup fully
// completes (count already 2), so evictOldest sees the true occupancy and evicts
// nothing.
func TestEnqueueDoesNotEvictBelowCapDuringPoisonCleanup(t *testing.T) {
	b, _ := openTemp(t, 3)

	// Fill to cap: seqs 1,2,3, then corrupt seq 1 into a poison record. count
	// stays 3 (a raw value overwrite keeps the same key), consistent with disk.
	for i := 0; i < 3; i++ {
		mustEnqueue(t, b, model.Event{Title: "seed"})
	}
	replaceRawRecord(t, b, 1, []byte("{"))
	if b.Len() != 3 || b.Dropped() != 0 {
		t.Fatalf("precondition: Len=%d Dropped=%d, want 3/0", b.Len(), b.Dropped())
	}

	atSeam := make(chan struct{})
	release := make(chan struct{})
	dequeueCommitHook = func() {
		close(atSeam)
		<-release
	}
	t.Cleanup(func() { dequeueCommitHook = nil })

	var wg sync.WaitGroup
	var peeked []model.Event
	var dqErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		peeked, dqErr = b.Dequeue(10)
	}()

	// Dequeue has committed the delete of poison key 1 (real occupancy now 2) but
	// has NOT yet decremented count — count is stale-high at 3.
	<-atSeam

	var enqSeq uint64
	wg.Add(1)
	go func() {
		defer wg.Done()
		s, err := b.Enqueue(model.Event{Title: "fresh"})
		if err != nil {
			t.Errorf("enqueue: %v", err)
			return
		}
		enqSeq = s
	}()

	// Give the Enqueue goroutine time to either (buggy) over-evict during the
	// stale-high window, or (fixed) block on writeMu until the cleanup completes.
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()

	if dqErr != nil {
		t.Fatalf("dequeue: %v", dqErr)
	}
	// The peek returned the two healthy events (seqs 2,3); the fresh event is
	// seq 4. Real occupancy went 3 -> (poison cleanup) 2 -> (Enqueue) 3, never
	// exceeding cap, so nothing beyond the poison may be dropped.
	if len(peeked) != 2 || peeked[0].Seq != 2 || peeked[1].Seq != 3 {
		t.Fatalf("peeked = %+v, want healthy seqs 2,3", peeked)
	}
	if enqSeq != 4 {
		t.Fatalf("fresh enqueue seq = %d, want 4", enqSeq)
	}
	if got := b.Dropped(); got != 1 {
		t.Fatalf("below-cap eviction leaked: Dropped=%d, want 1 (only the poison)", got)
	}
	if got := b.Len(); got != 3 {
		t.Fatalf("Len=%d, want 3 (seqs 2,3,4 retained)", got)
	}
	evs, err := b.Dequeue(10)
	if err != nil {
		t.Fatalf("dequeue: %v", err)
	}
	gotSeqs := make([]uint64, len(evs))
	for i, e := range evs {
		gotSeqs[i] = e.Seq
	}
	want := []uint64{2, 3, 4}
	if len(gotSeqs) != len(want) {
		t.Fatalf("survivor seqs = %v, want %v", gotSeqs, want)
	}
	for i := range want {
		if gotSeqs[i] != want[i] {
			t.Fatalf("survivor seqs = %v, want %v (seq %d lost below cap)", gotSeqs, want, want[i])
		}
	}
}

// TestAckDecrementIsSerializedWithEnqueue is a lighter companion: with the fix,
// once an Ack goroutine holds writeMu (parked at the seam), a concurrent Enqueue
// must not have observed the queue yet — proving the two write paths are
// mutually exclusive across their count adjustment, not just their tx bodies.
func TestAckDecrementIsSerializedWithEnqueue(t *testing.T) {
	b, _ := openTemp(t, 100)
	for i := 0; i < 4; i++ {
		mustEnqueue(t, b, model.Event{Title: "seed"})
	}

	atSeam := make(chan struct{})
	release := make(chan struct{})
	enqueueObserved := make(chan struct{})
	ackCommitHook = func() {
		close(atSeam)
		// While parked here holding writeMu, a concurrent Enqueue must be blocked:
		// it cannot have signalled completion.
		select {
		case <-enqueueObserved:
			t.Errorf("Enqueue completed while Ack still held writeMu at the seam")
		case <-time.After(80 * time.Millisecond):
		}
		<-release
	}
	t.Cleanup(func() { ackCommitHook = nil })

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := b.Ack(1); err != nil {
			t.Errorf("ack: %v", err)
		}
	}()
	<-atSeam
	go func() {
		defer wg.Done()
		if _, err := b.Enqueue(model.Event{Title: "fresh"}); err != nil {
			t.Errorf("enqueue: %v", err)
			return
		}
		close(enqueueObserved)
	}()
	time.Sleep(120 * time.Millisecond)
	close(release)
	wg.Wait()
}
