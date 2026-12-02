package shipper

// This file exercises the shipper's delivery guarantees against a contract-faithful
// in-memory Buffer fake instead of the bbolt-backed buffer.Bolt. It is deliberately
// self-contained (its own Buffer and Transport fakes) so it compiles and runs on the
// offline local toolchain, where go.etcd.io/bbolt is unavailable and the sibling
// shipper_test.go (which imports the real buffer.Bolt) cannot build. All assertions
// here are on invariants the package PROMISES — at-least-once, order preservation,
// termination, no-ack-on-send-failure, bounded eviction — so they remain valid under
// any correct implementation change.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

// --- memBuffer: an in-memory, contract-faithful stand-in for buffer.Bolt ---
//
// It reproduces exactly the semantics the shipper relies on:
//   - Enqueue stamps a 1-based monotonic Seq onto the event and stores it in order.
//   - Dequeue PEEKS up to n oldest valid events and transactionally drops records
//     marked corrupt (mirrors Bolt's poison-record cleanup).
//   - Ack removes events by Seq; acking a missing/duplicate Seq is a safe no-op.
//   - Over-capacity Enqueue evicts the oldest first and counts the drops.
// Error-injection hooks drive the shipper's dequeue/ack error branches.

type memEntry struct {
	ev      model.Event
	corrupt bool
}

type memBuffer struct {
	mu         sync.Mutex
	entries    []memEntry // kept sorted by Seq (append-only, Seq is monotonic)
	next       uint64
	maxEntries int // 0 == unbounded
	dropped    uint64
	closed     bool
	closeCalls int

	failDequeue  error
	failAck      error
	failEnqueue  error
	panicDequeue any
	panicAck     any
	panicEnqueue any
	panicClose   any
	closeErr     error
	forcedBatch  []model.Event
	zeroEnqueue  bool
}

func newMemBuffer(max int) *memBuffer { return &memBuffer{maxEntries: max} }

func (m *memBuffer) Enqueue(e model.Event) (uint64, error) {
	if m.panicEnqueue != nil {
		panic(m.panicEnqueue)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failEnqueue != nil {
		return 0, m.failEnqueue
	}
	m.next++
	e.Seq = m.next
	m.entries = append(m.entries, memEntry{ev: e})
	if m.maxEntries > 0 {
		for len(m.entries) > m.maxEntries {
			m.entries = m.entries[1:]
			m.dropped++
		}
	}
	if m.zeroEnqueue {
		return 0, nil
	}
	return e.Seq, nil
}

func (m *memBuffer) Dequeue(n int) ([]model.Event, error) {
	if m.panicDequeue != nil {
		panic(m.panicDequeue)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.forcedBatch != nil {
		return append([]model.Event(nil), m.forcedBatch...), nil
	}
	if m.failDequeue != nil {
		return nil, m.failDequeue
	}
	if n <= 0 {
		return nil, nil
	}
	out := make([]model.Event, 0, n)
	kept := m.entries[:0]
	for _, en := range m.entries {
		if en.corrupt {
			m.dropped++
			continue
		}
		kept = append(kept, en)
		if len(out) >= n {
			continue
		}
		out = append(out, en.ev)
	}
	m.entries = kept
	return out, nil
}

func (m *memBuffer) Ack(seqs ...uint64) error {
	if m.panicAck != nil {
		panic(m.panicAck)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAck != nil {
		return m.failAck
	}
	if len(seqs) == 0 {
		return nil
	}
	drop := make(map[uint64]bool, len(seqs))
	for _, s := range seqs {
		drop[s] = true
	}
	kept := m.entries[:0]
	for _, en := range m.entries {
		if drop[en.ev.Seq] {
			continue // acking a missing/dup seq is a no-op: only present entries are removed
		}
		kept = append(kept, en)
	}
	m.entries = kept
	return nil
}

func (m *memBuffer) Close() error {
	m.mu.Lock()
	m.closeCalls++
	panicValue := m.panicClose
	if panicValue == nil {
		m.closed = true
	}
	err := m.closeErr
	m.mu.Unlock()
	if panicValue != nil {
		panic(panicValue)
	}
	return err
}

// test-only introspection helpers.
func (m *memBuffer) size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

func (m *memBuffer) remainingSeqs() []uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]uint64, 0, len(m.entries))
	for _, en := range m.entries {
		out = append(out, en.ev.Seq)
	}
	return out
}

func (m *memBuffer) markCorrupt(seq uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.entries {
		if m.entries[i].ev.Seq == seq {
			m.entries[i].corrupt = true
			return
		}
	}
}

func (m *memBuffer) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

func (m *memBuffer) closeCallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closeCalls
}

// --- recTransport: a recording Transport fake (self-contained, distinct from
// the sibling file's fakeTransport so this file builds standalone) ---

type recTransport struct {
	mu         sync.Mutex
	batches    [][]model.Event
	failing    bool
	sendErr    error
	closed     bool
	closeCalls int
	panicSend  any
	panicClose any
	closeErr   error
	mutateSeq  uint64
}

func (r *recTransport) Send(_ context.Context, evs []model.Event) error {
	if r.panicSend != nil {
		panic(r.panicSend)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failing {
		if r.sendErr != nil {
			return r.sendErr
		}
		return errors.New("center down")
	}
	cp := make([]model.Event, len(evs))
	copy(cp, evs)
	r.batches = append(r.batches, cp)
	if r.mutateSeq != 0 && len(evs) > 0 {
		evs[0].Seq = r.mutateSeq
		r.mutateSeq = 0
	}
	return nil
}

func (r *recTransport) Close() error {
	r.mu.Lock()
	r.closeCalls++
	panicValue := r.panicClose
	if panicValue == nil {
		r.closed = true
	}
	err := r.closeErr
	r.mu.Unlock()
	if panicValue != nil {
		panic(panicValue)
	}
	return err
}

func (r *recTransport) setFailing(v bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failing = v
}

func (r *recTransport) shippedSeqs() []uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []uint64
	for _, b := range r.batches {
		for _, e := range b {
			out = append(out, e.Seq)
		}
	}
	return out
}

func (r *recTransport) batchCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.batches)
}

func (r *recTransport) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

func (r *recTransport) closeCallCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closeCalls
}

func newDeliveryRig(t *testing.T, cfg Config, max int) (*Shipper, *memBuffer, *recTransport) {
	t.Helper()
	buf := newMemBuffer(max)
	tr := &recTransport{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return New(buf, tr, log, cfg), buf, tr
}

func enqueueN(t *testing.T, s *Shipper, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := s.Enqueue(model.Event{Type: model.EventSSH}); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
}

func equalU64(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestDelivery_AtLeastOnce_NoAckOnSendFailure: a failing center ships nothing and
// acks nothing (events stay buffered); recovery ships all of them exactly once, in
// Seq order, and drains the buffer.
func TestDelivery_AtLeastOnce_NoAckOnSendFailure(t *testing.T) {
	s, buf, tr := newDeliveryRig(t, Config{BatchSize: 10}, 0)
	enqueueN(t, s, 3)

	tr.setFailing(true)
	s.Flush(context.Background())
	if got := len(tr.shippedSeqs()); got != 0 {
		t.Fatalf("failing center shipped %d events, want 0", got)
	}
	if buf.size() != 3 {
		t.Fatalf("after failed flush buffer has %d, want 3 (nothing acked)", buf.size())
	}

	tr.setFailing(false)
	s.Flush(context.Background())
	if got := tr.shippedSeqs(); !equalU64(got, []uint64{1, 2, 3}) {
		t.Fatalf("recovery shipped %v, want [1 2 3] in order exactly once", got)
	}
	if buf.size() != 0 {
		t.Fatalf("buffer not drained after recovery: %d left", buf.size())
	}
}

// TestDelivery_OrderPreservedAcrossCorruptGap: a corrupt record wedged between good
// events must not break order or wedge the queue. The good events ship in Seq
// order; the irrecoverable record is removed and counted as dropped.
func TestDelivery_OrderPreservedAcrossCorruptGap(t *testing.T) {
	s, buf, tr := newDeliveryRig(t, Config{BatchSize: 2}, 0)
	enqueueN(t, s, 5) // seqs 1..5
	buf.markCorrupt(3)

	done := make(chan struct{})
	go func() { s.Flush(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Flush did not terminate with a corrupt record present (possible spin)")
	}

	if got := tr.shippedSeqs(); !equalU64(got, []uint64{1, 2, 4, 5}) {
		t.Fatalf("shipped %v, want [1 2 4 5] (corrupt 3 skipped, order kept)", got)
	}
	if got := buf.remainingSeqs(); len(got) != 0 || buf.dropped != 1 {
		t.Fatalf("buffer left %v dropped=%d, want empty/1", got, buf.dropped)
	}
}

// TestDelivery_TerminatesOnExactBatchMultiple: with a total that is an exact multiple
// of BatchSize, Flush drains via a final empty Dequeue rather than spinning.
func TestDelivery_TerminatesOnExactBatchMultiple(t *testing.T) {
	s, buf, tr := newDeliveryRig(t, Config{BatchSize: 2}, 0)
	enqueueN(t, s, 4)

	done := make(chan struct{})
	go func() { s.Flush(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Flush did not terminate on an exact batch multiple")
	}

	if got := tr.shippedSeqs(); !equalU64(got, []uint64{1, 2, 3, 4}) {
		t.Fatalf("shipped %v, want [1 2 3 4]", got)
	}
	if tr.batchCount() != 2 {
		t.Fatalf("batch count %d, want 2 (4 events / batch size 2)", tr.batchCount())
	}
	if buf.size() != 0 {
		t.Fatalf("buffer not drained: %d left", buf.size())
	}
}

// TestDelivery_DequeueErrorStopsCleanly: a buffer read error aborts the flush without
// shipping or acking anything, and a later healthy flush delivers everything.
func TestDelivery_DequeueErrorStopsCleanly(t *testing.T) {
	s, buf, tr := newDeliveryRig(t, Config{BatchSize: 10}, 0)
	enqueueN(t, s, 3)

	buf.failDequeue = errors.New("bolt view failed")
	s.Flush(context.Background())
	if got := len(tr.shippedSeqs()); got != 0 {
		t.Fatalf("dequeue-error flush shipped %d, want 0", got)
	}
	if buf.size() != 3 {
		t.Fatalf("buffer altered on dequeue error: %d, want 3", buf.size())
	}

	buf.failDequeue = nil
	s.Flush(context.Background())
	if got := tr.shippedSeqs(); !equalU64(got, []uint64{1, 2, 3}) {
		t.Fatalf("after recovery shipped %v, want [1 2 3]", got)
	}
}

// TestDelivery_AckErrorReshipsAtLeastOnce: if Ack fails after a successful Send, the
// events remain buffered and are reshipped on the next flush (duplicates the center
// dedups) — never dropped. This characterizes the crash-between-send-and-ack path.
func TestDelivery_AckErrorReshipsAtLeastOnce(t *testing.T) {
	s, buf, tr := newDeliveryRig(t, Config{BatchSize: 10}, 0)
	enqueueN(t, s, 2)

	buf.failAck = errors.New("bolt ack failed")
	s.Flush(context.Background())
	if got := tr.shippedSeqs(); !equalU64(got, []uint64{1, 2}) {
		t.Fatalf("first flush shipped %v, want [1 2] (send succeeded)", got)
	}
	if buf.size() != 2 {
		t.Fatalf("ack failed but buffer drained to %d, want 2 (at-least-once)", buf.size())
	}

	buf.failAck = nil
	s.Flush(context.Background())
	if got := tr.shippedSeqs(); !equalU64(got, []uint64{1, 2, 1, 2}) {
		t.Fatalf("after ack recovery shipped %v, want [1 2 1 2] (reship, at-least-once)", got)
	}
	if buf.size() != 0 {
		t.Fatalf("buffer not drained after ack recovery: %d left", buf.size())
	}
}

// TestDelivery_ContextCancelledIsNoOp: a cancelled context flushes nothing and leaves
// the buffer intact (Run relies on this to stop promptly on shutdown).
func TestDelivery_ContextCancelledIsNoOp(t *testing.T) {
	s, buf, tr := newDeliveryRig(t, Config{BatchSize: 10}, 0)
	enqueueN(t, s, 3)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Flush(ctx)
	if got := len(tr.shippedSeqs()); got != 0 {
		t.Fatalf("cancelled flush shipped %d, want 0", got)
	}
	if buf.size() != 3 {
		t.Fatalf("cancelled flush altered buffer to %d, want 3", buf.size())
	}
}

// TestDelivery_ShutdownFlushesAndClosesBoth: a clean shutdown ships the last event and
// closes both the transport and the buffer.
func TestDelivery_ShutdownFlushesAndClosesBoth(t *testing.T) {
	s, buf, tr := newDeliveryRig(t, Config{BatchSize: 10, FlushTimeout: 2 * time.Second}, 0)
	enqueueN(t, s, 1)

	s.Shutdown()
	if got := tr.shippedSeqs(); !equalU64(got, []uint64{1}) {
		t.Fatalf("shutdown shipped %v, want [1]", got)
	}
	if !tr.isClosed() {
		t.Fatal("shutdown did not close the transport")
	}
	if !buf.isClosed() {
		t.Fatal("shutdown did not close the buffer")
	}
}

// TestDelivery_ShutdownWithCenterDownStillClosesButKeepsData: when the final flush
// cannot reach the center, the unsent event stays in the durable buffer (survives to
// next start) yet both resources are still released.
func TestDelivery_ShutdownWithCenterDownStillClosesButKeepsData(t *testing.T) {
	s, buf, tr := newDeliveryRig(t, Config{BatchSize: 10, FlushTimeout: 500 * time.Millisecond}, 0)
	enqueueN(t, s, 1)
	tr.setFailing(true)

	s.Shutdown()
	if got := len(tr.shippedSeqs()); got != 0 {
		t.Fatalf("center down but shutdown shipped %d, want 0", got)
	}
	if buf.size() != 1 {
		t.Fatalf("unsent event lost on shutdown: buffer %d, want 1 (durable)", buf.size())
	}
	if !tr.isClosed() || !buf.isClosed() {
		t.Fatalf("shutdown did not release resources: tr.closed=%v buf.closed=%v", tr.isClosed(), buf.isClosed())
	}
}

// TestDelivery_BoundedEvictionShipsSurvivors: an over-capacity buffer evicts the oldest
// (bounded durability) and the shipper delivers exactly the survivors, in order.
func TestDelivery_BoundedEvictionShipsSurvivors(t *testing.T) {
	s, buf, tr := newDeliveryRig(t, Config{BatchSize: 10}, 3) // cap 3
	enqueueN(t, s, 5)                                         // seqs 1..5, oldest 1,2 evicted

	if got := buf.remainingSeqs(); !equalU64(got, []uint64{3, 4, 5}) {
		t.Fatalf("post-eviction buffer %v, want [3 4 5] (oldest-first eviction)", got)
	}
	if buf.dropped != 2 {
		t.Fatalf("dropped=%d, want 2", buf.dropped)
	}
	s.Flush(context.Background())
	if got := tr.shippedSeqs(); !equalU64(got, []uint64{3, 4, 5}) {
		t.Fatalf("shipped %v, want [3 4 5] (survivors in order)", got)
	}
}

func TestDelivery_DependencyFailuresAreSyntheticAndPreserveQueue(t *testing.T) {
	const secret = "sensitive-shipper-dependency-sentinel"
	for _, tc := range []struct {
		name  string
		setup func(*memBuffer, *recTransport)
	}{
		{name: "dequeue error", setup: func(b *memBuffer, _ *recTransport) { b.failDequeue = errors.New(secret) }},
		{name: "dequeue panic", setup: func(b *memBuffer, _ *recTransport) { b.panicDequeue = secret }},
		{name: "send error", setup: func(_ *memBuffer, tr *recTransport) {
			tr.failing = true
			tr.sendErr = errors.New(secret)
		}},
		{name: "send panic", setup: func(_ *memBuffer, tr *recTransport) { tr.panicSend = secret }},
		{name: "ack error", setup: func(b *memBuffer, _ *recTransport) { b.failAck = errors.New(secret) }},
		{name: "ack panic", setup: func(b *memBuffer, _ *recTransport) { b.panicAck = secret }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := newMemBuffer(0)
			tr := &recTransport{}
			var logs bytes.Buffer
			s := New(buf, tr, slog.New(slog.NewTextHandler(&logs, nil)), Config{BatchSize: 10})
			enqueueN(t, s, 1)
			tc.setup(buf, tr)
			s.Flush(context.Background())
			if buf.size() != 1 {
				t.Fatalf("failure changed durable queue size to %d, want 1", buf.size())
			}
			if strings.Contains(logs.String(), secret) {
				t.Fatalf("dependency value leaked to logs: %s", logs.String())
			}
		})
	}
}

func TestDelivery_RejectsMalformedSuccessfulBatch(t *testing.T) {
	for _, batch := range [][]model.Event{
		{{Seq: 0}},
		{{Seq: 2}, {Seq: 1}},
		{{Seq: 1}, {Seq: 1}},
		{{Seq: 1}, {Seq: 2}, {Seq: 3}},
	} {
		buf := newMemBuffer(0)
		buf.forcedBatch = batch
		tr := &recTransport{}
		s := New(buf, tr, slog.New(slog.NewTextHandler(io.Discard, nil)), Config{BatchSize: 2})
		s.Flush(context.Background())
		if tr.batchCount() != 0 {
			t.Fatalf("malformed batch was sent: %+v", batch)
		}
	}
}

// A successful Transport is still not allowed to choose which durable records
// are acknowledged by mutating the batch slice during Send.
func TestDelivery_SnapshotsAckSequencesBeforeSend(t *testing.T) {
	s, buf, tr := newDeliveryRig(t, Config{BatchSize: 1}, 0)
	enqueueN(t, s, 2)
	tr.mutateSeq = 2
	s.Flush(context.Background())
	if got := tr.shippedSeqs(); !equalU64(got, []uint64{1, 2}) {
		t.Fatalf("shipped %v, want [1 2]; transport mutation influenced ack", got)
	}
	if buf.size() != 0 {
		t.Fatalf("buffer has %d events after flush, want 0", buf.size())
	}
}

func TestDelivery_EnqueueAndClosePanicsAreContained(t *testing.T) {
	const secret = "sensitive-shipper-close-sentinel"
	for _, tc := range []struct {
		name  string
		setup func(*memBuffer)
	}{
		{name: "error", setup: func(b *memBuffer) { b.failEnqueue = errors.New(secret) }},
		{name: "panic", setup: func(b *memBuffer) { b.panicEnqueue = secret }},
		{name: "zero successful sequence", setup: func(b *memBuffer) { b.zeroEnqueue = true }},
	} {
		t.Run("enqueue "+tc.name, func(t *testing.T) {
			buf := newMemBuffer(0)
			s := New(buf, &recTransport{}, nil, Config{})
			tc.setup(buf)
			if seq, err := s.Enqueue(model.Event{}); seq != 0 || !errors.Is(err, errDependencyFailed) {
				t.Fatalf("enqueue failure = (%d,%v), want synthetic failure", seq, err)
			}
		})
	}

	buf := newMemBuffer(0)
	tr := &recTransport{}
	var logs bytes.Buffer
	s := New(buf, tr, slog.New(slog.NewTextHandler(&logs, nil)), Config{})
	tr.panicClose = secret
	buf.closeErr = errors.New(secret)
	s.Shutdown()
	if tr.closeCallCount() != 1 || buf.closeCallCount() != 1 {
		t.Fatalf("close calls = (transport=%d, buffer=%d), want both 1", tr.closeCallCount(), buf.closeCallCount())
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("close panic leaked to logs: %s", logs.String())
	}
}
