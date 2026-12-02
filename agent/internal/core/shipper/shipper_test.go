package shipper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/core/buffer"
	"github.com/sentineledr/agent/internal/model"
)

// fakeTransport records shipped batches and can be toggled to fail.
type fakeTransport struct {
	mu      sync.Mutex
	batches [][]model.Event
	failing bool
	closed  bool
}

func (f *fakeTransport) Send(_ context.Context, evs []model.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failing {
		return errors.New("center down")
	}
	cp := make([]model.Event, len(evs))
	copy(cp, evs)
	f.batches = append(f.batches, cp)
	return nil
}

func (f *fakeTransport) Close() error { f.closed = true; return nil }

func (f *fakeTransport) shipped() []model.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []model.Event
	for _, b := range f.batches {
		out = append(out, b...)
	}
	return out
}

func (f *fakeTransport) setFailing(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failing = v
}

func newShipper(t *testing.T, cfg Config) (*Shipper, *buffer.Bolt, *fakeTransport) {
	t.Helper()
	buf, err := buffer.Open(buffer.Options{Path: filepath.Join(t.TempDir(), "buf.db")})
	if err != nil {
		t.Fatalf("open buffer: %v", err)
	}
	tr := &fakeTransport{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(buf, tr, log, cfg)
	t.Cleanup(func() { _ = buf.Close() })
	return s, buf, tr
}

func TestFlushShipsAndAcks(t *testing.T) {
	s, buf, tr := newShipper(t, Config{BatchSize: 10})
	for i := 0; i < 5; i++ {
		if _, err := s.Enqueue(model.Event{Type: model.EventSSH}); err != nil {
			t.Fatalf("enqueue: %v", err)
		}
	}
	s.Flush(context.Background())

	if got := len(tr.shipped()); got != 5 {
		t.Fatalf("shipped %d events, want 5", got)
	}
	// Acked events are removed from the buffer.
	if left, _ := buf.Dequeue(100); len(left) != 0 {
		t.Fatalf("%d events remain buffered after flush, want 0", len(left))
	}
}

func TestFailedSendKeepsBuffered(t *testing.T) {
	s, buf, tr := newShipper(t, Config{BatchSize: 10})
	for i := 0; i < 3; i++ {
		_, _ = s.Enqueue(model.Event{Type: model.EventFIM})
	}
	tr.setFailing(true)
	s.Flush(context.Background())
	if len(tr.shipped()) != 0 {
		t.Fatalf("shipped events despite failing transport")
	}
	if left, _ := buf.Dequeue(100); len(left) != 3 {
		t.Fatalf("buffered = %d after failed flush, want 3 (nothing acked)", len(left))
	}

	// Recover: next flush delivers everything, in order, exactly once.
	tr.setFailing(false)
	s.Flush(context.Background())
	shipped := tr.shipped()
	if len(shipped) != 3 {
		t.Fatalf("after recovery shipped %d, want 3", len(shipped))
	}
	for i, e := range shipped {
		if e.Seq != uint64(i+1) {
			t.Fatalf("shipped[%d].Seq = %d, want %d (order preserved)", i, e.Seq, i+1)
		}
	}
	if left, _ := buf.Dequeue(100); len(left) != 0 {
		t.Fatalf("buffer not drained after recovery: %d left", len(left))
	}
}

func TestFlushChunksByBatchSize(t *testing.T) {
	s, _, tr := newShipper(t, Config{BatchSize: 2})
	for i := 0; i < 5; i++ {
		_, _ = s.Enqueue(model.Event{Type: model.EventSSH})
	}
	s.Flush(context.Background())

	tr.mu.Lock()
	defer tr.mu.Unlock()
	// 5 events, batch size 2 -> batches of 2,2,1.
	if len(tr.batches) != 3 {
		t.Fatalf("got %d batches, want 3", len(tr.batches))
	}
	if len(tr.batches[0]) != 2 || len(tr.batches[2]) != 1 {
		t.Fatalf("batch sizes = %d,%d,%d, want 2,2,1",
			len(tr.batches[0]), len(tr.batches[1]), len(tr.batches[2]))
	}
}

func TestNewCapsDirectCallerBatchSize(t *testing.T) {
	s, _, _ := newShipper(t, Config{BatchSize: hardMaxBatchSize + 1})
	if s.cfg.BatchSize != hardMaxBatchSize {
		t.Fatalf("BatchSize = %d, want defensive cap %d", s.cfg.BatchSize, hardMaxBatchSize)
	}
}

func TestFlushSplitsBatchByEncodedBytes(t *testing.T) {
	s, buf, tr := newShipper(t, Config{BatchSize: 10})
	payload := strings.Repeat("x", 1500<<10)
	for i := 0; i < 6; i++ {
		if _, err := s.Enqueue(model.Event{Type: model.EventOther, Message: payload}); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	s.Flush(context.Background())

	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.batches) != 2 || len(tr.batches[0]) != 5 || len(tr.batches[1]) != 1 {
		t.Fatalf("byte-split batches = %v, want [5 1]", []int{batchLen(tr.batches, 0), batchLen(tr.batches, 1)})
	}
	for i, batch := range tr.batches {
		body, err := json.Marshal(struct {
			Events []model.Event `json:"events"`
		}{Events: batch})
		if err != nil || len(body) > maxBatchRequestBytes {
			t.Fatalf("batch %d encoded bytes = %d err=%v", i, len(body), err)
		}
	}
	if left, err := buf.Dequeue(10); err != nil || len(left) != 0 {
		t.Fatalf("buffer after split flush = %d events, err=%v", len(left), err)
	}
}

func batchLen(batches [][]model.Event, index int) int {
	if index >= len(batches) {
		return 0
	}
	return len(batches[index])
}

func TestShutdownFinalFlushAndClose(t *testing.T) {
	s, _, tr := newShipper(t, Config{BatchSize: 10, FlushTimeout: 2 * time.Second})
	_, _ = s.Enqueue(model.Event{Type: model.EventWebshell})
	s.Shutdown()
	if len(tr.shipped()) != 1 {
		t.Fatalf("shutdown did not flush the last event")
	}
	if !tr.closed {
		t.Fatalf("shutdown did not close the transport")
	}
}
