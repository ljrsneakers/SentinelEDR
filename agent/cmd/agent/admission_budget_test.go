package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

const budgetTestSentinel = "sensitive-oversized-event-sentinel"

// budgetTestBuffer records enqueued titles; while gate is non-nil the first
// Enqueue blocks on it, so the consumer keeps that event's slot held.
type budgetTestBuffer struct {
	mu      sync.Mutex
	titles  []string
	gate    chan struct{}
	entered chan struct{}
}

func (b *budgetTestBuffer) Enqueue(e model.Event) (uint64, error) {
	b.mu.Lock()
	b.titles = append(b.titles, e.Title)
	n := len(b.titles)
	gate, entered := b.gate, b.entered
	b.mu.Unlock()
	if n == 1 && gate != nil {
		close(entered)
		<-gate
	}
	return uint64(n), nil
}

func (b *budgetTestBuffer) snapshot() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.titles...)
}

// budgetTestOversized is outside the buffer's raw input budget and carries a
// sentinel that must never reach a log line.
func budgetTestOversized(typ model.EventType) model.Event {
	return model.Event{Type: typ, Title: budgetTestSentinel + strings.Repeat("x", 2<<20)}
}

func budgetTestWaitTitles(t *testing.T, buf *budgetTestBuffer, want int) []string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		titles := buf.snapshot()
		if len(titles) >= want {
			return titles
		}
		if time.Now().After(deadline) {
			t.Fatalf("buffer received %d events, want %d", len(titles), want)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestPipelineRejectsOversizedEventBeforeAdmission: an event the offline buffer
// would refuse is refused by the emitter with ErrEventTooLarge before any slot
// is taken or waited for (here the only shared slot is held), is never handed
// to the buffer, is counted apart from queue-full rejections and is logged
// without its content; ordinary events keep their admission behaviour.
func TestPipelineRejectsOversizedEventBeforeAdmission(t *testing.T) {
	var logs bytes.Buffer
	buf := &budgetTestBuffer{gate: make(chan struct{}), entered: make(chan struct{})}
	var waitsMu sync.Mutex
	waits := 0
	opts := defaultPipelineOptions()
	opts.sharedSlots = 1
	opts.newTimer = func(time.Duration) (<-chan time.Time, func() bool) {
		fired := make(chan time.Time, 1)
		fired <- time.Now()
		return fired, func() bool { return true }
	}
	opts.onWait = func(eventSource) {
		waitsMu.Lock()
		waits++
		waitsMu.Unlock()
	}
	ctx, cancel := context.WithCancel(context.Background())
	pipe := newEventPipeline(ctx, slog.New(slog.NewTextHandler(&logs, nil)), nil, nil, buf, opts)
	emit := pipe.emitter(sourceFIM)

	if err := emit(model.Event{Type: model.EventFIM, Title: "holds the slot"}); err != nil {
		t.Fatalf("first event refused: %v", err)
	}
	select {
	case <-buf.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("consumer did not start the first enqueue")
	}
	if err := emit(budgetTestOversized(model.EventFIM)); !errors.Is(err, collector.ErrEventTooLarge) {
		t.Fatalf("oversized emit = %v, want ErrEventTooLarge", err)
	}
	waitsMu.Lock()
	waitedForOversized := waits
	waitsMu.Unlock()
	if waitedForOversized != 0 {
		t.Fatal("oversized event waited for queue capacity")
	}
	// Control: an ordinary event does wait for the held slot and then times out.
	if err := emit(model.Event{Type: model.EventFIM, Title: "waits"}); !errors.Is(err, collector.ErrQueueFull) {
		t.Fatalf("ordinary emit on a full pool = %v, want ErrQueueFull", err)
	}
	close(buf.gate)
	for deadline := time.Now().Add(2 * time.Second); len(pipe.shared) != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("consumer did not release the held slot")
		}
	}
	if err := emit(model.Event{Type: model.EventFIM, Title: "after release"}); err != nil {
		t.Fatalf("ordinary event after release refused: %v", err)
	}
	titles := budgetTestWaitTitles(t, buf, 2)
	cancel()
	<-pipe.done
	pipe.drain()

	if len(titles) != 2 || titles[0] != "holds the slot" || titles[1] != "after release" {
		t.Fatalf("buffer titles = %q, want only the two ordinary events", titles)
	}
	if got := pipe.oversized[sourceFIM].Load(); got != 1 {
		t.Fatalf("oversized count = %d, want 1", got)
	}
	if got := pipe.rejected[sourceFIM].Load(); got != 1 {
		t.Fatalf("queue-full count = %d, want only the control rejection", got)
	}
	got := logs.String()
	if strings.Contains(got, budgetTestSentinel) || strings.Contains(got, "xxxxxxxx") {
		t.Fatal("oversized rejection logged event content")
	}
	if !strings.Contains(got, "event pipeline rejected oversized events") ||
		!strings.Contains(got, "event pipeline oversized rejection summary") {
		t.Fatalf("oversized rejection was not reported: %s", got)
	}
}

// budgetTestCorrelator offers one derived event per observation and records
// what the pipeline answered.
type budgetTestCorrelator struct {
	mu      sync.Mutex
	derived model.Event
	errs    []error
}

func (c *budgetTestCorrelator) Observe(_ model.Event, emit collector.Emit) {
	c.mu.Lock()
	derived := c.derived
	c.mu.Unlock()
	err := emit(derived)
	c.mu.Lock()
	c.errs = append(c.errs, err)
	c.mu.Unlock()
}

func (c *budgetTestCorrelator) results() []error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]error(nil), c.errs...)
}

// TestPipelineRefusesOversizedCorrelationEvent: the consumer's inline
// correlation path applies the same pre-check, so the correlator is told
// ErrEventTooLarge (and keeps its dedup uncommitted) instead of nil for an
// event the buffer would drop.
func TestPipelineRefusesOversizedCorrelationEvent(t *testing.T) {
	buf := &budgetTestBuffer{}
	corr := &budgetTestCorrelator{derived: budgetTestOversized(model.EventCorrelation)}
	ctx, cancel := context.WithCancel(context.Background())
	pipe := newEventPipeline(ctx, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), nil, corr, buf, defaultPipelineOptions())
	if err := pipe.emitter(sourceSSH)(model.Event{Type: model.EventSSH, Title: "primary"}); err != nil {
		t.Fatal(err)
	}
	budgetTestWaitTitles(t, buf, 1)
	deadline := time.Now().Add(2 * time.Second)
	for len(corr.results()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("correlator was not called")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	pipe.drain()
	if errs := corr.results(); len(errs) != 1 || !errors.Is(errs[0], collector.ErrEventTooLarge) {
		t.Fatalf("correlation emit results = %v, want ErrEventTooLarge", errs)
	}
	if titles := buf.snapshot(); len(titles) != 1 || titles[0] != "primary" {
		t.Fatalf("buffer titles = %q, want only the primary event", titles)
	}
	if got := pipe.oversized[sourceCorrelation].Load(); got != 1 {
		t.Fatalf("correlation oversized count = %d, want 1", got)
	}
}

// TestSweepAuditEmitterSkipsOnlyOversizedAudit: an ErrEventTooLarge refusal
// drops that audit only, while a queue-full refusal still ends the sweep.
func TestSweepAuditEmitterSkipsOnlyOversizedAudit(t *testing.T) {
	var offered []string
	results := []error{collector.ErrEventTooLarge, nil, collector.ErrQueueFull, nil}
	emit := sweepAuditEmitter(func(e model.Event) error {
		offered = append(offered, e.Title)
		err := results[0]
		results = results[1:]
		return err
	})
	for _, title := range []string{"a", "b", "c", "d"} {
		emit(model.Event{Type: model.EventResponse, Title: title})
	}
	if strings.Join(offered, ",") != "a,b,c" {
		t.Fatalf("offered = %q, want a,b,c", offered)
	}
}
