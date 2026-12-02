package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// M4.517a: regression tests for the D-30 admission pipeline (M4.512a). They
// hold the single consumer inside a gated buffer so pool occupancy is exact,
// drive bounded waits through the newTimer seam and observe waiting through the
// onWait seam, so nothing here depends on the real 30 s wait.

const admDeadline = 2 * time.Second

// admLockedBuffer is a goroutine-safe log sink; the consumer, emitters and the
// test read and write it concurrently.
type admLockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *admLockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *admLockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// admBuffer stands in for the durable buffer. Every Enqueue first reports the
// event on entered and then blocks until it receives a release token (or
// release is closed), so the consumer keeps the event's slots for as long as
// the test wants.
type admBuffer struct {
	entered chan model.Event
	release chan struct{}
	once    sync.Once

	mu  sync.Mutex
	got []model.Event
}

func newAdmBuffer() *admBuffer {
	return &admBuffer{entered: make(chan model.Event, 1<<14), release: make(chan struct{})}
}

func (b *admBuffer) Enqueue(e model.Event) (uint64, error) {
	b.entered <- e
	<-b.release
	b.mu.Lock()
	defer b.mu.Unlock()
	b.got = append(b.got, e)
	return uint64(len(b.got)), nil
}

func (b *admBuffer) releaseAll() { b.once.Do(func() { close(b.release) }) }

func (b *admBuffer) persisted() []model.Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]model.Event(nil), b.got...)
}

// admTimers is the fake timer factory: each bounded wait gets a channel the
// test fires by hand.
type admTimers struct {
	made  chan chan time.Time
	mu    sync.Mutex
	waits []time.Duration
}

func newAdmTimers() *admTimers { return &admTimers{made: make(chan chan time.Time, 1<<14)} }

func (f *admTimers) newTimer(d time.Duration) (<-chan time.Time, func() bool) {
	ch := make(chan time.Time, 1)
	f.mu.Lock()
	f.waits = append(f.waits, d)
	f.mu.Unlock()
	f.made <- ch
	return ch, func() bool { return true }
}

func (f *admTimers) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.waits)
}

type admHarness struct {
	t      *testing.T
	ctx    context.Context
	cancel context.CancelFunc
	pipe   *eventPipeline
	buf    *admBuffer
	timers *admTimers
	waits  chan eventSource
	logs   *admLockedBuffer
	drain  func()
}

// newAdmHarness builds a pipeline with the given pool sizes. A nil
// opts.newTimer is replaced by the fake factory unless realTimer is set.
func newAdmHarness(t *testing.T, opts pipelineOptions, realTimer bool, corr eventCorrelator) *admHarness {
	t.Helper()
	h := &admHarness{
		t:      t,
		buf:    newAdmBuffer(),
		timers: newAdmTimers(),
		waits:  make(chan eventSource, 1<<14),
		logs:   &admLockedBuffer{},
	}
	if !realTimer {
		opts.newTimer = h.timers.newTimer
	}
	opts.onWait = func(s eventSource) { h.waits <- s }
	h.ctx, h.cancel = context.WithCancel(context.Background())
	h.pipe = newEventPipeline(h.ctx, slog.New(slog.NewTextHandler(h.logs, nil)), nil, corr, h.buf, opts)
	var drained sync.Once
	h.drain = func() {
		drained.Do(func() {
			h.cancel()
			h.buf.releaseAll()
			done := make(chan struct{})
			go func() { h.pipe.drain(); close(done) }()
			select {
			case <-done:
			case <-time.After(admDeadline):
				t.Error("pipeline drain did not finish")
			}
		})
	}
	t.Cleanup(h.drain)
	return h
}

// smallOpts returns a pipeline with tiny pools so tests can fill them exactly.
func smallOpts(shared, ssh, response, webLog int) pipelineOptions {
	return pipelineOptions{
		sharedSlots: shared, sshReserve: ssh, responseReserve: response,
		webLogQuota: webLog, wait: 7 * time.Second,
	}
}

func admEvent(title string) model.Event {
	return model.Event{Type: model.EventProcess, Severity: model.SevInfo, Score: 10, Title: title}
}

// mustEmit offers e from source and fails unless it is accepted at once.
func (h *admHarness) mustEmit(source eventSource, e model.Event) {
	h.t.Helper()
	if err := h.emitNow(source, e); err != nil {
		h.t.Fatalf("emit from %s: %v, want accepted", sourceSpecs[source].name, err)
	}
}

// emitNow offers e and requires the call to return without waiting.
func (h *admHarness) emitNow(source eventSource, e model.Event) error {
	h.t.Helper()
	done := make(chan error, 1)
	go func() { done <- h.pipe.emitter(source)(e) }()
	select {
	case err := <-done:
		return err
	case <-time.After(admDeadline):
		h.t.Fatalf("emit from %s blocked", sourceSpecs[source].name)
		return nil
	}
}

// emitAsync offers e on its own goroutine and returns the result channel.
func (h *admHarness) emitAsync(source eventSource, e model.Event) <-chan error {
	done := make(chan error, 1)
	go func() { done <- h.pipe.emitter(source)(e) }()
	return done
}

// hold emits one shared-pool event and waits until the consumer is parked
// inside Enqueue with it, so that event keeps its slot.
func (h *admHarness) hold() {
	h.t.Helper()
	h.mustEmit(sourceProcess, admEvent("held"))
	select {
	case <-h.buf.entered:
	case <-time.After(admDeadline):
		h.t.Fatal("consumer did not pick up the held event")
	}
}

func (h *admHarness) fillShared() {
	h.t.Helper()
	for len(h.pipe.shared) < cap(h.pipe.shared) {
		h.mustEmit(sourceProcess, admEvent("fill"))
	}
}

func (h *admHarness) waitFor(source eventSource) {
	h.t.Helper()
	select {
	case got := <-h.waits:
		if got != source {
			h.t.Fatalf("waiting source = %s, want %s", sourceSpecs[got].name, sourceSpecs[source].name)
		}
	case <-time.After(admDeadline):
		h.t.Fatalf("%s never entered its wait", sourceSpecs[source].name)
	}
}

func (h *admHarness) nextTimer() chan time.Time {
	h.t.Helper()
	select {
	case ch := <-h.timers.made:
		return ch
	case <-time.After(admDeadline):
		h.t.Fatal("bounded wait created no timer")
		return nil
	}
}

func (h *admHarness) noWaits() {
	h.t.Helper()
	select {
	case s := <-h.waits:
		h.t.Fatalf("%s entered a wait", sourceSpecs[s].name)
	default:
	}
}

func result(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(admDeadline):
		t.Fatal("waiting emitter never returned")
		return nil
	}
}

func notReturned(t *testing.T, ch <-chan error, d time.Duration) {
	t.Helper()
	select {
	case err := <-ch:
		t.Fatalf("waiting emitter returned %v, want still waiting", err)
	case <-time.After(d):
	}
}

// TestPipelineProductionAdmissionConstants locks the D-30 stage 3 sizing and
// the stage 2 wait, and that the onWait seam is never set in production.
func TestPipelineProductionAdmissionConstants(t *testing.T) {
	if pipelineSharedSlots != 1024 || pipelineSSHReserve != 64 || pipelineResponseReserve != 32 ||
		pipelineWebLogQuota != 512 || periodicEmitWait != 30*time.Second || rejectionLogInterval != 30*time.Second {
		t.Fatalf("admission constants changed: shared=%d ssh=%d response=%d weblog=%d wait=%s log=%s",
			pipelineSharedSlots, pipelineSSHReserve, pipelineResponseReserve, pipelineWebLogQuota,
			periodicEmitWait, rejectionLogInterval)
	}
	opts := defaultPipelineOptions()
	if opts.sharedSlots != 1024 || opts.sshReserve != 64 || opts.responseReserve != 32 ||
		opts.webLogQuota != 512 || opts.wait != periodicEmitWait || opts.newTimer == nil || opts.onWait != nil {
		t.Fatalf("defaultPipelineOptions = %+v", opts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := newEventPipeline(ctx, nil, nil, nil, nil, defaultPipelineOptions())
	defer func() { cancel(); p.drain() }()
	if cap(p.events) != 1120 || cap(p.shared) != 1024 || cap(p.sshReserve) != 64 ||
		cap(p.responseReserve) != 32 || cap(p.webLogQuota) != 512 {
		t.Fatalf("pool capacities events=%d shared=%d ssh=%d response=%d weblog=%d",
			cap(p.events), cap(p.shared), cap(p.sshReserve), cap(p.responseReserve), cap(p.webLogQuota))
	}
	if p.onWait != nil {
		t.Fatal("production pipeline carries an onWait hook")
	}
}

// TestPipelineOptionsNormalization pins that out-of-range options fall back to
// safe values and the event channel always equals the sum of all pools, which
// is what makes a send after a successful acquire non-blocking.
func TestPipelineOptionsNormalization(t *testing.T) {
	for _, tc := range []struct {
		name                                  string
		opts                                  pipelineOptions
		shared, ssh, response, webLog, events int
	}{
		{name: "zero", opts: pipelineOptions{}, shared: 1024, webLog: 1024, events: 1024},
		{name: "negative reserves", opts: pipelineOptions{sharedSlots: 8, sshReserve: -1, responseReserve: -5, webLogQuota: 3},
			shared: 8, webLog: 3, events: 8},
		{name: "quota above shared", opts: pipelineOptions{sharedSlots: 8, sshReserve: 2, responseReserve: 1, webLogQuota: 9},
			shared: 8, ssh: 2, response: 1, webLog: 8, events: 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			p := newEventPipeline(ctx, nil, nil, nil, nil, tc.opts)
			defer func() { cancel(); p.drain() }()
			if cap(p.shared) != tc.shared || cap(p.sshReserve) != tc.ssh || cap(p.responseReserve) != tc.response ||
				cap(p.webLogQuota) != tc.webLog || cap(p.events) != tc.events {
				t.Fatalf("caps shared=%d ssh=%d response=%d weblog=%d events=%d", cap(p.shared), cap(p.sshReserve),
					cap(p.responseReserve), cap(p.webLogQuota), cap(p.events))
			}
			if cap(p.events) != cap(p.shared)+cap(p.sshReserve)+cap(p.responseReserve) {
				t.Fatal("event channel does not equal the sum of all pools")
			}
			if p.wait != periodicEmitWait || p.newTimer == nil {
				t.Fatalf("wait=%s timer=%v, want production defaults", p.wait, p.newTimer != nil)
			}
		})
	}
}

// TestPipelineSourcePolicyTable locks which sources wait, which never wait and
// which hold a reserved lane or the weblog quota (D-30 stage 2/3).
func TestPipelineSourcePolicyTable(t *testing.T) {
	for s := eventSource(0); s < eventSourceCount; s++ {
		spec := sourceSpecs[s]
		wantPolicy, wantReserve, wantQuota := emitBoundedWait, laneNone, false
		switch s {
		case sourceSSH:
			wantPolicy, wantReserve = emitNonBlocking, laneSSH
		case sourceResponseAudit:
			wantPolicy, wantReserve = emitNonBlocking, laneResponse
		case sourceWebLog:
			wantPolicy, wantQuota = emitWaitUntilStop, true
		}
		if spec.name == "" || spec.policy != wantPolicy || spec.reserve != wantReserve || spec.webLogQuota != wantQuota {
			t.Errorf("source %d spec = %+v", s, spec)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := newEventPipeline(ctx, nil, nil, nil, nil, smallOpts(1, 0, 0, 0))
	defer func() { cancel(); p.drain() }()
	if got := p.emitter(eventSourceCount)(admEvent("x")); !errors.Is(got, collector.ErrQueueFull) {
		t.Fatalf("out-of-range source emitter = %v, want ErrQueueFull", got)
	}
}

// TestPipelineNonBlockingSourcesRejectImmediately: once their reserved lane and
// the shared pool are full, SSH and response.Handle audits return ErrQueueFull
// at once — no wait, no timer.
func TestPipelineNonBlockingSourcesRejectImmediately(t *testing.T) {
	h := newAdmHarness(t, smallOpts(4, 1, 1, 0), false, nil)
	h.hold()
	h.fillShared()
	for _, source := range []eventSource{sourceSSH, sourceResponseAudit} {
		h.mustEmit(source, admEvent("lane"))
		start := time.Now()
		if err := h.emitNow(source, admEvent("rejected")); !errors.Is(err, collector.ErrQueueFull) {
			t.Fatalf("%s full = %v, want ErrQueueFull", sourceSpecs[source].name, err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("%s rejection took %s", sourceSpecs[source].name, elapsed)
		}
	}
	h.noWaits()
	if n := h.timers.count(); n != 0 {
		t.Fatalf("non-blocking sources created %d timers", n)
	}
}

// TestPipelineEverySourceFollowsItsPolicyWhenFull drives each of the 17 sources
// against full pools: non-blocking ones reject immediately, bounded ones wait
// for exactly the configured duration and then reject, weblog waits without any
// timer until the pipeline stops.
func TestPipelineEverySourceFollowsItsPolicyWhenFull(t *testing.T) {
	for s := eventSource(0); s < eventSourceCount; s++ {
		s := s
		t.Run(sourceSpecs[s].name, func(t *testing.T) {
			h := newAdmHarness(t, smallOpts(3, 1, 1, 0), false, nil)
			h.hold()
			h.fillShared()
			h.mustEmit(sourceSSH, admEvent("ssh lane"))
			h.mustEmit(sourceResponseAudit, admEvent("response lane"))
			switch sourceSpecs[s].policy {
			case emitNonBlocking:
				if err := h.emitNow(s, admEvent("x")); !errors.Is(err, collector.ErrQueueFull) {
					t.Fatalf("emit = %v, want immediate ErrQueueFull", err)
				}
				h.noWaits()
			case emitBoundedWait:
				done := h.emitAsync(s, admEvent("x"))
				h.waitFor(s)
				timer := h.nextTimer()
				h.timers.mu.Lock()
				wait := h.timers.waits[0]
				h.timers.mu.Unlock()
				if wait != 7*time.Second {
					t.Fatalf("bounded wait = %s, want the configured 7s", wait)
				}
				notReturned(t, done, 20*time.Millisecond)
				timer <- time.Now()
				if err := result(t, done); !errors.Is(err, collector.ErrQueueFull) {
					t.Fatalf("timed-out emit = %v, want ErrQueueFull", err)
				}
				if got := h.pipe.rejected[s].Load(); got != 1 {
					t.Fatalf("rejected[%s] = %d, want 1", sourceSpecs[s].name, got)
				}
			case emitWaitUntilStop:
				done := h.emitAsync(s, admEvent("x"))
				h.waitFor(s)
				notReturned(t, done, 50*time.Millisecond)
				if n := h.timers.count(); n != 0 {
					t.Fatalf("wait-until-stop source created %d timers", n)
				}
				h.cancel()
				if err := result(t, done); !errors.Is(err, collector.ErrStopping) {
					t.Fatalf("stopped emit = %v, want ErrStopping", err)
				}
				if got := h.pipe.rejected[s].Load(); got != 0 {
					t.Fatalf("ErrStopping was counted as a rejection: %d", got)
				}
			}
		})
	}
}

// TestPipelineBoundedWaitAdmitsWhenSlotFrees: a waiting periodic producer gets
// the slot the consumer frees, without its timer firing.
func TestPipelineBoundedWaitAdmitsWhenSlotFrees(t *testing.T) {
	h := newAdmHarness(t, smallOpts(2, 0, 0, 0), false, nil)
	h.hold()
	h.fillShared()
	done := h.emitAsync(sourceFIM, admEvent("waiter"))
	h.waitFor(sourceFIM)
	_ = h.nextTimer() // never fired
	h.buf.release <- struct{}{}
	if err := result(t, done); err != nil {
		t.Fatalf("emit after a freed slot = %v, want accepted", err)
	}
	if got := h.pipe.rejected[sourceFIM].Load(); got != 0 {
		t.Fatalf("admitted waiter counted as rejected: %d", got)
	}
}

// TestPipelineBoundedWaitRealTimer exercises the production timer factory with a
// short injected wait.
func TestPipelineBoundedWaitRealTimer(t *testing.T) {
	opts := smallOpts(1, 0, 0, 0)
	opts.wait = 30 * time.Millisecond
	h := newAdmHarness(t, opts, true, nil)
	h.hold()
	start := time.Now()
	done := h.emitAsync(sourcePkgInventory, admEvent("late"))
	if err := result(t, done); !errors.Is(err, collector.ErrQueueFull) {
		t.Fatalf("emit = %v, want ErrQueueFull after the wait", err)
	}
	if elapsed := time.Since(start); elapsed < opts.wait {
		t.Fatalf("rejected after %s, before the %s wait", elapsed, opts.wait)
	}
}

// TestPipelineWebLogWaitsUntilSlotOrStop: weblog keeps waiting with no timeout
// and is admitted as soon as the consumer frees a slot.
func TestPipelineWebLogWaitsUntilSlotOrStop(t *testing.T) {
	h := newAdmHarness(t, smallOpts(2, 0, 0, 0), false, nil)
	h.hold()
	h.fillShared()
	done := h.emitAsync(sourceWebLog, admEvent("line"))
	h.waitFor(sourceWebLog)
	notReturned(t, done, 100*time.Millisecond)
	h.buf.release <- struct{}{}
	if err := result(t, done); err != nil {
		t.Fatalf("weblog after freed slot = %v, want accepted", err)
	}
	if n := h.timers.count(); n != 0 {
		t.Fatalf("weblog created %d timers", n)
	}
}

// TestPipelineStoppedEmittersReturnErrStopping: after cancellation, with every
// pool full, all 17 emitters return ErrStopping without waiting, and none of
// those returns is counted as a queue-full rejection.
func TestPipelineStoppedEmittersReturnErrStopping(t *testing.T) {
	h := newAdmHarness(t, smallOpts(2, 1, 1, 0), false, nil)
	h.hold()
	h.fillShared()
	h.mustEmit(sourceSSH, admEvent("ssh lane"))
	h.mustEmit(sourceResponseAudit, admEvent("response lane"))
	h.cancel()
	for s := eventSource(0); s < eventSourceCount; s++ {
		if err := h.emitNow(s, admEvent("after stop")); !errors.Is(err, collector.ErrStopping) {
			t.Fatalf("%s after stop = %v, want ErrStopping", sourceSpecs[s].name, err)
		}
		if got := h.pipe.rejected[s].Load(); got != 0 {
			t.Fatalf("%s ErrStopping counted as rejection: %d", sourceSpecs[s].name, got)
		}
	}
	h.noWaits()
	if n := h.timers.count(); n != 0 {
		t.Fatalf("stopped emitters created %d timers", n)
	}
}

// TestPipelineStoppedEmitterStillAdmitsWhileSlotsFree pins the late-audit
// semantics the ErrStopping path deliberately keeps: after cancellation a free
// slot is still taken (non-blocking first), and drain persists the event.
func TestPipelineStoppedEmitterStillAdmitsWhileSlotsFree(t *testing.T) {
	h := newAdmHarness(t, smallOpts(2, 0, 1, 0), false, nil)
	h.buf.releaseAll()
	h.cancel()
	select {
	case <-h.pipe.done:
	case <-time.After(admDeadline):
		t.Fatal("consumer did not stop")
	}
	if err := h.emitNow(sourceResponseAudit, model.Event{Type: model.EventResponse, Title: "late audit"}); err != nil {
		t.Fatalf("late audit with a free lane = %v, want accepted", err)
	}
	h.drain()
	got := h.buf.persisted()
	if len(got) != 1 || got[0].Title != "late audit" {
		t.Fatalf("drain persisted %+v, want the late audit once", got)
	}
}

// TestPipelineReservedLanesTriedBeforeSharedPool: SSH and response audits use
// their own lane first, fall back to the shared pool only when the lane is full,
// and are still admitted while the shared pool is exhausted.
func TestPipelineReservedLanesTriedBeforeSharedPool(t *testing.T) {
	h := newAdmHarness(t, smallOpts(4, 2, 1, 0), false, nil)
	h.hold()
	h.mustEmit(sourceSSH, admEvent("ssh 1"))
	if len(h.pipe.sshReserve) != 1 || len(h.pipe.shared) != 1 {
		t.Fatalf("first SSH event: ssh lane=%d shared=%d, want 1/1 (held event only)",
			len(h.pipe.sshReserve), len(h.pipe.shared))
	}
	h.mustEmit(sourceResponseAudit, admEvent("audit 1"))
	if len(h.pipe.responseReserve) != 1 || len(h.pipe.shared) != 1 {
		t.Fatalf("first audit: response lane=%d shared=%d", len(h.pipe.responseReserve), len(h.pipe.shared))
	}
	h.mustEmit(sourceSSH, admEvent("ssh 2"))
	h.mustEmit(sourceSSH, admEvent("ssh 3 overflows to shared"))
	if len(h.pipe.sshReserve) != 2 || len(h.pipe.shared) != 2 {
		t.Fatalf("SSH overflow: ssh lane=%d shared=%d, want 2/2", len(h.pipe.sshReserve), len(h.pipe.shared))
	}
}

// TestPipelineReservedLanesSurviveSharedFloodAtProductionSize runs the real
// 1024/64/32 sizing: with the shared pool saturated by other producers, exactly
// 64 SSH events and 32 response audits are still admitted.
func TestPipelineReservedLanesSurviveSharedFloodAtProductionSize(t *testing.T) {
	h := newAdmHarness(t, defaultPipelineOptions(), false, nil)
	h.hold()
	h.fillShared()
	if len(h.pipe.shared) != 1024 {
		t.Fatalf("shared pool = %d, want full 1024", len(h.pipe.shared))
	}
	for _, lane := range []struct {
		source eventSource
		size   int
	}{{sourceSSH, 64}, {sourceResponseAudit, 32}} {
		for i := 0; i < lane.size; i++ {
			h.mustEmit(lane.source, admEvent("reserved"))
		}
		if err := h.emitNow(lane.source, admEvent("over")); !errors.Is(err, collector.ErrQueueFull) {
			t.Fatalf("%s beyond its lane = %v, want ErrQueueFull", sourceSpecs[lane.source].name, err)
		}
	}
	h.noWaits()
	h.drain()
	if got := len(h.buf.persisted()); got != 1024+64+32 {
		t.Fatalf("persisted %d events, want every accepted one exactly once (1120)", got)
	}
}

// TestPipelineWebLogQuotaAtProductionSize: 600 concurrent weblog senders hold at
// most 512 shared slots; the remaining 511 slots still admit periodic producers
// without waiting, and the 88 blocked weblog senders stop with ErrStopping.
func TestPipelineWebLogQuotaAtProductionSize(t *testing.T) {
	const senders = 600
	h := newAdmHarness(t, defaultPipelineOptions(), false, nil)
	h.hold()
	results := make(chan error, senders)
	for i := 0; i < senders; i++ {
		go func() { results <- h.pipe.emitter(sourceWebLog)(model.Event{Type: model.EventWebLog, Title: "flood"}) }()
	}
	admitted := 0
	for admitted < pipelineWebLogQuota {
		if err := result(t, results); err != nil {
			t.Fatalf("weblog sender = %v before the quota filled", err)
		}
		admitted++
	}
	for i := 0; i < senders-pipelineWebLogQuota; i++ {
		h.waitFor(sourceWebLog)
	}
	select {
	case err := <-results:
		t.Fatalf("weblog sender beyond the quota returned %v", err)
	default:
	}
	if len(h.pipe.webLogQuota) != pipelineWebLogQuota || len(h.pipe.shared) != pipelineWebLogQuota+1 {
		t.Fatalf("weblog quota=%d shared=%d, want 512/513", len(h.pipe.webLogQuota), len(h.pipe.shared))
	}
	for i := 0; i < pipelineSharedSlots-pipelineWebLogQuota-1; i++ {
		h.mustEmit(sourceHoneypot, model.Event{Type: model.EventHoneypot, Title: "tripwire"})
	}
	h.noWaits()
	done := h.emitAsync(sourceHoneypot, model.Event{Type: model.EventHoneypot, Title: "one too many"})
	h.waitFor(sourceHoneypot)
	h.nextTimer() <- time.Now()
	if err := result(t, done); !errors.Is(err, collector.ErrQueueFull) {
		t.Fatalf("periodic past the shared pool = %v, want ErrQueueFull", err)
	}
	h.cancel()
	for i := 0; i < senders-pipelineWebLogQuota; i++ {
		if err := result(t, results); !errors.Is(err, collector.ErrStopping) {
			t.Fatalf("blocked weblog sender at stop = %v, want ErrStopping", err)
		}
	}
	if got := h.pipe.rejected[sourceWebLog].Load(); got != 0 {
		t.Fatalf("weblog stop counted as rejections: %d", got)
	}
	h.drain()
	if got := len(h.buf.persisted()); got != pipelineSharedSlots {
		t.Fatalf("persisted %d events, want 1024", got)
	}
}

// TestPipelineWebLogQuotaSmall checks the quota with tiny pools and also that a
// freed weblog slot goes back to a waiting weblog sender.
func TestPipelineWebLogQuotaSmall(t *testing.T) {
	h := newAdmHarness(t, smallOpts(8, 0, 0, 3), false, nil)
	h.hold()
	results := make(chan error, 6)
	for i := 0; i < 6; i++ {
		go func() { results <- h.pipe.emitter(sourceWebLog)(model.Event{Type: model.EventWebLog}) }()
	}
	for i := 0; i < 3; i++ {
		if err := result(t, results); err != nil {
			t.Fatalf("weblog within quota = %v", err)
		}
	}
	for i := 0; i < 3; i++ {
		h.waitFor(sourceWebLog)
	}
	for i := 0; i < 4; i++ {
		h.mustEmit(sourceProcess, admEvent("periodic"))
	}
	if len(h.pipe.shared) != 8 || len(h.pipe.webLogQuota) != 3 {
		t.Fatalf("shared=%d weblog=%d, want 8/3", len(h.pipe.shared), len(h.pipe.webLogQuota))
	}
	// Releasing the held process event frees a shared slot but no quota slot:
	// the weblog waiters must stay blocked.
	h.buf.release <- struct{}{}
	select {
	case err := <-results:
		t.Fatalf("weblog waiter admitted beyond the quota: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if len(h.pipe.webLogQuota) != 3 {
		t.Fatalf("weblog quota = %d, want 3", len(h.pipe.webLogQuota))
	}
}

// TestPipelineSeverityNeverAffectsAdmission: a Critical event gets no lane, no
// precedence and no exemption from rejection; queue order is emission order.
func TestPipelineSeverityNeverAffectsAdmission(t *testing.T) {
	critical := model.Event{Type: model.EventWebLog, Severity: model.SevCritical, Score: 95, Title: "critical"}

	h := newAdmHarness(t, smallOpts(2, 0, 0, 0), false, nil)
	h.hold()
	h.fillShared()
	if err := h.emitNow(sourceSSH, critical); !errors.Is(err, collector.ErrQueueFull) {
		t.Fatalf("critical SSH on a full pool = %v, want ErrQueueFull", err)
	}
	done := h.emitAsync(sourceProcess, critical)
	h.waitFor(sourceProcess)
	h.nextTimer() <- time.Now()
	if err := result(t, done); !errors.Is(err, collector.ErrQueueFull) {
		t.Fatalf("critical periodic on a full pool = %v, want ErrQueueFull", err)
	}

	order := newAdmHarness(t, smallOpts(8, 1, 0, 0), false, nil)
	order.hold()
	titles := []string{"info-a", "critical-b", "info-c", "critical-d"}
	order.mustEmit(sourceProcess, admEvent(titles[0]))
	order.mustEmit(sourceWebLog, model.Event{Type: model.EventWebLog, Severity: model.SevCritical, Score: 95, Title: titles[1]})
	order.mustEmit(sourceProcess, admEvent(titles[2]))
	order.mustEmit(sourceSSH, model.Event{Type: model.EventSSH, Severity: model.SevCritical, Score: 95, Title: titles[3]})
	order.drain()
	got := order.buf.persisted()
	if len(got) != 5 {
		t.Fatalf("persisted %d events, want 5", len(got))
	}
	for i, title := range titles {
		if got[i+1].Title != title {
			t.Fatalf("persisted order %d = %q, want %q (emission order)", i, got[i+1].Title, title)
		}
	}
}

// admCorrelator emits one derived event when it sees a trigger and records
// every event it observed together with the emit result.
type admCorrelator struct {
	mu       sync.Mutex
	observed []string
	derived  model.Event
	results  []error
}

func (c *admCorrelator) Observe(e model.Event, emit collector.Emit) {
	c.mu.Lock()
	c.observed = append(c.observed, e.Title)
	derived := c.derived
	c.mu.Unlock()
	if e.Title != "trigger" {
		return
	}
	err := emit(derived)
	c.mu.Lock()
	c.results = append(c.results, err)
	c.mu.Unlock()
}

func (c *admCorrelator) snapshot() ([]string, []error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.observed...), append([]error(nil), c.results...)
}

// TestPipelineCorrelationOutputHandledInline: with a one-slot pool held by the
// triggering event itself, the derived chain event is still persisted right
// after it, never goes through admission, and is not correlated again.
func TestPipelineCorrelationOutputHandledInline(t *testing.T) {
	corr := &admCorrelator{derived: model.Event{Type: model.EventCorrelation, Title: "chain"}}
	h := newAdmHarness(t, smallOpts(1, 0, 0, 0), false, corr)
	h.buf.releaseAll()
	h.mustEmit(sourceProcess, admEvent("trigger"))
	deadline := time.After(admDeadline)
	// The correlator records the emit result after the inline handling (and so
	// after the chain is persisted) returns: wait for both.
	for _, res := corr.snapshot(); len(h.buf.persisted()) < 2 || len(res) == 0; _, res = corr.snapshot() {
		select {
		case <-deadline:
			t.Fatalf("persisted %d events, want trigger and chain", len(h.buf.persisted()))
		default:
			time.Sleep(time.Millisecond)
		}
	}
	got := h.buf.persisted()
	if got[0].Title != "trigger" || got[1].Title != "chain" || got[1].Timestamp.IsZero() {
		t.Fatalf("persisted %+v, want trigger then stamped chain", got)
	}
	observed, results := corr.snapshot()
	if len(observed) != 1 || observed[0] != "trigger" {
		t.Fatalf("correlator observed %v, want only the trigger (depth 1)", observed)
	}
	if len(results) != 1 || results[0] != nil {
		t.Fatalf("derived emit results = %v, want accepted", results)
	}
	for s := eventSource(0); s < eventSourceCount; s++ {
		if n := h.pipe.rejected[s].Load(); n != 0 {
			t.Fatalf("derived event went through admission: rejected[%s]=%d", sourceSpecs[s].name, n)
		}
	}

	invalid := &admCorrelator{derived: model.Event{Type: model.EventSSH, Title: "not a chain"}}
	h2 := newAdmHarness(t, smallOpts(1, 0, 0, 0), false, invalid)
	h2.buf.releaseAll()
	h2.mustEmit(sourceProcess, admEvent("trigger"))
	deadline = time.After(admDeadline)
	for {
		if _, res := invalid.snapshot(); len(res) == 1 {
			if !errors.Is(res[0], errInvalidDerivedEvent) {
				t.Fatalf("invalid derived emit = %v, want errInvalidDerivedEvent", res[0])
			}
			break
		}
		select {
		case <-deadline:
			t.Fatal("correlator never emitted")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	h2.drain()
	if got := h2.buf.persisted(); len(got) != 1 {
		t.Fatalf("invalid derived event persisted: %+v", got)
	}
}

// TestPipelineRejectionCountingAndRateLimitedLog: counts are per source, only
// ErrQueueFull is counted (a bounded-wait timeout included, ErrStopping never),
// the periodic line carries fixed text and integers only, and the shutdown
// summary reports totals.
func TestPipelineRejectionCountingAndRateLimitedLog(t *testing.T) {
	const secret = "ADMISSION_TITLE_SECRET_45.9.148.99"
	h := newAdmHarness(t, smallOpts(2, 0, 0, 0), false, nil)
	h.hold()
	h.fillShared()
	rejected := model.Event{Type: model.EventSSH, Title: secret, Message: secret}
	for i := 0; i < 3; i++ {
		if err := h.emitNow(sourceSSH, rejected); !errors.Is(err, collector.ErrQueueFull) {
			t.Fatalf("ssh = %v", err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := h.emitNow(sourceResponseAudit, rejected); !errors.Is(err, collector.ErrQueueFull) {
			t.Fatalf("audit = %v", err)
		}
	}
	done := h.emitAsync(sourceVulnscan, rejected)
	h.waitFor(sourceVulnscan)
	h.nextTimer() <- time.Now()
	if err := result(t, done); !errors.Is(err, collector.ErrQueueFull) {
		t.Fatalf("vulnscan = %v", err)
	}
	want := map[eventSource]uint64{sourceSSH: 3, sourceResponseAudit: 2, sourceVulnscan: 1}
	for s := eventSource(0); s < eventSourceCount; s++ {
		if got := h.pipe.rejected[s].Load(); got != want[s] {
			t.Fatalf("rejected[%s] = %d, want %d", sourceSpecs[s].name, got, want[s])
		}
	}
	logs := h.logs.String()
	if n := strings.Count(logs, "event pipeline rejected events"); n != 1 {
		t.Fatalf("rate-limited line logged %d times within the interval, want 1:\n%s", n, logs)
	}
	if !strings.Contains(logs, "source=ssh rejected=1 total=1") {
		t.Fatalf("first rejection line missing fixed counts:\n%s", logs)
	}
	// Once the interval has elapsed the next rejection reports everything
	// accumulated since the last line.
	h.pipe.lastLogNs.Store(time.Now().Add(-rejectionLogInterval - time.Second).UnixNano())
	if err := h.emitNow(sourceSSH, rejected); !errors.Is(err, collector.ErrQueueFull) {
		t.Fatalf("ssh = %v", err)
	}
	logs = h.logs.String()
	for _, line := range []string{"source=ssh rejected=3 total=4", "source=response_audit rejected=2 total=2", "source=vulnscan rejected=1 total=1"} {
		if !strings.Contains(logs, line) {
			t.Fatalf("accumulated line %q missing:\n%s", line, logs)
		}
	}
	h.cancel()
	if err := h.emitNow(sourceSSH, rejected); !errors.Is(err, collector.ErrStopping) {
		t.Fatalf("ssh after stop = %v", err)
	}
	if got := h.pipe.rejected[sourceSSH].Load(); got != 4 {
		t.Fatalf("ErrStopping changed the ssh count to %d", got)
	}
	h.drain()
	logs = h.logs.String()
	for _, line := range []string{"event pipeline rejection summary", "source=ssh rejected=0 total=4", "source=response_audit rejected=0 total=2"} {
		if !strings.Contains(logs, line) {
			t.Fatalf("summary %q missing:\n%s", line, logs)
		}
	}
	for _, l := range strings.Split(logs, "\n") {
		if strings.Contains(l, "rejected") && strings.Contains(l, secret) {
			t.Fatalf("rejection line echoed event content: %s", l)
		}
	}
}

// TestSweepAuditEmitterStopsAfterFirstRejection: within one sweep, the first
// rejected audit makes every later one a no-op; a new sweep starts fresh.
func TestSweepAuditEmitterStopsAfterFirstRejection(t *testing.T) {
	var calls int
	emit := func(model.Event) error {
		calls++
		if calls == 2 {
			return collector.ErrQueueFull
		}
		return nil
	}
	sweep := sweepAuditEmitter(emit)
	for i := 0; i < 5; i++ {
		sweep(model.Event{Type: model.EventResponse})
	}
	if calls != 2 {
		t.Fatalf("emit called %d times, want 2 (accept, reject, then stop)", calls)
	}
	next := sweepAuditEmitter(emit)
	next(model.Event{Type: model.EventResponse})
	if calls != 3 {
		t.Fatalf("a new sweep did not offer its first audit: calls=%d", calls)
	}
	sweepAuditEmitter(nil)(model.Event{Type: model.EventResponse}) // must not panic
}

// TestSweepAuditEmitterSkipsWaitAfterRejection wires the adapter to the real
// bounded-wait sweep emitter: the first audit waits and times out, the rest of
// the sweep's audits return at once without starting another wait.
func TestSweepAuditEmitterSkipsWaitAfterRejection(t *testing.T) {
	h := newAdmHarness(t, smallOpts(1, 0, 0, 0), false, nil)
	h.hold()
	sweep := sweepAuditEmitter(h.pipe.emitter(sourceResponseSweep))
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for i := 0; i < 4; i++ {
			sweep(model.Event{Type: model.EventResponse, Title: "ttl unblock"})
		}
	}()
	h.waitFor(sourceResponseSweep)
	h.nextTimer() <- time.Now()
	select {
	case <-finished:
	case <-time.After(admDeadline):
		t.Fatal("later audits in the sweep waited")
	}
	h.noWaits()
	if n := h.timers.count(); n != 1 {
		t.Fatalf("sweep started %d waits, want 1", n)
	}
	if got := h.pipe.rejected[sourceResponseSweep].Load(); got != 1 {
		t.Fatalf("rejected[response_sweep] = %d, want 1 (skipped audits are not counted)", got)
	}
}

// TestPipelineConcurrentProducersExactlyOnce: many producers on mixed policies
// against a slow consumer; every accepted event is persisted exactly once.
func TestPipelineConcurrentProducersExactlyOnce(t *testing.T) {
	h := newAdmHarness(t, smallOpts(8, 2, 2, 4), false, nil)
	h.buf.releaseAll()
	sources := []eventSource{sourceSSH, sourceWebLog, sourceFIM, sourceProcess, sourceResponseAudit}
	var accepted atomic.Int64
	var wg sync.WaitGroup
	for _, s := range sources {
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func(s eventSource) {
				defer wg.Done()
				for i := 0; i < 50; i++ {
					err := h.pipe.emitter(s)(admEvent("concurrent"))
					switch {
					case err == nil:
						accepted.Add(1)
					case errors.Is(err, collector.ErrQueueFull):
					default:
						t.Errorf("unexpected emit error %v", err)
						return
					}
				}
			}(s)
		}
	}
	stopFiring := make(chan struct{})
	go func() {
		for {
			select {
			case ch := <-h.timers.made:
				ch <- time.Now() // bounded waiters time out at once
			case <-stopFiring:
				return
			}
		}
	}()
	wg.Wait()
	close(stopFiring)
	h.drain()
	if got := int64(len(h.buf.persisted())); got != accepted.Load() {
		t.Fatalf("persisted %d events, accepted %d", got, accepted.Load())
	}
	if len(h.pipe.shared) != 0 || len(h.pipe.sshReserve) != 0 || len(h.pipe.responseReserve) != 0 || len(h.pipe.webLogQuota) != 0 {
		t.Fatal("slots leaked after drain")
	}
}
