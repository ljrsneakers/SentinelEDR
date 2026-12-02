package pipeline

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/ingest"
	"github.com/sentineledr/center/internal/model"
)

// Producer must satisfy the ingest Sink contract so cmd/ingest can drop it in
// where LogSink was. Compile-time assertion — the real point of the alias trick.
var _ ingest.Sink = (*Producer)(nil)
var _ ingest.AtomicBatchAcceptor = (*Producer)(nil)

const (
	testAgentID     = "aaaaaaaa-1111-4a11-8b11-111111111111"
	testPoolAgentID = "bbbbbbbb-2222-4b22-8c22-222222222222"
)

// newTestRedis spins up an in-process miniredis and a go-redis client wired to
// it, cleaned up when the test ends.
func newTestRedis(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = client.Close()
		mr.Close()
	})
	return mr, client
}

func sampleEvent(seq uint64) model.Event {
	return model.Event{
		Seq:      seq,
		Type:     "webshell",
		Severity: "high",
		Score:    88,
		Title:    "suspicious eval in upload",
		Message:  "php eval on $_POST",
		Entities: map[string]string{"file": "/www/wwwroot/site/x.php"},
		Data:     map[string]any{"snippet": "<?php @eval($_POST['c']); ?>"},
		// Fixed time so the RFC3339Nano round-trip is deterministic.
		Timestamp: time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC),
	}
}

func TestProducerConsumerRoundTrip(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()

	prod := NewProducer(client, "") // defaults
	cons := NewConsumer(client, ConsumerConfig{Consumer: "w1", Block: 50 * time.Millisecond}, nil)

	if err := cons.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	// EnsureGroup is idempotent (BUSYGROUP swallowed).
	if err := cons.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup (2nd): %v", err)
	}

	in := []model.Event{sampleEvent(1), sampleEvent(2), sampleEvent(3)}
	before := time.Now().UTC()
	if err := prod.Ingest(ctx, testAgentID, in); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	after := time.Now().UTC()

	var got []Record
	n, err := cons.readAndHandle(ctx, func(_ context.Context, rec Record) error {
		got = append(got, rec)
		return nil
	})
	if err != nil {
		t.Fatalf("readAndHandle: %v", err)
	}
	if n != 3 || len(got) != 3 {
		t.Fatalf("processed %d records, want 3", len(got))
	}

	first := got[0]
	if first.AgentID != testAgentID {
		t.Fatalf("agent id = %q", first.AgentID)
	}
	if first.Event.Seq != 1 || first.Event.Type != "webshell" || first.Event.Score != 88 {
		t.Fatalf("event decoded wrong: %+v", first.Event)
	}
	if first.Event.Entities["file"] != "/www/wwwroot/site/x.php" {
		t.Fatalf("entities lost: %+v", first.Event.Entities)
	}
	if _, ok := first.Event.Data["snippet"]; !ok {
		t.Fatalf("data snippet lost: %+v", first.Event.Data)
	}
	if first.IngestedAt.Before(before) || first.IngestedAt.After(after) {
		t.Fatalf("ingested_at = %v, want producer receive window [%v,%v]", first.IngestedAt, before, after)
	}

	// All acked -> nothing pending.
	if p := pendingCount(t, client, DefaultStream, DefaultGroup); p != 0 {
		t.Fatalf("pending after ack = %d, want 0", p)
	}
}

func TestFreshConsumerGroupProcessesExistingBacklog(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	producer := NewProducer(client, "")

	// 先接收事件、后启动首个 Worker，模拟 ingest 比 Worker 更早就绪。
	events := []model.Event{sampleEvent(1), sampleEvent(2), sampleEvent(3)}
	if err := producer.Ingest(ctx, testAgentID, events); err != nil {
		t.Fatalf("Ingest before group creation: %v", err)
	}

	consumer := NewConsumer(client, ConsumerConfig{Consumer: "fresh-backlog", Block: 20 * time.Millisecond}, nil)
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	var sequences []uint64
	processed, err := consumer.readAndHandle(ctx, func(_ context.Context, record Record) error {
		sequences = append(sequences, record.Event.Seq)
		return nil
	})
	if err != nil {
		t.Fatalf("readAndHandle: %v", err)
	}
	if processed != len(events) || len(sequences) != len(events) {
		t.Fatalf("processed existing backlog = %d sequences=%v, want all %d", processed, sequences, len(events))
	}
	for i, sequence := range sequences {
		if sequence != uint64(i+1) {
			t.Fatalf("sequence[%d] = %d, want %d", i, sequence, i+1)
		}
	}
	if pending := pendingCount(t, client, DefaultStream, DefaultGroup); pending != 0 {
		t.Fatalf("pending after backlog ACK = %d, want zero", pending)
	}
}

func TestEnsureExistingGroupDoesNotResetDeliveredHistory(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	producer := NewProducer(client, "")
	first := NewConsumer(client, ConsumerConfig{Consumer: "first", Block: 20 * time.Millisecond}, nil)
	if err := first.EnsureGroup(ctx); err != nil {
		t.Fatalf("first EnsureGroup: %v", err)
	}
	if err := producer.Ingest(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil {
		t.Fatalf("first Ingest: %v", err)
	}
	if processed, err := first.readAndHandle(ctx, func(context.Context, Record) error { return nil }); err != nil || processed != 1 {
		t.Fatalf("first delivery = (%d, %v), want one", processed, err)
	}

	if err := producer.Ingest(ctx, testAgentID, []model.Event{sampleEvent(2)}); err != nil {
		t.Fatalf("second Ingest: %v", err)
	}
	second := NewConsumer(client, ConsumerConfig{Consumer: "second", Block: 20 * time.Millisecond}, nil)
	if err := second.EnsureGroup(ctx); err != nil {
		t.Fatalf("second EnsureGroup: %v", err)
	}
	var sequences []uint64
	processed, err := second.readAndHandle(ctx, func(_ context.Context, record Record) error {
		sequences = append(sequences, record.Event.Seq)
		return nil
	})
	if err != nil || processed != 1 || len(sequences) != 1 || sequences[0] != 2 {
		t.Fatalf("delivery after BUSYGROUP = (%d, %v, %v), want only seq 2", processed, sequences, err)
	}
}

func TestHandlerErrorLeavesPendingThenReclaims(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()

	prod := NewProducer(client, "")
	worker := NewConsumer(client, ConsumerConfig{Consumer: "w-crash", Block: 50 * time.Millisecond}, nil)
	if err := worker.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	if err := prod.Ingest(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	// First delivery: handler fails -> entry must remain pending (not acked).
	boom := func(_ context.Context, _ Record) error { return errFail }
	if _, err := worker.readAndHandle(ctx, boom); err != nil {
		t.Fatalf("readAndHandle: %v", err)
	}
	if p := pendingCount(t, client, DefaultStream, DefaultGroup); p != 1 {
		t.Fatalf("pending after handler error = %d, want 1", p)
	}

	// A second consumer reclaims the stalled entry and succeeds this time.
	rescuer := NewConsumer(client, ConsumerConfig{Consumer: "w-rescue"}, nil)
	rescuer.minIdle = 0 // in-package: reclaim regardless of idle age, deterministically

	var handled uint64
	got, err := rescuer.reclaim(ctx, func(_ context.Context, rec Record) error {
		handled = rec.Event.Seq
		return nil
	})
	if err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	if got != 1 || handled != 1 {
		t.Fatalf("reclaimed %d (seq %d), want 1 (seq 1)", got, handled)
	}
	if p := pendingCount(t, client, DefaultStream, DefaultGroup); p != 0 {
		t.Fatalf("pending after reclaim+ack = %d, want 0", p)
	}
}

func TestHandlerErrorLogDoesNotLeakValue(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))

	prod := NewProducer(client, "")
	worker := NewConsumer(client, ConsumerConfig{Consumer: "w-error-log", Block: 50 * time.Millisecond}, log)
	if err := worker.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	if err := prod.Ingest(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	const secret = "sensitive-handler-error-sentinel"
	if _, err := worker.readAndHandle(ctx, func(_ context.Context, _ Record) error {
		return errTest(secret)
	}); err != nil {
		t.Fatalf("readAndHandle: %v", err)
	}
	if pending := pendingCount(t, client, DefaultStream, DefaultGroup); pending != 1 {
		t.Fatalf("pending after handler error = %d, want 1", pending)
	}
	if got := logs.String(); !strings.Contains(got, "handler failed") || strings.Contains(got, secret) {
		t.Fatalf("unsafe or missing synthetic handler log: %q", got)
	}
}

func TestHandlerPanicLeavesPendingWithoutStoppingBatchOrLeakingValue(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))

	prod := NewProducer(client, "")
	worker := NewConsumer(client, ConsumerConfig{Consumer: "w-panic", Block: 50 * time.Millisecond}, log)
	if err := worker.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	if err := prod.Ingest(ctx, testAgentID, []model.Event{sampleEvent(1), sampleEvent(2)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	const secret = "sensitive-handler-panic-sentinel"
	var handled []uint64
	n, err := worker.readAndHandle(ctx, func(_ context.Context, rec Record) error {
		if rec.Event.Seq == 1 {
			panic(secret)
		}
		handled = append(handled, rec.Event.Seq)
		return nil
	})
	if err != nil {
		t.Fatalf("readAndHandle: %v", err)
	}
	if n != 2 || len(handled) != 1 || handled[0] != 2 {
		t.Fatalf("batch did not continue after panic: n=%d handled=%v", n, handled)
	}
	if pending := pendingCount(t, client, DefaultStream, DefaultGroup); pending != 1 {
		t.Fatalf("pending after handler panic = %d, want 1", pending)
	}
	if got := logs.String(); !strings.Contains(got, "handler panic recovered") || strings.Contains(got, secret) {
		t.Fatalf("unsafe or missing synthetic panic log: %q", got)
	}

	rescuer := NewConsumer(client, ConsumerConfig{Consumer: "w-rescue"}, nil)
	rescuer.minIdle = 0
	reclaimed, err := rescuer.reclaim(ctx, func(_ context.Context, rec Record) error {
		handled = append(handled, rec.Event.Seq)
		return nil
	})
	if err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	if reclaimed != 1 || len(handled) != 2 || handled[1] != 1 {
		t.Fatalf("panic entry was not recoverable: reclaimed=%d handled=%v", reclaimed, handled)
	}
	if pending := pendingCount(t, client, DefaultStream, DefaultGroup); pending != 0 {
		t.Fatalf("pending after recovery = %d, want 0", pending)
	}
}

func TestPoisonEntryDroppedNotWedged(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()

	cons := NewConsumer(client, ConsumerConfig{Consumer: "w1", Block: 50 * time.Millisecond}, nil)
	if err := cons.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	// Raw entry missing the "event" field: undecodable -> poison.
	if err := client.XAdd(ctx, &redis.XAddArgs{
		Stream: DefaultStream,
		Values: map[string]any{"agent_id": "agent-x", "garbage": "1"},
	}).Err(); err != nil {
		t.Fatalf("XAdd poison: %v", err)
	}

	var called bool
	n, err := cons.readAndHandle(ctx, func(_ context.Context, _ Record) error {
		called = true
		return nil
	})
	if err != nil {
		t.Fatalf("readAndHandle: %v", err)
	}
	if n != 1 {
		t.Fatalf("processed %d, want 1", n)
	}
	if called {
		t.Fatal("handler must not run for an undecodable entry")
	}
	// Poison must be acked+dropped, not left to wedge the group.
	if p := pendingCount(t, client, DefaultStream, DefaultGroup); p != 0 {
		t.Fatalf("pending after poison drop = %d, want 0", p)
	}
}

func TestRunStopsOnContextCancel(t *testing.T) {
	_, client := newTestRedis(t)
	cons := NewConsumer(client, ConsumerConfig{Consumer: "w1", Block: 20 * time.Millisecond}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	var runErr error
	go func() {
		defer wg.Done()
		runErr = cons.Run(ctx, func(context.Context, Record) error { return nil })
	}()
	time.Sleep(80 * time.Millisecond)
	cancel()
	wg.Wait()
	if runErr == nil {
		t.Fatal("Run should return ctx error on cancel")
	}
}

func TestSequentialRunStopsOnContextCancel(t *testing.T) {
	_, client := newTestRedis(t)
	consumer := NewConsumer(client, ConsumerConfig{
		Consumer: "sequential-cancel", Block: 20 * time.Millisecond, Concurrency: 1,
	}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- consumer.Run(ctx, func(context.Context, Record) error { return nil })
	}()
	time.Sleep(40 * time.Millisecond)
	cancel()
	if err := <-done; err == nil {
		t.Fatal("sequential Run should return context cancellation")
	}
}

func TestOwnedProducerAndConsumerLifecycle(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	defer mr.Close()
	url := "redis://" + mr.Addr()

	producer, err := NewProducerFromURL(context.Background(), url, "audit-stream", processEnvelopeAuth, RedisDialConfig{AllowPlaintext: true})
	if err != nil {
		t.Fatalf("NewProducerFromURL: %v", err)
	}
	if producer.Stream() != "audit-stream" {
		t.Fatalf("stream = %q", producer.Stream())
	}
	if err := producer.Close(); err != nil {
		t.Fatalf("producer Close: %v", err)
	}

	consumer, err := NewConsumerFromURL(context.Background(), url, ConsumerConfig{Consumer: "owned", EnvelopeAuth: processEnvelopeAuth}, RedisDialConfig{AllowPlaintext: true}, nil)
	if err != nil {
		t.Fatalf("NewConsumerFromURL: %v", err)
	}
	if err := consumer.Close(); err != nil {
		t.Fatalf("consumer Close: %v", err)
	}

	if _, err := NewProducerFromURL(context.Background(), "://bad", "", processEnvelopeAuth, RedisDialConfig{}); err == nil {
		t.Fatal("invalid Redis URL accepted")
	}
}

func TestConcurrentPoolProcessesInParallel(t *testing.T) {
	_, client := newTestRedis(t)
	prod := NewProducer(client, "")

	const n = 12
	cons := NewConsumer(client, ConsumerConfig{
		Consumer:    "pool-1",
		Block:       20 * time.Millisecond,
		Concurrency: 4,
	}, nil)

	// Create the group before publishing so the fresh "$" cursor misses nothing.
	if err := cons.EnsureGroup(context.Background()); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	evs := make([]model.Event, n)
	for i := range evs {
		evs[i] = sampleEvent(uint64(i + 1))
	}
	if err := prod.Ingest(context.Background(), testPoolAgentID, evs); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	// Each handler holds briefly so overlap is observable; track peak in-flight.
	var inflight, maxInflight, processed int64
	handler := func(_ context.Context, _ Record) error {
		cur := atomic.AddInt64(&inflight, 1)
		for {
			m := atomic.LoadInt64(&maxInflight)
			if cur <= m || atomic.CompareAndSwapInt64(&maxInflight, m, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		atomic.AddInt64(&inflight, -1)
		atomic.AddInt64(&processed, 1)
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = cons.Run(ctx, handler)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for atomic.LoadInt64(&processed) < n {
		if time.Now().After(deadline) {
			cancel()
			wg.Wait()
			t.Fatalf("processed only %d/%d before timeout", atomic.LoadInt64(&processed), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	wg.Wait()

	if got := atomic.LoadInt64(&maxInflight); got < 2 {
		t.Fatalf("max in-flight handlers = %d, want >= 2 (pool did not run concurrently)", got)
	}
	// Graceful drain must have ACKed every completed entry.
	if p := pendingCount(t, client, DefaultStream, DefaultGroup); p != 0 {
		t.Fatalf("pending after drain = %d, want 0", p)
	}
}

// errFail is a sentinel handler error.
var errFail = errTest("handler boom")

type errTest string

func (e errTest) Error() string { return string(e) }

// pendingCount returns the number of un-acked (pending) entries for a group.
func pendingCount(t *testing.T, client *redis.Client, stream, group string) int64 {
	t.Helper()
	p, err := client.XPending(context.Background(), stream, group).Result()
	if err != nil {
		t.Fatalf("XPending: %v", err)
	}
	return p.Count
}
