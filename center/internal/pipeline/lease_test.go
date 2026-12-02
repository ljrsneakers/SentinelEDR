package pipeline

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/model"
)

func TestLeaseScriptsPreserveCurrentOwner(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	first := NewConsumer(client, ConsumerConfig{Consumer: "lease-first", Block: 20 * time.Millisecond}, nil)
	second := NewConsumer(client, ConsumerConfig{Consumer: "lease-second", Block: 20 * time.Millisecond}, nil)
	if err := first.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	if err := NewProducer(client, "").Ingest(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	messages, err := first.readMessages(ctx)
	if err != nil || len(messages) != 1 {
		t.Fatalf("first delivery = (%v,%v), want one", messages, err)
	}
	id := messages[0].ID

	renewed, err := callRefreshLease(ctx, client, first.stream, first.group, first.name, id)
	if err != nil || !renewed {
		t.Fatalf("current owner refresh = (%v,%v), want renewed", renewed, err)
	}
	claimed, err := client.XClaimJustID(ctx, &redis.XClaimArgs{
		Stream: first.stream, Group: first.group, Consumer: second.name, Messages: []string{id},
	}).Result()
	if err != nil || len(claimed) != 1 || claimed[0] != id {
		t.Fatalf("ownership transfer = (%v,%v)", claimed, err)
	}

	renewed, err = callRefreshLease(ctx, client, first.stream, first.group, first.name, id)
	if err != nil || renewed {
		t.Fatalf("stale owner refresh = (%v,%v), want lost without error", renewed, err)
	}
	pending := pendingEntries(t, client, first.stream, first.group, id)
	if len(pending) != 1 || pending[0].Consumer != second.name {
		t.Fatalf("stale refresh changed owner: %+v", pending)
	}
	if err := callAck(ctx, client, first.stream, first.group, first.name, id); err == nil {
		t.Fatal("stale owner ACK succeeded")
	}
	if pendingCount(t, client, first.stream, first.group) != 1 {
		t.Fatal("stale owner ACK removed the new owner's PEL")
	}
	if err := callAck(ctx, client, second.stream, second.group, second.name, id); err != nil {
		t.Fatalf("current owner ACK: %v", err)
	}
}

func TestSlowHandlerLeasePreventsConcurrentReclaim(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	first := NewConsumer(client, ConsumerConfig{Consumer: "slow-first", Block: 20 * time.Millisecond}, nil)
	second := NewConsumer(client, ConsumerConfig{Consumer: "slow-second", Block: 20 * time.Millisecond}, nil)
	first.leaseEvery = 30 * time.Millisecond
	first.leaseTimeout = 100 * time.Millisecond
	second.minIdle = 120 * time.Millisecond
	if err := first.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	if err := NewProducer(client, "").Ingest(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	messages, err := first.readMessages(ctx)
	if err != nil || len(messages) != 1 {
		t.Fatalf("first delivery = (%v,%v), want one", messages, err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		first.handleOne(ctx, messages[0], func(context.Context, Record) error {
			close(started)
			<-release
			return nil
		})
		close(done)
	}()
	<-started
	time.Sleep(200 * time.Millisecond)
	reclaimed, err := second.reclaimMessages(ctx)
	if err != nil {
		t.Fatalf("second reclaim: %v", err)
	}
	if len(reclaimed) != 0 {
		t.Fatalf("active slow handler was concurrently reclaimed: %v", reclaimed)
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("slow handler did not stop")
	}
	if pendingCount(t, client, first.stream, first.group) != 0 {
		t.Fatal("completed slow handler was not ACKed")
	}
}

func TestLostLeaseCancelsHandlerAndNeverAcknowledgesNewOwner(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	first := NewConsumer(client, ConsumerConfig{Consumer: "late-first", Block: 20 * time.Millisecond}, nil)
	second := NewConsumer(client, ConsumerConfig{Consumer: "late-second", Block: 20 * time.Millisecond}, nil)
	first.leaseEvery = 20 * time.Millisecond
	first.leaseTimeout = 100 * time.Millisecond
	if err := first.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	if err := NewProducer(client, "").Ingest(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	messages, err := first.readMessages(ctx)
	if err != nil || len(messages) != 1 {
		t.Fatalf("first delivery = (%v,%v), want one", messages, err)
	}
	id := messages[0].ID

	started := make(chan struct{})
	cancelled := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		first.handleOne(ctx, messages[0], func(handlerCtx context.Context, _ Record) error {
			close(started)
			<-handlerCtx.Done()
			close(cancelled)
			<-release // 模拟忽略取消后才迟到返回 success 的扩展 Handler。
			return nil
		})
		close(done)
	}()
	<-started
	claimed, err := client.XClaimJustID(ctx, &redis.XClaimArgs{
		Stream: first.stream, Group: first.group, Consumer: second.name, Messages: []string{id},
	}).Result()
	if err != nil || len(claimed) != 1 || claimed[0] != id {
		t.Fatalf("ownership transfer = (%v,%v)", claimed, err)
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("owner mismatch did not cancel stale handler")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stale handler did not return")
	}
	pending := pendingEntries(t, client, first.stream, first.group, id)
	if len(pending) != 1 || pending[0].Consumer != second.name {
		t.Fatalf("late success ACKed or reclaimed new owner: %+v", pending)
	}
	if err := callAck(ctx, client, second.stream, second.group, second.name, id); err != nil {
		t.Fatalf("new owner ACK: %v", err)
	}
}

func TestStoppedLeaseStillAllowsCrashRecovery(t *testing.T) {
	_, client := newTestRedis(t)
	parent, cancel := context.WithCancel(context.Background())
	first := NewConsumer(client, ConsumerConfig{Consumer: "stopped-first", Block: 20 * time.Millisecond}, nil)
	second := NewConsumer(client, ConsumerConfig{Consumer: "stopped-second", Block: 20 * time.Millisecond}, nil)
	first.leaseEvery = 20 * time.Millisecond
	first.leaseTimeout = 50 * time.Millisecond
	second.minIdle = 40 * time.Millisecond
	if err := first.EnsureGroup(parent); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	if err := NewProducer(client, "").Ingest(parent, testAgentID, []model.Event{sampleEvent(1)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	messages, err := first.readMessages(parent)
	if err != nil || len(messages) != 1 {
		t.Fatalf("first delivery = (%v,%v), want one", messages, err)
	}
	started := make(chan struct{})
	done := make(chan struct{})
	go func() {
		first.handleOne(parent, messages[0], func(ctx context.Context, _ Record) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		})
		close(done)
	}()
	<-started
	time.Sleep(30 * time.Millisecond) // 至少完成一次活跃续租。
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled handler did not stop")
	}
	time.Sleep(60 * time.Millisecond)
	reclaimed, err := second.reclaim(context.Background(), func(context.Context, Record) error { return nil })
	if err != nil || reclaimed != 1 {
		t.Fatalf("reclaim after stopped lease = (%d,%v), want one", reclaimed, err)
	}
	if pendingCount(t, client, first.stream, first.group) != 0 {
		t.Fatal("recovered entry remained pending")
	}
}

func TestLeaseFailureIsSyntheticAndStopsRefresh(t *testing.T) {
	const secret = "lease-refresh-secret-sentinel"
	var refreshCalls atomic.Int32
	var ackCalls atomic.Int32
	started := make(chan struct{})
	fake := &boundaryRedis{eval: func(_ context.Context, script string, _ []string, args ...any) *redis.Cmd {
		switch script {
		case refreshLeaseScript:
			refreshCalls.Add(1)
			return redis.NewCmdResult(nil, errors.New(secret))
		case ackOwnedScript:
			ackCalls.Add(1)
			return redis.NewCmdResult(int64(1), nil)
		default:
			panic("unexpected script")
		}
	}}
	var logs bytes.Buffer
	consumer := NewConsumer(fake, ConsumerConfig{Consumer: "lease-error"}, slog.New(slog.NewTextHandler(&logs, nil)))
	consumer.leaseEvery = 10 * time.Millisecond
	consumer.leaseTimeout = 50 * time.Millisecond
	message := redis.XMessage{ID: "1-0", Values: streamValues(t, sampleEvent(1))}
	consumer.handleOne(context.Background(), message, func(ctx context.Context, _ Record) error {
		close(started)
		<-ctx.Done()
		return nil
	})
	<-started
	if refreshCalls.Load() != 1 || ackCalls.Load() != 0 {
		t.Fatalf("refresh=%d ack=%d, want one failed refresh and zero ACK", refreshCalls.Load(), ackCalls.Load())
	}
	if output := logs.String(); !strings.Contains(output, "handler lease lost") || strings.Contains(output, secret) {
		t.Fatalf("unsafe lease diagnostic: %q", output)
	}
	time.Sleep(30 * time.Millisecond)
	if refreshCalls.Load() != 1 {
		t.Fatalf("lease goroutine continued after loss: %d refreshes", refreshCalls.Load())
	}
}

func pendingEntries(t *testing.T, client *redis.Client, stream, group, id string) []redis.XPendingExt {
	t.Helper()
	entries, err := client.XPendingExt(context.Background(), &redis.XPendingExtArgs{
		Stream: stream, Group: group, Start: id, End: id, Count: 1,
	}).Result()
	if err != nil {
		t.Fatalf("XPendingExt: %v", err)
	}
	return entries
}
