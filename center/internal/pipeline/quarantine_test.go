package pipeline

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/storage"
)

func TestUnknownAgentRequiresGraceAndRedeliveryBeforeQuarantine(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	consumer := NewConsumer(client, ConsumerConfig{Consumer: "unknown-bounded", Block: 20 * time.Millisecond}, nil)
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	event := sampleEvent(1)
	values := streamValues(t, event)
	values["ts"] = time.Now().Add(-DefaultUnknownAgentGrace - time.Minute).UTC().Format(time.RFC3339Nano)
	resignStreamValues(t, values)
	sourceID, err := client.XAdd(ctx, &redis.XAddArgs{Stream: DefaultStream, Values: values}).Result()
	if err != nil {
		t.Fatalf("XAdd: %v", err)
	}

	if processed, err := consumer.readAndHandle(ctx, func(context.Context, Record) error { return ErrUnknownAgent }); err != nil || processed != 1 {
		t.Fatalf("first unknown delivery = (%d,%v)", processed, err)
	}
	if pendingCount(t, client, DefaultStream, DefaultGroup) != 1 || client.XLen(ctx, DefaultQuarantineStream).Val() != 0 {
		t.Fatal("first delivery was not retained in the source PEL")
	}

	consumer.minIdle = 0
	if reclaimed, err := consumer.reclaim(ctx, func(context.Context, Record) error { return ErrUnknownAgent }); err != nil || reclaimed != 1 {
		t.Fatalf("second unknown delivery = (%d,%v)", reclaimed, err)
	}
	if pendingCount(t, client, DefaultStream, DefaultGroup) != 0 {
		t.Fatal("quarantined entry remained pending")
	}
	if client.XLen(ctx, DefaultStream).Val() != 1 {
		t.Fatal("quarantine deleted the source stream record")
	}
	quarantined, err := client.XRange(ctx, DefaultQuarantineStream, "-", "+").Result()
	if err != nil || len(quarantined) != 1 {
		t.Fatalf("quarantine records = (%v,%v)", quarantined, err)
	}
	if quarantined[0].Values["agent_id"] != testAgentID ||
		quarantined[0].Values["event"] != values["event"] ||
		quarantined[0].Values["ts"] != values["ts"] ||
		quarantined[0].Values["sig_v"] != values["sig_v"] ||
		quarantined[0].Values["kid"] != values["kid"] ||
		quarantined[0].Values["mac"] != values["mac"] ||
		quarantined[0].Values["reason"] != "agent_not_enrolled" ||
		quarantined[0].Values["source_stream"] != DefaultStream ||
		quarantined[0].Values["source_group"] != DefaultGroup ||
		quarantined[0].Values["source_id"] != sourceID ||
		quarantined[0].Values["deliveries"] != "2" {
		t.Fatalf("quarantine envelope changed: %+v", quarantined[0].Values)
	}
}

func TestUnknownAgentCanRecoverDuringGrace(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	consumer := NewConsumer(client, ConsumerConfig{Consumer: "unknown-recovers", Block: 20 * time.Millisecond}, nil)
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	if err := NewProducer(client, "").Ingest(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if _, err := consumer.readAndHandle(ctx, func(context.Context, Record) error { return ErrUnknownAgent }); err != nil {
		t.Fatalf("first delivery: %v", err)
	}
	consumer.minIdle = 0
	if reclaimed, err := consumer.reclaim(ctx, func(context.Context, Record) error { return nil }); err != nil || reclaimed != 1 {
		t.Fatalf("recovery delivery = (%d,%v)", reclaimed, err)
	}
	if pendingCount(t, client, DefaultStream, DefaultGroup) != 0 || client.XLen(ctx, DefaultQuarantineStream).Val() != 0 {
		t.Fatal("agent recovery did not ACK normally")
	}
}

func TestInvalidAgentLineageStaysPendingUntilRepair(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	consumer := NewConsumer(client, ConsumerConfig{Consumer: "lineage-recovers", Block: 20 * time.Millisecond}, nil)
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	if err := NewProducer(client, "").Ingest(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if processed, err := consumer.readAndHandle(ctx, func(context.Context, Record) error {
		return storage.ErrInvalidAgentLineage
	}); err != nil || processed != 1 {
		t.Fatalf("invalid-lineage delivery = (%d,%v)", processed, err)
	}
	if pendingCount(t, client, DefaultStream, DefaultGroup) != 1 || client.XLen(ctx, DefaultQuarantineStream).Val() != 0 {
		t.Fatal("invalid lineage was ACKed or quarantined instead of retained")
	}

	consumer.minIdle = 0
	if reclaimed, err := consumer.reclaim(ctx, func(context.Context, Record) error { return nil }); err != nil || reclaimed != 1 {
		t.Fatalf("repaired-lineage delivery = (%d,%v)", reclaimed, err)
	}
	if pendingCount(t, client, DefaultStream, DefaultGroup) != 0 || client.XLen(ctx, DefaultQuarantineStream).Val() != 0 {
		t.Fatal("repaired lineage did not ACK normally")
	}
}

func TestInvalidEventLineageStaysPendingUntilRepair(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	consumer := NewConsumer(client, ConsumerConfig{Consumer: "event-lineage-recovers", Block: 20 * time.Millisecond}, nil)
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	if err := NewProducer(client, "").Ingest(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if processed, err := consumer.readAndHandle(ctx, func(context.Context, Record) error {
		return storage.ErrInvalidEventLineage
	}); err != nil || processed != 1 {
		t.Fatalf("invalid-event-lineage delivery = (%d,%v)", processed, err)
	}
	if pendingCount(t, client, DefaultStream, DefaultGroup) != 1 || client.XLen(ctx, DefaultQuarantineStream).Val() != 0 {
		t.Fatal("invalid event lineage was ACKed or quarantined instead of retained")
	}

	consumer.minIdle = 0
	if reclaimed, err := consumer.reclaim(ctx, func(context.Context, Record) error { return nil }); err != nil || reclaimed != 1 {
		t.Fatalf("repaired-event-lineage delivery = (%d,%v)", reclaimed, err)
	}
	if pendingCount(t, client, DefaultStream, DefaultGroup) != 0 || client.XLen(ctx, DefaultQuarantineStream).Val() != 0 {
		t.Fatal("repaired event lineage did not ACK normally")
	}
}

func TestInvalidFindingLineageStaysPendingUntilRepair(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	consumer := NewConsumer(client, ConsumerConfig{Consumer: "finding-lineage-recovers", Block: 20 * time.Millisecond}, nil)
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	if err := NewProducer(client, "").Ingest(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if processed, err := consumer.readAndHandle(ctx, func(context.Context, Record) error {
		return storage.ErrInvalidFindingLineage
	}); err != nil || processed != 1 {
		t.Fatalf("invalid-finding-lineage delivery = (%d,%v)", processed, err)
	}
	if pendingCount(t, client, DefaultStream, DefaultGroup) != 1 || client.XLen(ctx, DefaultQuarantineStream).Val() != 0 {
		t.Fatal("invalid finding lineage was ACKed or quarantined instead of retained")
	}

	consumer.minIdle = 0
	if reclaimed, err := consumer.reclaim(ctx, func(context.Context, Record) error { return nil }); err != nil || reclaimed != 1 {
		t.Fatalf("repaired-finding-lineage delivery = (%d,%v)", reclaimed, err)
	}
	if pendingCount(t, client, DefaultStream, DefaultGroup) != 0 || client.XLen(ctx, DefaultQuarantineStream).Val() != 0 {
		t.Fatal("repaired finding lineage did not ACK normally")
	}
}

func TestUnknownAgentQuarantineDoesNotStealNewOwner(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	first := NewConsumer(client, ConsumerConfig{Consumer: "unknown-owner-first", Block: 20 * time.Millisecond}, nil)
	second := NewConsumer(client, ConsumerConfig{Consumer: "unknown-owner-second", Block: 20 * time.Millisecond}, nil)
	if err := first.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	values := streamValues(t, sampleEvent(1))
	values["ts"] = time.Now().Add(-DefaultUnknownAgentGrace - time.Minute).UTC().Format(time.RFC3339Nano)
	resignStreamValues(t, values)
	if err := client.XAdd(ctx, &redis.XAddArgs{Stream: DefaultStream, Values: values}).Err(); err != nil {
		t.Fatalf("XAdd: %v", err)
	}
	messages, err := first.readMessages(ctx)
	if err != nil || len(messages) != 1 {
		t.Fatalf("read = (%v,%v)", messages, err)
	}
	id := messages[0].ID
	claimed, err := client.XClaimJustID(ctx, &redis.XClaimArgs{
		Stream: first.stream, Group: first.group, Consumer: second.name, Messages: []string{id},
	}).Result()
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ownership transfer = (%v,%v)", claimed, err)
	}
	first.handleUnknownAgent(ctx, id, Record{ID: id, AgentID: testAgentID, Event: sampleEvent(1), IngestedAt: time.Now().Add(-time.Hour)})
	pending := pendingEntries(t, client, first.stream, first.group, id)
	if len(pending) != 1 || pending[0].Consumer != second.name || client.XLen(ctx, DefaultQuarantineStream).Val() != 0 {
		t.Fatalf("stale owner changed quarantine state: %+v", pending)
	}
}

func TestUnknownAgentQuarantineXAddFailureKeepsPending(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	consumer := NewConsumer(client, ConsumerConfig{Consumer: "unknown-xadd-failure", Block: 20 * time.Millisecond}, nil)
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	values := streamValues(t, sampleEvent(1))
	if err := client.XAdd(ctx, &redis.XAddArgs{Stream: DefaultStream, Values: values}).Err(); err != nil {
		t.Fatalf("XAdd: %v", err)
	}
	messages, err := consumer.readMessages(ctx)
	if err != nil || len(messages) != 1 {
		t.Fatalf("read = (%v,%v)", messages, err)
	}
	id := messages[0].ID
	if _, err := client.XClaimJustID(ctx, &redis.XClaimArgs{
		Stream: consumer.stream, Group: consumer.group, Consumer: consumer.name, Messages: []string{id},
	}).Result(); err != nil {
		t.Fatalf("same-owner claim: %v", err)
	}
	if err := client.Set(ctx, consumer.quarantine, "wrong-type-secret", 0).Err(); err != nil {
		t.Fatalf("set wrong type: %v", err)
	}
	if _, _, err := callQuarantineUnknown(ctx, client, consumer.stream, consumer.quarantine,
		consumer.group, consumer.name, id, consumer.unknownTries); !errors.Is(err, errRedisOperation) {
		t.Fatalf("quarantine wrong-type error = %v", err)
	}
	if pendingCount(t, client, consumer.stream, consumer.group) != 1 {
		t.Fatal("XADD failure ACKed the source PEL")
	}
}

func TestOrdinaryHandlerFailureNeverUsesUnknownAgentQuarantine(t *testing.T) {
	var evalCalls int
	fake := &boundaryRedis{eval: func(context.Context, string, []string, ...any) *redis.Cmd {
		evalCalls++
		return redis.NewCmdResult(nil, errors.New("unexpected eval"))
	}}
	consumer := NewConsumer(fake, ConsumerConfig{Consumer: "ordinary-failure"}, nil)
	message := redis.XMessage{ID: "1-0", Values: streamValues(t, sampleEvent(1))}
	consumer.handleOne(context.Background(), message, func(context.Context, Record) error {
		return errors.New("ordinary-storage-failure")
	})
	if evalCalls != 0 {
		t.Fatalf("ordinary handler error invoked %d quarantine/ACK operations", evalCalls)
	}
}

type afterCommitRedis struct {
	*redis.Client
	err error
}

func (r *afterCommitRedis) Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	if script != quarantineUnknownScript {
		return r.Client.Eval(ctx, script, keys, args...)
	}
	if _, err := r.Client.Eval(ctx, script, keys, args...).Result(); err != nil {
		return redis.NewCmdResult(nil, err)
	}
	return redis.NewCmdResult(nil, r.err)
}

func TestQuarantineUnknownCommitUnknownDoesNotDuplicate(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	consumer := NewConsumer(client, ConsumerConfig{Consumer: "unknown-commit", Block: 20 * time.Millisecond}, nil)
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	values := streamValues(t, sampleEvent(1))
	if err := client.XAdd(ctx, &redis.XAddArgs{Stream: DefaultStream, Values: values}).Err(); err != nil {
		t.Fatalf("XAdd: %v", err)
	}
	messages, err := consumer.readMessages(ctx)
	if err != nil || len(messages) != 1 {
		t.Fatalf("read = (%v,%v)", messages, err)
	}
	id := messages[0].ID
	// 令 delivery count 达到隔离下限，但保持当前 owner。
	if _, err := client.XClaimJustID(ctx, &redis.XClaimArgs{
		Stream: consumer.stream, Group: consumer.group, Consumer: consumer.name, Messages: []string{id},
	}).Result(); err != nil {
		t.Fatalf("same-owner claim: %v", err)
	}
	wrapped := &afterCommitRedis{Client: client, err: errors.New("response-lost-secret")}
	if outcome, _, err := callQuarantineUnknown(ctx, wrapped, consumer.stream, consumer.quarantine,
		consumer.group, consumer.name, id, consumer.unknownTries); outcome != quarantineOwnerLost || err == nil {
		t.Fatalf("commit-unknown result = (%v,%v)", outcome, err)
	}
	if pendingCount(t, client, consumer.stream, consumer.group) != 0 || client.XLen(ctx, consumer.quarantine).Val() != 1 {
		t.Fatal("committed quarantine was not preserved")
	}
	if outcome, _, err := callQuarantineUnknown(ctx, client, consumer.stream, consumer.quarantine,
		consumer.group, consumer.name, id, consumer.unknownTries); outcome != quarantineOwnerLost || err != nil {
		t.Fatalf("retry after commit = (%v,%v)", outcome, err)
	}
	if client.XLen(ctx, consumer.quarantine).Val() != 1 {
		t.Fatal("commit-unknown retry duplicated quarantine record")
	}
}

func TestQuarantineUnknownRejectsUntrustedResultsAndFailures(t *testing.T) {
	const secret = "quarantine-secret-sentinel"
	results := []any{
		[]any{int64(0), "extra"},
		[]any{int64(1)},
		[]any{int64(1), int64(2)},
		[]any{int64(2), "0-0", int64(2)},
		[]any{int64(2), "1-0", int64(1)},
		[]any{int64(-1)},
		[]any{"2", "1-0", int64(2)},
		int64(2),
	}
	for _, result := range results {
		fake := &boundaryRedis{eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult(result, nil)
		}}
		if _, _, err := callQuarantineUnknown(context.Background(), fake, DefaultStream, DefaultQuarantineStream,
			DefaultGroup, "worker", "1-0", 2); !errors.Is(err, errInvalidRedisResult) {
			t.Fatalf("result %#v error = %v", result, err)
		}
	}
	for _, eval := range []func(context.Context, string, []string, ...any) *redis.Cmd{
		func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult(nil, errors.New(secret))
		},
		func(context.Context, string, []string, ...any) *redis.Cmd { panic(secret) },
	} {
		fake := &boundaryRedis{eval: eval}
		_, _, err := callQuarantineUnknown(context.Background(), fake, DefaultStream, DefaultQuarantineStream,
			DefaultGroup, "worker", "1-0", 2)
		if !errors.Is(err, errRedisOperation) || strings.Contains(err.Error(), secret) {
			t.Fatalf("unsafe quarantine failure: %v", err)
		}
	}
}

func TestUnknownAgentQuarantineFailureDoesNotAckOrLeak(t *testing.T) {
	const secret = "unknown-quarantine-log-secret"
	var logs bytes.Buffer
	fake := &boundaryRedis{eval: func(_ context.Context, script string, _ []string, _ ...any) *redis.Cmd {
		if script == quarantineUnknownScript {
			return redis.NewCmdResult(nil, errors.New(secret))
		}
		return redis.NewCmdResult(int64(1), nil)
	}}
	consumer := NewConsumer(fake, ConsumerConfig{Consumer: "unknown-failure"}, slog.New(slog.NewTextHandler(&logs, nil)))
	consumer.handleUnknownAgent(context.Background(), "1-0", Record{
		ID: "1-0", AgentID: testAgentID, Event: sampleEvent(1), IngestedAt: time.Now().Add(-time.Hour),
	})
	if output := logs.String(); !strings.Contains(output, "quarantine failed") || strings.Contains(output, secret) {
		t.Fatalf("unsafe quarantine log: %q", output)
	}
}
