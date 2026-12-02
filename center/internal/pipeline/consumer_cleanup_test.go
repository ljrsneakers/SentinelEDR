package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

type cleanupMessageHandler struct {
	messages chan string
}

func (h *cleanupMessageHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *cleanupMessageHandler) Handle(_ context.Context, record slog.Record) error {
	select {
	case h.messages <- record.Message:
	default:
	}
	return nil
}
func (h *cleanupMessageHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *cleanupMessageHandler) WithGroup(string) slog.Handler      { return h }

func consumerNames(t *testing.T, client *redis.Client, group string) map[string]int64 {
	t.Helper()
	info, err := client.XInfoConsumers(context.Background(), DefaultStream, group).Result()
	if err != nil {
		t.Fatalf("XInfoConsumers: %v", err)
	}
	names := make(map[string]int64, len(info))
	for _, consumer := range info {
		names[consumer.Name] = consumer.Pending
	}
	return names
}

// miniredis 的 XINFO CONSUMERS 只部分实现，XREADGROUP 不更新时间字段；
// 对不存在 ID 的 XCLAIM 会按 Redis 语义记录一次 attempted interaction，供 idle 测试使用。
func touchConsumerForMiniRedis(t *testing.T, client *redis.Client, group, consumer string) {
	t.Helper()
	if err := client.XClaim(context.Background(), &redis.XClaimArgs{
		Stream: DefaultStream, Group: group, Consumer: consumer, MinIdle: 0, Messages: []string{"999999-0"},
	}).Err(); err != nil {
		t.Fatalf("touch consumer %s: %v", consumer, err)
	}
}

func TestCleanupStaleConsumersOnlyDeletesZeroPELGhosts(t *testing.T) {
	mr, client := newTestRedis(t)
	ctx := context.Background()
	start := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	mr.SetTime(start)
	for i := uint64(1); i <= 5; i++ {
		addSignedStreamEntry(t, client, string(rune('0'+i))+"-0", i)
	}
	const group = "cleanup"
	if err := client.XGroupCreate(ctx, DefaultStream, group, "0-0").Err(); err != nil {
		t.Fatalf("XGroupCreate: %v", err)
	}
	staleEmpty := readGroupEntries(t, client, group, "stale-empty", 1)
	if client.XAck(ctx, DefaultStream, group, staleEmpty[0].ID).Val() != 1 {
		t.Fatal("failed to ACK stale-empty entry")
	}
	staleEmpty2 := readGroupEntries(t, client, group, "stale-empty-2", 1)
	if client.XAck(ctx, DefaultStream, group, staleEmpty2[0].ID).Val() != 1 {
		t.Fatal("failed to ACK second stale-empty entry")
	}
	stalePending := readGroupEntries(t, client, group, "stale-pending", 1)
	touchConsumerForMiniRedis(t, client, group, "stale-empty")
	touchConsumerForMiniRedis(t, client, group, "stale-empty-2")
	touchConsumerForMiniRedis(t, client, group, "stale-pending")
	mr.SetTime(start.Add(6 * time.Minute))
	current := readGroupEntries(t, client, group, "current", 1)
	active := readGroupEntries(t, client, group, "active", 1)
	touchConsumerForMiniRedis(t, client, group, "current")
	touchConsumerForMiniRedis(t, client, group, "active")
	if client.XAck(ctx, DefaultStream, group, current[0].ID, active[0].ID).Val() != 2 {
		t.Fatal("failed to ACK active entries")
	}

	before, beforeErr := client.XInfoConsumers(ctx, DefaultStream, group).Result()
	outcome, err := callCleanupStaleConsumers(ctx, client, DefaultStream, group, "current",
		5*time.Minute, time.Minute, 1)
	if err != nil || !outcome.Ran || outcome.Deleted != 1 || outcome.Scanned != 5 {
		t.Fatalf("cleanup = (%+v,%v), metadata=(%+v,%v)", outcome, err, before, beforeErr)
	}
	names := consumerNames(t, client, group)
	remainingEmpty := 0
	for _, name := range []string{"stale-empty", "stale-empty-2"} {
		if _, exists := names[name]; exists {
			remainingEmpty++
		}
	}
	if remainingEmpty != 1 {
		t.Fatalf("cleanup batch did not delete exactly one stale empty consumer: %+v", names)
	}
	for _, name := range []string{"stale-pending", "current", "active"} {
		if _, exists := names[name]; !exists {
			t.Fatalf("protected consumer %q was deleted", name)
		}
	}
	if names["stale-pending"] != 1 {
		t.Fatalf("stale pending count = %d", names["stale-pending"])
	}
	pending := client.XPendingExt(ctx, &redis.XPendingExtArgs{
		Stream: DefaultStream, Group: group, Start: "-", End: "+", Count: 1,
	}).Val()
	if len(pending) != 1 || pending[0].ID != stalePending[0].ID || pending[0].Consumer != "stale-pending" {
		t.Fatalf("pending entry was orphaned: %+v", pending)
	}
}

func TestCleanupClaimedAndAcknowledgedGhostAndGlobalThrottle(t *testing.T) {
	mr, client := newTestRedis(t)
	ctx := context.Background()
	start := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	mr.SetTime(start)
	addSignedStreamEntry(t, client, "1-0", 1)
	const group = "claim-cleanup"
	if err := client.XGroupCreate(ctx, DefaultStream, group, "0-0").Err(); err != nil {
		t.Fatalf("XGroupCreate: %v", err)
	}
	readGroupEntries(t, client, group, "old", 1)
	touchConsumerForMiniRedis(t, client, group, "old")
	mr.SetTime(start.Add(6 * time.Minute))
	claimed, _, err := client.XAutoClaim(ctx, &redis.XAutoClaimArgs{
		Stream: DefaultStream, Group: group, Consumer: "current", MinIdle: 0, Start: "0-0", Count: 1,
	}).Result()
	if err != nil || len(claimed) != 1 {
		t.Fatalf("XAutoClaim = (%v,%v)", claimed, err)
	}
	touchConsumerForMiniRedis(t, client, group, "current")
	if client.XAck(ctx, DefaultStream, group, claimed[0].ID).Val() != 1 {
		t.Fatal("failed to ACK claimed entry")
	}
	outcome, err := callCleanupStaleConsumers(ctx, client, DefaultStream, group, "current",
		5*time.Minute, time.Minute, 64)
	if err != nil || outcome.Deleted != 1 {
		t.Fatalf("cleanup claimed ghost = (%+v,%v)", outcome, err)
	}
	if _, exists := consumerNames(t, client, group)["old"]; exists {
		t.Fatal("old zero-PEL owner was retained after claim and ACK")
	}
	second, err := callCleanupStaleConsumers(ctx, client, DefaultStream, group, "current",
		5*time.Minute, time.Minute, 64)
	if err != nil || !second.Throttled || second.Ran {
		t.Fatalf("second cleanup = (%+v,%v), want throttled", second, err)
	}
}

func TestCleanupCurrentConsumerRequiresZeroPEL(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	addSignedStreamEntry(t, client, "1-0", 1)
	const group = "self-cleanup"
	if err := client.XGroupCreate(ctx, DefaultStream, group, "0-0").Err(); err != nil {
		t.Fatalf("XGroupCreate: %v", err)
	}
	messages := readGroupEntries(t, client, group, "self", 1)
	removed, err := callCleanupCurrentConsumer(ctx, client, DefaultStream, group, "self")
	if err != nil || removed {
		t.Fatalf("pending self cleanup = (%v,%v)", removed, err)
	}
	if consumerNames(t, client, group)["self"] != 1 {
		t.Fatal("pending current consumer was deleted")
	}
	if client.XAck(ctx, DefaultStream, group, messages[0].ID).Val() != 1 {
		t.Fatal("failed to ACK self entry")
	}
	removed, err = callCleanupCurrentConsumer(ctx, client, DefaultStream, group, "self")
	if err != nil || !removed {
		t.Fatalf("empty self cleanup = (%v,%v)", removed, err)
	}
	if _, exists := consumerNames(t, client, group)["self"]; exists {
		t.Fatal("zero-PEL current consumer metadata was retained")
	}
}

func TestConsumerRunCleanupCurrentRespectsPEL(t *testing.T) {
	for _, test := range []struct {
		name        string
		handlerErr  error
		wantPending int64
		wantExists  bool
	}{
		{name: "successful handler removes self", wantPending: 0, wantExists: false},
		{name: "failed handler preserves self", handlerErr: errors.New("fixed test failure"), wantPending: 1, wantExists: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, client := newTestRedis(t)
			addSignedStreamEntry(t, client, "1-0", 1)
			group := "run-cleanup-" + strings.ReplaceAll(test.name, " ", "-")
			consumer := NewConsumer(client, ConsumerConfig{
				Consumer: "self", Group: group, Block: 10 * time.Millisecond, Concurrency: 1,
			}, nil)
			ctx, cancel := context.WithCancel(context.Background())
			handled := make(chan struct{}, 1)
			done := make(chan error, 1)
			go func() {
				done <- consumer.Run(ctx, func(context.Context, Record) error {
					handled <- struct{}{}
					return test.handlerErr
				})
			}()
			select {
			case <-handled:
			case <-time.After(time.Second):
				t.Fatal("handler did not run")
			}
			deadline := time.Now().Add(time.Second)
			for {
				pending := client.XPending(context.Background(), DefaultStream, group).Val().Count
				if pending == test.wantPending {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("pending did not reach %d", test.wantPending)
				}
				time.Sleep(time.Millisecond)
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("Run error = %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("Run did not stop")
			}
			_, exists := consumerNames(t, client, group)["self"]
			if exists != test.wantExists {
				t.Fatalf("current consumer exists = %v, want %v", exists, test.wantExists)
			}
		})
	}
}

func TestConsumerCleanupDoesNotRecreateDestroyedGroup(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	addSignedStreamEntry(t, client, "1-0", 1)
	const group = "destroyed"
	if err := client.XGroupCreate(ctx, DefaultStream, group, "0-0").Err(); err != nil {
		t.Fatalf("XGroupCreate: %v", err)
	}
	if client.XGroupDestroy(ctx, DefaultStream, group).Val() != 1 {
		t.Fatal("XGroupDestroy failed")
	}
	if _, err := callCleanupStaleConsumers(ctx, client, DefaultStream, group, "current",
		5*time.Minute, time.Minute, 64); !errors.Is(err, errRedisOperation) {
		t.Fatalf("destroyed group cleanup error = %v", err)
	}
	groups, err := client.XInfoGroups(ctx, DefaultStream).Result()
	if err != nil || len(groups) != 0 {
		t.Fatalf("cleanup recreated destroyed group: (%v,%v)", groups, err)
	}
}

func TestConsumerCleanupMalformedLeasePreservesMetadata(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	addSignedStreamEntry(t, client, "1-0", 1)
	const group = "malformed-lease"
	if err := client.XGroupCreate(ctx, DefaultStream, group, "0-0").Err(); err != nil {
		t.Fatalf("XGroupCreate: %v", err)
	}
	readGroupEntries(t, client, group, "ghost", 1)
	if err := client.Set(ctx, consumerCleanupLeaseKey(DefaultStream, group), "unexpected", 0).Err(); err != nil {
		t.Fatalf("Set lease: %v", err)
	}
	if _, err := callCleanupStaleConsumers(ctx, client, DefaultStream, group, "current",
		5*time.Minute, time.Minute, 64); !errors.Is(err, errInvalidRedisResult) {
		t.Fatalf("malformed lease cleanup error = %v", err)
	}
	if pending := consumerNames(t, client, group)["ghost"]; pending != 1 {
		t.Fatalf("malformed lease changed pending metadata: %d", pending)
	}
}

func TestConsumerCleanupRejectsUntrustedRedisResultsAndPanic(t *testing.T) {
	const secret = "consumer-cleanup-secret-sentinel"
	tests := []struct {
		name string
		eval func(context.Context, string, []string, ...any) *redis.Cmd
	}{
		{name: "error", eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult(nil, errTest(secret))
		}},
		{name: "panic", eval: func(context.Context, string, []string, ...any) *redis.Cmd { panic(secret) }},
		{name: "wrong type", eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult(secret, nil)
		}},
		{name: "extra result", eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult([]any{int64(2), secret}, nil)
		}},
		{name: "oversized delete", eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult([]any{int64(1), int64(65), int64(65)}, nil)
		}},
		{name: "deleted exceeds scanned", eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult([]any{int64(1), int64(2), int64(1)}, nil)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := callCleanupStaleConsumers(context.Background(), &boundaryRedis{eval: test.eval},
				DefaultStream, DefaultGroup, "current", 5*time.Minute, time.Minute, 64)
			if err == nil || strings.Contains(err.Error(), secret) {
				t.Fatalf("unsafe cleanup result: %v", err)
			}
		})
	}
	for _, result := range []any{secret, int64(-1), int64(2)} {
		fake := &boundaryRedis{eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult(result, nil)
		}}
		if _, err := callCleanupCurrentConsumer(context.Background(), fake, DefaultStream, DefaultGroup, "current"); err == nil {
			t.Fatalf("accepted unsafe self-cleanup result %#v", result)
		}
	}
	for _, eval := range []func(context.Context, string, []string, ...any) *redis.Cmd{
		func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult(nil, errTest(secret))
		},
		func(context.Context, string, []string, ...any) *redis.Cmd { panic(secret) },
	} {
		if _, err := callCleanupCurrentConsumer(context.Background(), &boundaryRedis{eval: eval},
			DefaultStream, DefaultGroup, "current"); err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("unsafe self-cleanup failure: %v", err)
		}
	}
}

func TestConsumerCleanupLoopFailureIsSyntheticAndStops(t *testing.T) {
	const secret = "consumer-cleanup-loop-secret-sentinel"
	fake := &boundaryRedis{eval: func(context.Context, string, []string, ...any) *redis.Cmd {
		return redis.NewCmdResult(nil, errTest(secret))
	}}
	messages := make(chan string, 1)
	consumer := NewConsumer(fake, ConsumerConfig{Consumer: "cleanup-loop"}, slog.New(&cleanupMessageHandler{messages: messages}))
	consumer.cleanupEvery = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		consumer.runConsumerCleanup(ctx)
		close(done)
	}()
	select {
	case message := <-messages:
		if !strings.Contains(message, "metadata preserved") || strings.Contains(message, secret) {
			t.Fatalf("unsafe cleanup log: %q", message)
		}
	case <-time.After(time.Second):
		t.Fatal("cleanup loop did not log its fixed failure")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cleanup loop did not stop")
	}
}

func TestConsumerCleanupBlockedReaderRedis7Integration(t *testing.T) {
	if os.Getenv("SENTINEL_REDIS7_TEST") != "1" {
		t.Skip("set SENTINEL_REDIS7_TEST=1 with REDIS_TEST_URL for the disposable Redis 7 gate")
	}
	options, err := redis.ParseURL(os.Getenv("REDIS_TEST_URL"))
	if err != nil {
		t.Fatalf("ParseURL: %v", err)
	}
	maintenance := redis.NewClient(options)
	reader := redis.NewClient(options)
	t.Cleanup(func() {
		_ = reader.Close()
		_ = maintenance.Close()
	})
	ctx := context.Background()
	if err := maintenance.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("FlushDB: %v", err)
	}
	if err := maintenance.XGroupCreateMkStream(ctx, DefaultStream, "blocked", "0-0").Err(); err != nil {
		t.Fatalf("XGroupCreateMkStream: %v", err)
	}
	type readResult struct {
		streams []redis.XStream
		err     error
	}
	resultCh := make(chan readResult, 1)
	go func() {
		streams, readErr := reader.XReadGroup(context.Background(), &redis.XReadGroupArgs{
			Group: "blocked", Consumer: "blocked-reader", Streams: []string{DefaultStream, ">"}, Count: 1, Block: 5 * time.Second,
		}).Result()
		resultCh <- readResult{streams: streams, err: readErr}
	}()
	deadline := time.Now().Add(time.Second)
	for {
		if _, exists := consumerNames(t, maintenance, "blocked")["blocked-reader"]; exists {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("blocked consumer was not registered")
		}
		time.Sleep(10 * time.Millisecond)
	}
	removed, err := callCleanupCurrentConsumer(ctx, maintenance, DefaultStream, "blocked", "blocked-reader")
	if err != nil || !removed {
		t.Fatalf("blocked consumer cleanup = (%v,%v)", removed, err)
	}
	if _, err := maintenance.XAdd(ctx, &redis.XAddArgs{Stream: DefaultStream, Values: map[string]any{"v": "safe"}}).Result(); err != nil {
		t.Fatalf("XAdd: %v", err)
	}
	select {
	case result := <-resultCh:
		if result.err != nil || len(result.streams) != 1 || len(result.streams[0].Messages) != 1 {
			t.Fatalf("blocked reader after cleanup = (%v,%v)", result.streams, result.err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("blocked reader did not resume after consumer cleanup")
	}
	if pending := consumerNames(t, maintenance, "blocked")["blocked-reader"]; pending != 1 {
		t.Fatalf("recreated blocked consumer pending = %d", pending)
	}
}
