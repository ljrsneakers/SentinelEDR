package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/model"
)

func addSignedStreamEntry(t *testing.T, client *redis.Client, id string, seq uint64) string {
	t.Helper()
	values := streamValues(t, sampleEvent(seq))
	added, err := client.XAdd(context.Background(), &redis.XAddArgs{
		Stream: DefaultStream,
		ID:     id,
		Values: values,
	}).Result()
	if err != nil || added != id {
		t.Fatalf("XAdd %s = (%s,%v)", id, added, err)
	}
	return id
}

func readGroupEntries(t *testing.T, client *redis.Client, group, consumer string, count int64) []redis.XMessage {
	t.Helper()
	streams, err := client.XReadGroup(context.Background(), &redis.XReadGroupArgs{
		Group: group, Consumer: consumer, Streams: []string{DefaultStream, ">"}, Count: count,
	}).Result()
	if err != nil || len(streams) != 1 {
		t.Fatalf("XReadGroup %s = (%v,%v)", group, streams, err)
	}
	return streams[0].Messages
}

func TestSafeTrimUsesOldestPELAcrossAllExistingGroups(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	for i := 1; i <= 6; i++ {
		addSignedStreamEntry(t, client, string(rune('0'+i))+"-0", uint64(i))
	}
	for _, group := range []string{"fast", "slow"} {
		if err := client.XGroupCreate(ctx, DefaultStream, group, "0-0").Err(); err != nil {
			t.Fatalf("XGroupCreate %s: %v", group, err)
		}
	}
	fast := readGroupEntries(t, client, "fast", "fast-1", 6)
	fastIDs := make([]string, len(fast))
	for i := range fast {
		fastIDs[i] = fast[i].ID
	}
	if acked := client.XAck(ctx, DefaultStream, "fast", fastIDs...).Val(); acked != 6 {
		t.Fatalf("fast ACK = %d", acked)
	}
	slow := readGroupEntries(t, client, "slow", "slow-1", 4)
	if acked := client.XAck(ctx, DefaultStream, "slow", slow[0].ID, slow[2].ID, slow[3].ID).Val(); acked != 3 {
		t.Fatalf("slow ACK = %d", acked)
	}

	outcome, err := callSafeTrim(ctx, client, DefaultStream, time.Hour, DefaultTrimInterval, 4096)
	if err != nil {
		t.Fatalf("callSafeTrim: %v", err)
	}
	if !outcome.Ran || outcome.Boundary != slow[1].ID || outcome.Groups != 2 {
		t.Fatalf("outcome = %+v, want oldest PEL %s", outcome, slow[1].ID)
	}
	if got := client.XRange(ctx, DefaultStream, slow[1].ID, slow[1].ID).Val(); len(got) != 1 {
		t.Fatal("trim removed the oldest pending payload")
	}
	for _, id := range []string{"5-0", "6-0"} {
		if got := client.XRange(ctx, DefaultStream, id, id).Val(); len(got) != 1 {
			t.Fatalf("trim removed unread entry %s", id)
		}
	}
	if got := client.XRange(ctx, DefaultStream, "1-0", "1-0").Val(); len(got) != 0 {
		t.Fatal("fully acknowledged entry below every group watermark was retained")
	}
}

func TestSafeTrimIsPinnedByFreshGroupAndRetentionFloor(t *testing.T) {
	t.Run("fresh group", func(t *testing.T) {
		_, client := newTestRedis(t)
		ctx := context.Background()
		addSignedStreamEntry(t, client, "1-0", 1)
		if err := client.XGroupCreate(ctx, DefaultStream, "fresh", "0-0").Err(); err != nil {
			t.Fatalf("XGroupCreate: %v", err)
		}
		outcome, err := callSafeTrim(ctx, client, DefaultStream, time.Hour, DefaultTrimInterval, 16)
		if err != nil || outcome.Ran || outcome.Groups != 1 || client.XLen(ctx, DefaultStream).Val() != 1 {
			t.Fatalf("fresh group trim = (%+v,%v)", outcome, err)
		}
	})

	t.Run("recent acknowledged history", func(t *testing.T) {
		_, client := newTestRedis(t)
		ctx := context.Background()
		if err := NewProducer(client, "").Ingest(ctx, testAgentID, []model.Event{sampleEvent(1), sampleEvent(2)}); err != nil {
			t.Fatalf("Ingest: %v", err)
		}
		if err := client.XGroupCreate(ctx, DefaultStream, "retention", "0-0").Err(); err != nil {
			t.Fatalf("XGroupCreate: %v", err)
		}
		messages := readGroupEntries(t, client, "retention", "retention-1", 2)
		ids := []string{messages[0].ID, messages[1].ID}
		if acked := client.XAck(ctx, DefaultStream, "retention", ids...).Val(); acked != 2 {
			t.Fatalf("ACK = %d", acked)
		}
		outcome, err := callSafeTrim(ctx, client, DefaultStream, DefaultStreamRetention, DefaultTrimInterval, 16)
		if err != nil || !outcome.Ran || outcome.Deleted != 0 || client.XLen(ctx, DefaultStream).Val() != 2 {
			t.Fatalf("retention trim = (%+v,%v)", outcome, err)
		}
	})
}

func TestSafeTrimNoGroupsAndTooManyGroupsPreserveStream(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	addSignedStreamEntry(t, client, "1-0", 1)
	if outcome, err := callSafeTrim(ctx, client, DefaultStream, time.Hour, DefaultTrimInterval, 16); err != nil || outcome.Ran || outcome.Groups != 0 {
		t.Fatalf("no-group trim = (%+v,%v)", outcome, err)
	}
	if err := client.Del(ctx, retentionLeaseKey(DefaultStream)).Err(); err != nil {
		t.Fatalf("clear test lease: %v", err)
	}
	for i := int64(0); i <= maxRetentionGroups; i++ {
		group := "group-" + strconv.FormatInt(i, 10)
		if err := client.XGroupCreate(ctx, DefaultStream, group, "0-0").Err(); err != nil {
			t.Fatalf("XGroupCreate %d: %v", i, err)
		}
	}
	if _, err := callSafeTrim(ctx, client, DefaultStream, time.Hour, DefaultTrimInterval, 16); !errors.Is(err, errInvalidRedisResult) {
		t.Fatalf("too-many-groups error = %v", err)
	}
	if client.XLen(ctx, DefaultStream).Val() != 1 {
		t.Fatal("invalid group metadata trimmed the stream")
	}
}

func TestSafeTrimGlobalThrottleAndMalformedLeasePreserveStream(t *testing.T) {
	t.Run("global throttle", func(t *testing.T) {
		_, client := newTestRedis(t)
		ctx := context.Background()
		addSignedStreamEntry(t, client, "1-0", 1)
		first, err := callSafeTrim(ctx, client, DefaultStream, time.Hour, DefaultTrimInterval, 16)
		if err != nil || first.Throttled {
			t.Fatalf("first trim = (%+v,%v)", first, err)
		}
		second, err := callSafeTrim(ctx, client, DefaultStream, time.Hour, DefaultTrimInterval, 16)
		if err != nil || !second.Throttled || second.Ran {
			t.Fatalf("second trim = (%+v,%v), want throttled", second, err)
		}
		if client.XLen(ctx, DefaultStream).Val() != 1 {
			t.Fatal("throttled maintenance changed the stream")
		}
	})

	t.Run("lease without TTL", func(t *testing.T) {
		_, client := newTestRedis(t)
		ctx := context.Background()
		addSignedStreamEntry(t, client, "1-0", 1)
		if err := client.Set(ctx, retentionLeaseKey(DefaultStream), "unexpected", 0).Err(); err != nil {
			t.Fatalf("Set lease: %v", err)
		}
		if _, err := callSafeTrim(ctx, client, DefaultStream, time.Hour, DefaultTrimInterval, 16); !errors.Is(err, errInvalidRedisResult) {
			t.Fatalf("malformed lease error = %v", err)
		}
		if client.XLen(ctx, DefaultStream).Val() != 1 {
			t.Fatal("malformed lease changed the stream")
		}
	})
}

func TestSafeTrimRejectsUntrustedRedisResultsAndPanic(t *testing.T) {
	const secret = "retention-redis-secret-sentinel"
	tests := []struct {
		name string
		eval func(context.Context, string, []string, ...any) *redis.Cmd
	}{
		{name: "error", eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult(nil, errTest(secret))
		}},
		{name: "panic", eval: func(context.Context, string, []string, ...any) *redis.Cmd { panic(secret) }},
		{name: "wrong type", eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult("unsafe", nil)
		}},
		{name: "extra result", eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult([]any{int64(0), int64(1), secret}, nil)
		}},
		{name: "oversized delete", eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult([]any{int64(1), "1-0", int64(17), int64(1)}, nil)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := callSafeTrim(context.Background(), &boundaryRedis{eval: test.eval}, DefaultStream, time.Hour, DefaultTrimInterval, 16)
			if err == nil || strings.Contains(err.Error(), secret) {
				t.Fatalf("unsafe trim result: %v", err)
			}
		})
	}
}

func TestRetentionLoopFailureIsSyntheticAndStops(t *testing.T) {
	const secret = "retention-loop-secret-sentinel"
	var calls atomic.Int64
	fake := &boundaryRedis{eval: func(context.Context, string, []string, ...any) *redis.Cmd {
		calls.Add(1)
		return redis.NewCmdResult(nil, errTest(secret))
	}}
	messages := make(chan string, 1)
	consumer := NewConsumer(fake, ConsumerConfig{Consumer: "retention-loop"}, slog.New(&cleanupMessageHandler{messages: messages}))
	consumer.trimEvery = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		consumer.runRetention(ctx)
		close(done)
	}()
	var output string
	select {
	case output = <-messages:
	case <-time.After(time.Second):
		t.Fatal("retention loop did not log its failed attempt")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("retention loop did not stop")
	}
	if calls.Load() == 0 {
		t.Fatal("retention loop logged without calling Redis")
	}
	if !strings.Contains(output, "entries preserved") || strings.Contains(output, secret) {
		t.Fatalf("unsafe retention log: %q", output)
	}
}

func TestSafeTrimRedis7Integration(t *testing.T) {
	if os.Getenv("SENTINEL_REDIS7_TEST") != "1" {
		t.Skip("set SENTINEL_REDIS7_TEST=1 with REDIS_TEST_URL for the disposable Redis 7 gate")
	}
	options, err := redis.ParseURL(os.Getenv("REDIS_TEST_URL"))
	if err != nil {
		t.Fatalf("ParseURL: %v", err)
	}
	client := redis.NewClient(options)
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()
	if err := client.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("FlushDB: %v", err)
	}
	for i := 1; i <= 250; i++ {
		id := strconv.Itoa(i) + "-0"
		if _, err := client.XAdd(ctx, &redis.XAddArgs{Stream: DefaultStream, ID: id, Values: map[string]any{"v": i}}).Result(); err != nil {
			t.Fatalf("XAdd %s: %v", id, err)
		}
	}
	for _, group := range []string{"redis7-fast", "redis7-slow"} {
		if err := client.XGroupCreate(ctx, DefaultStream, group, "0-0").Err(); err != nil {
			t.Fatalf("XGroupCreate %s: %v", group, err)
		}
	}
	fast := readGroupEntries(t, client, "redis7-fast", "fast", 250)
	fastIDs := make([]string, len(fast))
	for i := range fast {
		fastIDs[i] = fast[i].ID
	}
	if acked := client.XAck(ctx, DefaultStream, "redis7-fast", fastIDs...).Val(); acked != 250 {
		t.Fatalf("fast ACK = %d", acked)
	}
	slow := readGroupEntries(t, client, "redis7-slow", "slow", 200)
	slowACKs := make([]string, 0, len(slow)-1)
	for i := range slow {
		if slow[i].ID != "150-0" {
			slowACKs = append(slowACKs, slow[i].ID)
		}
	}
	if acked := client.XAck(ctx, DefaultStream, "redis7-slow", slowACKs...).Val(); acked != 199 {
		t.Fatalf("slow ACK = %d", acked)
	}
	outcome, err := callSafeTrim(ctx, client, DefaultStream, time.Hour, DefaultTrimInterval, 4096)
	if err != nil || !outcome.Ran || outcome.Boundary != "150-0" || outcome.Deleted < 1 {
		t.Fatalf("Redis 7 trim = (%+v,%v)", outcome, err)
	}
	for _, id := range []string{"150-0", "201-0", "250-0"} {
		if entries := client.XRange(ctx, DefaultStream, id, id).Val(); len(entries) != 1 {
			t.Fatalf("Redis 7 trim removed protected ID %s", id)
		}
	}
	if entries := client.XRange(ctx, DefaultStream, "1-0", "1-0").Val(); len(entries) != 0 {
		t.Fatal("Redis 7 approximate trim made no bounded progress")
	}
}
