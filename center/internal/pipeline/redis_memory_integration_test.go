//go:build redismemory

package pipeline

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/model"
)

// TestRedisMemoryBudgetFailsClosed 只允许指向一次性 Redis 7：先写入受保护事实，
// 再把数据集推至 noeviction 上限，证明后续原子接收失败且既有事实不被驱逐。
func TestRedisMemoryBudgetFailsClosed(t *testing.T) {
	if os.Getenv("SENTINEL_REDIS_MEMORY_TEST") != "1" {
		t.Skip("redis memory integration gate is disabled")
	}
	adminURL := os.Getenv("REDIS_MEMORY_ADMIN_TEST_URL")
	ingestURL := os.Getenv("REDIS_MEMORY_INGEST_TEST_URL")
	if adminURL == "" || ingestURL == "" {
		t.Fatal("redis memory integration environment is incomplete")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	options, err := redis.ParseURL(adminURL)
	if err != nil {
		t.Fatal("admin Redis URL is invalid")
	}
	admin := redis.NewClient(options)
	defer func() { _ = admin.Close() }()
	if err := admin.Ping(ctx).Err(); err != nil {
		t.Fatal("admin Redis connection failed")
	}
	if err := admin.FlushDB(ctx).Err(); err != nil {
		t.Fatal("disposable Redis cleanup failed")
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_ = admin.FlushDB(cleanupCtx).Err()
	}()

	maxmemoryResult, err := admin.ConfigGet(ctx, "maxmemory").Result()
	if err != nil {
		t.Fatal("maxmemory query failed")
	}
	maxmemoryText, ok := maxmemoryResult["maxmemory"]
	if !ok {
		t.Fatal("maxmemory result is incomplete")
	}
	maxmemory, err := strconv.ParseInt(maxmemoryText, 10, 64)
	if err != nil || maxmemory < 268435456 || maxmemory > 536870912 {
		t.Fatal("maxmemory is outside the production boundary")
	}
	policyResult, err := admin.ConfigGet(ctx, "maxmemory-policy").Result()
	if err != nil || policyResult["maxmemory-policy"] != "noeviction" {
		t.Fatal("Redis eviction policy is not fail-closed")
	}

	producer, err := NewProducerFromURL(ctx, ingestURL, DefaultStream, processEnvelopeAuth,
		RedisDialConfig{AllowPlaintext: true})
	if err != nil {
		t.Fatal("ingest Redis connection failed")
	}
	defer func() { _ = producer.Close() }()
	if high, accepted, callErr := producer.AcceptBatch(ctx, testAgentID,
		[]model.Event{sampleEvent(1)}); callErr != nil || high != 1 || accepted != 1 {
		t.Fatal("initial atomic fact was not accepted")
	}
	replayAuth, previousReplayAuth := replayTestAuth(t)
	replayQuarantineID := seedReplayQuarantine(t, admin, previousReplayAuth, nil)
	replayer, err := NewQuarantineReplayer(admin, QuarantineReplayConfig{EnvelopeAuth: replayAuth})
	if err != nil {
		t.Fatal("quarantine replayer setup failed")
	}
	if _, err := admin.XAdd(ctx, &redis.XAddArgs{Stream: DefaultQuarantineStream,
		Values: map[string]any{"reason": "memory-budget-sentinel"}}).Result(); err != nil {
		t.Fatal("quarantine sentinel setup failed")
	}
	const pressureGroup = "memory-budget-group"
	const pressureConsumer = "memory-budget-consumer"
	if err := admin.XGroupCreate(ctx, DefaultStream, pressureGroup, "0").Err(); err != nil {
		t.Fatal("pressure group setup failed")
	}
	streams, err := admin.XReadGroup(ctx, &redis.XReadGroupArgs{Group: pressureGroup,
		Consumer: pressureConsumer, Streams: []string{DefaultStream, ">"}, Count: 1}).Result()
	if err != nil || len(streams) != 1 || len(streams[0].Messages) != 1 {
		t.Fatal("pressure pending setup failed")
	}
	pendingID := streams[0].Messages[0].ID
	redelivered, err := admin.XReadGroup(ctx, &redis.XReadGroupArgs{Group: pressureGroup,
		Consumer: pressureConsumer, Streams: []string{DefaultStream, "0"}, Count: 1}).Result()
	if err != nil || len(redelivered) != 1 || len(redelivered[0].Messages) != 1 ||
		redelivered[0].Messages[0].ID != pendingID {
		t.Fatal("pressure redelivery setup failed")
	}

	// 大块 OOM 只表示放不下该尺寸；逐级缩小到空值键的固定开销，才能证明
	// 数据集确实贴近边界，避免把仍可容纳小事件误判为 fail-open。
	fillerKeys := make([]string, 0, int(maxmemory/(4<<20))+64)
	index := 0
	for _, fillerBytes := range []int{4 << 20, 512 << 10, 64 << 10, 8 << 10, 1 << 10, 128, 0} {
		filler := strings.Repeat("x", fillerBytes)
		oom := false
		for attempt := 0; attempt < 1024; attempt++ {
			key := "sentineledr:memory-gate:" + strconv.Itoa(index)
			err := admin.Set(ctx, key, filler, 0).Err()
			if err != nil {
				if !strings.HasPrefix(err.Error(), "OOM") {
					t.Fatal("Redis write failed outside the expected memory category")
				}
				oom = true
				break
			}
			fillerKeys = append(fillerKeys, key)
			index++
		}
		if !oom {
			t.Fatal("Redis did not reject writes at the configured dataset limit")
		}
	}
	// Redis 在 EVAL 入口检查 maxmemory，脚本内写命令并不提供事务回滚。一次已开始的
	// 管理脚本可让 used_memory 短暂越线；容器硬限正是这一完成不明窗口的第二道边界。
	overflowKey := "sentineledr:memory-gate:lua-overflow"
	if err := admin.Eval(ctx, "return redis.call('SET', KEYS[1], ARGV[1])",
		[]string{overflowKey}, strings.Repeat("y", 1<<20)).Err(); err != nil {
		if !strings.HasPrefix(err.Error(), "OOM") {
			t.Fatal("controlled Lua overage failed outside the expected memory category")
		}
	} else {
		fillerKeys = append(fillerKeys, overflowKey)
	}

	if _, _, err := producer.AcceptBatch(ctx, testAgentID,
		[]model.Event{sampleEvent(2)}); !errors.Is(err, errRedisOperation) {
		t.Fatal("atomic ingest did not fail closed under memory pressure")
	}
	if _, err := replayer.Replay(ctx, replayQuarantineID, testAgentID); !errors.Is(err, errRedisOperation) {
		t.Fatal("quarantine replay did not fail closed under memory pressure")
	}
	if markerErr := admin.Get(ctx, replayMarkerKey(DefaultStream, DefaultQuarantineStream,
		replayQuarantineID)).Err(); !errors.Is(markerErr, redis.Nil) {
		t.Fatal("failed replay wrote a completion marker")
	}
	if evidence, err := admin.XRange(ctx, DefaultQuarantineStream,
		replayQuarantineID, replayQuarantineID).Result(); err != nil || len(evidence) != 1 {
		t.Fatal("failed replay removed its quarantine evidence")
	}
	if outcome, _, err := callQuarantineUnknown(ctx, admin, DefaultStream, DefaultQuarantineStream,
		pressureGroup, pressureConsumer, pendingID, 2); outcome != quarantineOwnerLost ||
		!errors.Is(err, errRedisOperation) {
		t.Fatalf("quarantine did not fail closed under memory pressure: outcome=%d redis_error=%t",
			outcome, errors.Is(err, errRedisOperation))
	}
	pending, err := admin.XPendingExt(ctx, &redis.XPendingExtArgs{Stream: DefaultStream,
		Group: pressureGroup, Start: "-", End: "+", Count: 2}).Result()
	if err != nil || len(pending) != 1 || pending[0].ID != pendingID || pending[0].Consumer != pressureConsumer {
		t.Fatal("failed quarantine orphaned the original pending fact")
	}
	if admin.XLen(ctx, DefaultStream).Val() != 1 ||
		admin.XLen(ctx, DefaultQuarantineStream).Val() != 2 ||
		admin.Get(ctx, ingestCursorKey(DefaultStream, testAgentID)).Val() != "1" {
		t.Fatal("memory pressure evicted or advanced an accepted fact")
	}
	// 永久退役工具的脚本只做严格 GET+DEL，并显式声明 allow-oom；它必须能在
	// noeviction 满载时回收 cursor，而 raw/quarantine/PEL 证据保持不变。
	retirer, err := NewCursorRetirer(admin, DefaultStream)
	if err != nil {
		t.Fatal("cursor retirer setup failed")
	}
	retired, err := retirer.Retire(ctx, testAgentID)
	if err != nil || !retired.Deleted || retired.LastSequence != 1 ||
		admin.XLen(ctx, DefaultStream).Val() != 1 ||
		admin.XLen(ctx, DefaultQuarantineStream).Val() != 2 {
		t.Fatal("cursor retirement did not free only its key under memory pressure")
	}

	for start := 0; start < len(fillerKeys); start += 64 {
		end := start + 64
		if end > len(fillerKeys) {
			end = len(fillerKeys)
		}
		if err := admin.Del(ctx, fillerKeys[start:end]...).Err(); err != nil {
			t.Fatal("capacity release failed")
		}
	}
	if high, accepted, err := producer.AcceptBatch(ctx, testAgentID,
		[]model.Event{sampleEvent(2)}); err != nil || high != 2 || accepted != 1 {
		t.Fatal("atomic ingest did not recover after capacity release")
	}
}
