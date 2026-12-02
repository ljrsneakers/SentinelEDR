//go:build redisacl

package pipeline

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/model"
)

// TestRedisACLProductionPipeline 只面向一次性 Redis 7：用真实 go-redis
// 握手、Producer、Consumer 和 Lua 维护脚本验证部署 ACL，没有环境变量时跳过。
func TestRedisACLProductionPipeline(t *testing.T) {
	ingestURL := os.Getenv("REDIS_ACL_INGEST_TEST_URL")
	workerURL := os.Getenv("REDIS_ACL_WORKER_TEST_URL")
	replayURL := os.Getenv("REDIS_ACL_REPLAY_TEST_URL")
	retireURL := os.Getenv("REDIS_ACL_RETIRE_TEST_URL")
	if ingestURL == "" || workerURL == "" || replayURL == "" || retireURL == "" {
		t.Skip("redis ACL integration environment is not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	auth := processEnvelopeAuth
	dialConfig := RedisDialConfig{AllowPlaintext: true}

	producer, err := NewProducerFromURL(ctx, ingestURL, DefaultStream, auth, dialConfig)
	if err != nil {
		t.Fatal("ingest ACL connection failed")
	}
	defer func() { _ = producer.Close() }()

	consumer, err := NewConsumerFromURL(ctx, workerURL, ConsumerConfig{
		Stream:                  DefaultStream,
		Group:                   DefaultGroup,
		Consumer:                "redis-acl-integration",
		MinIdle:                 time.Second,
		Concurrency:             1,
		EnvelopeAuth:            auth,
		UnknownAgentGrace:       5 * time.Minute,
		UnknownAgentDeliveries:  2,
		StreamRetention:         time.Hour,
		TrimInterval:            10 * time.Second,
		TrimBatch:               16,
		ConsumerCleanupIdle:     5 * time.Minute,
		ConsumerCleanupInterval: time.Minute,
		ConsumerCleanupBatch:    16,
	}, dialConfig, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal("worker ACL connection failed")
	}
	defer func() { _ = consumer.Close() }()

	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatal("worker ACL denied group creation")
	}
	if high, accepted, err := producer.AcceptBatch(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil || high != 1 || accepted != 1 {
		t.Fatal("ingest ACL denied atomic producer write")
	}
	if high, accepted, err := producer.AcceptBatch(ctx, testAgentID, []model.Event{sampleEvent(1)}); err != nil || high != 1 || accepted != 0 {
		t.Fatal("ingest ACL cursor did not suppress replay")
	}
	ingestClient, ok := producer.rdb.(*redis.Client)
	if !ok {
		t.Fatal("ingest client type changed")
	}
	cursorKey := ingestCursorKey(DefaultStream, testAgentID)
	if cursor, err := ingestClient.Get(ctx, cursorKey).Result(); err != nil || cursor != "1" {
		t.Fatal("ingest ACL denied its exact cursor namespace")
	}
	retirer, err := NewCursorRetirerFromURL(ctx, retireURL, DefaultStream, dialConfig)
	if err != nil {
		t.Fatal("retire ACL connection failed")
	}
	defer func() { _ = retirer.Close() }()
	retired, err := retirer.Retire(ctx, testAgentID)
	if err != nil || !retired.Deleted || retired.LastSequence != 1 {
		t.Fatal("retire ACL denied exact cursor deletion")
	}
	retired, err = retirer.Retire(ctx, testAgentID)
	if err != nil || retired.Deleted || retired.LastSequence != 0 {
		t.Fatal("retire ACL did not converge on absent cursor")
	}
	retireOptions, err := normalizeRedisOptions(retireURL, dialConfig)
	if err != nil {
		t.Fatal("retire ACL URL invalid")
	}
	retireClient := redis.NewClient(retireOptions)
	defer func() { _ = retireClient.Close() }()
	if err := retireClient.Get(ctx, "unrelated:key").Err(); err == nil || !isRedisPermissionError(err) {
		t.Fatal("retire ACL unexpectedly allowed unrelated reads")
	}
	if err := retireClient.XRange(ctx, DefaultStream, "-", "+").Err(); err == nil || !isRedisPermissionError(err) {
		t.Fatal("retire ACL unexpectedly allowed raw evidence reads")
	}
	handled := 0
	if processed, err := consumer.readAndHandle(ctx, func(context.Context, Record) error {
		handled++
		return nil
	}); err != nil || processed < 1 || handled < 1 {
		t.Fatal("worker ACL denied consume or owner-aware ACK")
	}

	secondProducer, err := NewProducerFromURL(ctx, ingestURL, DefaultStream, auth, dialConfig)
	if err != nil {
		t.Fatal("second ingest ACL connection failed")
	}
	defer func() { _ = secondProducer.Close() }()
	type atomicResult struct {
		high     uint64
		accepted int
		err      error
	}
	results := make(chan atomicResult, 2)
	var start sync.WaitGroup
	start.Add(1)
	for _, current := range []*Producer{producer, secondProducer} {
		go func(p *Producer) {
			start.Wait()
			high, accepted, callErr := p.AcceptBatch(ctx, testPoolAgentID, []model.Event{sampleEvent(1)})
			results <- atomicResult{high: high, accepted: accepted, err: callErr}
		}(current)
	}
	start.Done()
	acceptedTotal := 0
	for range 2 {
		result := <-results
		if result.err != nil || result.high != 1 {
			t.Fatal("concurrent atomic ingest failed")
		}
		acceptedTotal += result.accepted
	}
	if acceptedTotal != 1 {
		t.Fatal("concurrent ingest published duplicate events")
	}
	poolHandled := 0
	if processed, err := consumer.readAndHandle(ctx, func(_ context.Context, rec Record) error {
		if rec.AgentID == testPoolAgentID {
			poolHandled++
		}
		return nil
	}); err != nil || processed != 1 || poolHandled != 1 {
		t.Fatal("concurrent atomic record was not unique")
	}

	if _, err := callSafeTrim(ctx, consumer.rdb, DefaultStream, time.Hour, 10*time.Second, 16); err != nil {
		t.Fatal("worker ACL denied retention maintenance")
	}
	if _, err := callCleanupStaleConsumers(ctx, consumer.rdb, DefaultStream, DefaultGroup,
		consumer.name, 5*time.Minute, time.Minute, 16); err != nil {
		t.Fatal("worker ACL denied consumer cleanup maintenance")
	}
	if acquired, err := consumer.TryAcquireReportSchedule(ctx, time.Hour); err != nil || !acquired {
		t.Fatal("worker ACL denied report cadence lease")
	}
	if acquired, err := consumer.TryAcquireReportSchedule(ctx, time.Hour); err != nil || acquired {
		t.Fatal("report cadence lease did not throttle the second acquire")
	}

	// 构造超过 grace 的合法签名信封，验证 quarantine 脚本内的
	// TIME/XRANGE/XADD/XACK 权限组合，而不是只做静态 ACL DRYRUN。
	event := sampleEvent(2)
	payload, err := json.Marshal(event)
	if err != nil {
		t.Fatal("test event encoding failed")
	}
	ingestedAt := time.Now().Add(-6 * time.Minute).UTC().Format(time.RFC3339Nano)
	kid, mac, ok := auth.sign(DefaultStream, testAgentID, string(payload), ingestedAt)
	if !ok {
		t.Fatal("test envelope signing failed")
	}
	if _, err := producer.rdb.XAdd(ctx, &redis.XAddArgs{Stream: DefaultStream, Values: map[string]any{
		"agent_id": testAgentID,
		"event":    payload,
		"ts":       ingestedAt,
		"sig_v":    envelopeVersion,
		"kid":      kid,
		"mac":      mac,
	}}).Result(); err != nil {
		t.Fatal("ingest ACL denied signed backlog write")
	}
	unknown := func(context.Context, Record) error { return ErrUnknownAgent }
	if processed, err := consumer.readAndHandle(ctx, unknown); err != nil || processed != 1 {
		t.Fatal("unknown agent first delivery failed")
	}
	time.Sleep(1100 * time.Millisecond)
	if processed, err := consumer.reclaim(ctx, unknown); err != nil || processed != 1 {
		t.Fatal("worker ACL denied reclaim or quarantine")
	}

	// replay 身份只能逐条读取 quarantine、执行 raw+marker 三键脚本；原证据保留，
	// 回放后的 active 签名仍由同一 Worker 正常验签和 ACK。
	replayOptions, err := normalizeRedisOptions(replayURL, dialConfig)
	if err != nil {
		t.Fatal("replay ACL URL invalid")
	}
	replayClient := redis.NewClient(replayOptions)
	defer func() { _ = replayClient.Close() }()
	quarantined, err := replayClient.XRange(ctx, DefaultQuarantineStream, "-", "+").Result()
	if err != nil || len(quarantined) != 1 {
		t.Fatal("replay ACL denied exact quarantine read")
	}
	replayer, err := NewQuarantineReplayerFromURL(ctx, replayURL, QuarantineReplayConfig{
		Stream: DefaultStream, QuarantineStream: DefaultQuarantineStream, EnvelopeAuth: auth,
	}, dialConfig)
	if err != nil {
		t.Fatal("replay ACL connection failed")
	}
	defer func() { _ = replayer.Close() }()
	replayed, err := replayer.Replay(ctx, quarantined[0].ID, testAgentID)
	if err != nil || replayed.AlreadyReplayed || !validStreamID(replayed.StreamID, false) {
		t.Fatal("replay ACL denied atomic evidence replay")
	}
	marker := replayMarkerKey(DefaultStream, DefaultQuarantineStream, quarantined[0].ID)
	if value, err := replayClient.Get(ctx, marker).Result(); err != nil || value != replayed.StreamID {
		t.Fatal("replay ACL denied exact marker read")
	}
	if retained, err := replayClient.XRange(ctx, DefaultQuarantineStream, quarantined[0].ID, quarantined[0].ID).Result(); err != nil || len(retained) != 1 {
		t.Fatal("replay removed quarantine evidence")
	}
	replayIdentityOK := false
	if processed, err := consumer.readAndHandle(ctx, func(_ context.Context, record Record) error {
		replayIdentityOK = record.AgentID == testAgentID && record.Event.Seq == 2
		return nil
	}); err != nil || processed != 1 || !replayIdentityOK {
		t.Fatal("worker did not accept replay active signature")
	}
	if err := replayClient.XRange(ctx, DefaultStream, "-", "+").Err(); err == nil || !isRedisPermissionError(err) {
		t.Fatal("replay ACL unexpectedly allowed raw stream reads")
	}
	if err := replayClient.XDel(ctx, DefaultQuarantineStream, quarantined[0].ID).Err(); err == nil || !isRedisPermissionError(err) {
		t.Fatal("replay ACL unexpectedly allowed evidence deletion")
	}
	if err := replayClient.Set(ctx, "unrelated:key", "unsafe", 0).Err(); err == nil || !isRedisPermissionError(err) {
		t.Fatal("replay ACL unexpectedly allowed unrelated marker writes")
	}

	client, ok := consumer.rdb.(*redis.Client)
	if !ok {
		t.Fatal("worker client type changed")
	}
	if err := client.FlushDB(ctx).Err(); err == nil || !isRedisPermissionError(err) {
		t.Fatal("worker ACL unexpectedly allowed FLUSHDB")
	}
	if err := client.Get(ctx, cursorKey).Err(); err == nil || !isRedisPermissionError(err) {
		t.Fatal("worker ACL unexpectedly allowed ingest cursor access")
	}
	reportLeaseKey := reportScheduleLeaseKey(DefaultStream)
	if err := ingestClient.Set(ctx, reportLeaseKey, "unsafe", time.Hour).Err(); err == nil || !isRedisPermissionError(err) {
		t.Fatal("ingest ACL unexpectedly allowed report cadence lease writes")
	}
	if err := replayClient.Set(ctx, reportLeaseKey, "unsafe", time.Hour).Err(); err == nil || !isRedisPermissionError(err) {
		t.Fatal("replay ACL unexpectedly allowed report cadence lease writes")
	}
	if err := retireClient.Get(ctx, reportLeaseKey).Err(); err == nil || !isRedisPermissionError(err) {
		t.Fatal("retire ACL unexpectedly allowed report cadence lease reads")
	}
}

func isRedisPermissionError(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "NOPERM")
}
