package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/model"
)

// Record is one consumed event: the decoded domain event plus the stream
// metadata a handler may need (the entry id, the originating agent, and when
// ingest received it).
type Record struct {
	ID         string      // Redis stream entry id ("<ms>-<seq>")
	AgentID    string      // agent that produced the event
	Event      model.Event // decoded event payload
	IngestedAt time.Time   // ingest-side receive time (envelope "ts")
}

// Handler processes one record. Returning nil ACKs the entry;普通 error 留在 PEL
// 等待 reclaim。固定 ErrUnknownAgent 在有界重试后转入 quarantine；所有业务副作用
// 仍须幂等。
type Handler func(ctx context.Context, rec Record) error

// ErrUnknownAgent 只表示格式合法的 Agent 尚未由 enroll/认证 heartbeat 建档。
// Consumer 对该固定类别执行宽限期后的 quarantine；其它错误继续 durable-or-retry。
var ErrUnknownAgent = errors.New("pipeline: agent identity not ready")

// ConsumerConfig configures a consumer-group reader. Zero values fall back to
// package defaults, so only Consumer (a unique per-instance name) is required.
type ConsumerConfig struct {
	Stream       string        // stream key，默认 DefaultStream
	Group        string        // 消费组，默认 DefaultGroup
	Consumer     string        // 组内唯一且必填的消费者名称
	Block        time.Duration // XREADGROUP 阻塞时间，默认 5s，范围 1ms..30s
	Batch        int64         // 单次最多条目，默认 64，最大 1024
	MinIdle      time.Duration // reclaim 空闲阈值，默认 60s，范围 1s..24h
	Concurrency  int           // Handler 池大小，默认 DefaultConcurrency，最大 64
	EnvelopeAuth *EnvelopeAuth // ingest→worker 信封 HMAC；Redis 启用时必填

	QuarantineStream        string        // 未知 Agent 隔离流，默认 DefaultQuarantineStream，须与 Stream 不同
	UnknownAgentGrace       time.Duration // 建档竞态宽限期，默认 15m，范围 5m..7d
	UnknownAgentDeliveries  int64         // 隔离前最少投递次数，默认 2，范围 2..1024
	StreamRetention         time.Duration // 已由所有现存组确认后的最短保留时间，默认 24h
	TrimInterval            time.Duration // 原子安全水位检查周期，默认 1m
	TrimBatch               int64         // 单次最多近似驱逐条目，默认 4096，最大 65536
	ConsumerCleanupIdle     time.Duration // 零 PEL consumer 陈旧阈值，默认 24h
	ConsumerCleanupInterval time.Duration // 当前组 consumer 元数据清理周期，默认 10m
	ConsumerCleanupBatch    int64         // 单拍最多删除陈旧 consumer，默认 64，最大 256
}

// Consumer drains the raw-event stream as a member of a consumer group.
type Consumer struct {
	rdb          consumerRedis
	stream       string
	group        string
	name         string
	block        time.Duration
	batch        int64
	minIdle      time.Duration
	concurrency  int
	auth         *EnvelopeAuth
	quarantine   string
	unknownGrace time.Duration
	unknownTries int64
	retention    time.Duration
	trimEvery    time.Duration
	trimBatch    int64
	cleanupIdle  time.Duration
	cleanupEvery time.Duration
	cleanupBatch int64
	log          *slog.Logger
	configErr    error
	ackTimeout   time.Duration
	leaseEvery   time.Duration
	leaseTimeout time.Duration
	reclaimMu    sync.Mutex
	reclaimNext  string

	owned redisCloser // non-nil when dialed via NewConsumerFromURL
}

// NewConsumer 封装已有 Redis 客户端。配置错误会被冻结在 Consumer 中，
// EnsureGroup/Run 会在任何 Redis 调用前失败关闭。
func NewConsumer(rdb consumerRedis, cfg ConsumerConfig, log *slog.Logger) *Consumer {
	if cfg.EnvelopeAuth == nil {
		cfg.EnvelopeAuth = processEnvelopeAuth
	}
	normalized, configErr := normalizeConsumerConfig(cfg)
	if log == nil {
		log = slog.Default()
	}
	return &Consumer{
		rdb:          rdb,
		stream:       normalized.Stream,
		group:        normalized.Group,
		name:         normalized.Consumer,
		block:        normalized.Block,
		batch:        normalized.Batch,
		minIdle:      normalized.MinIdle,
		concurrency:  normalized.Concurrency,
		auth:         normalized.EnvelopeAuth,
		quarantine:   normalized.QuarantineStream,
		unknownGrace: normalized.UnknownAgentGrace,
		unknownTries: normalized.UnknownAgentDeliveries,
		retention:    normalized.StreamRetention,
		trimEvery:    normalized.TrimInterval,
		trimBatch:    normalized.TrimBatch,
		cleanupIdle:  normalized.ConsumerCleanupIdle,
		cleanupEvery: normalized.ConsumerCleanupInterval,
		cleanupBatch: normalized.ConsumerCleanupBatch,
		log:          log,
		configErr:    configErr,
		ackTimeout:   defaultACKTimeout,
		leaseEvery:   normalized.MinIdle / 3,
		leaseTimeout: min(defaultLeaseTimeout, normalized.MinIdle/3),
		reclaimNext:  "0-0",
	}
}

// NewConsumerFromURL dials redis from a URL and returns a Consumer that owns and
// closes the connection.
func NewConsumerFromURL(ctx context.Context, url string, cfg ConsumerConfig, dialCfg RedisDialConfig, log *slog.Logger) (*Consumer, error) {
	if !cfg.EnvelopeAuth.valid() {
		return nil, errInvalidConsumerConfig
	}
	if _, err := normalizeConsumerConfig(cfg); err != nil {
		return nil, err
	}
	client, err := dial(ctx, url, dialCfg)
	if err != nil {
		return nil, err
	}
	c := NewConsumer(client, cfg, log)
	c.owned = client
	return c, nil
}

// EnsureGroup 在需要时创建消费组和 stream。新组从 0-0 开始，
// 确保 Worker 晚于 ingest 启动时仍能处理已接受 backlog。BUSYGROUP 不重置既有游标。
func (c *Consumer) EnsureGroup(ctx context.Context) error {
	if c.configErr != nil || c.rdb == nil {
		return errInvalidConsumerConfig
	}
	if err := callCreateGroup(ctx, c.rdb, c.stream, c.group); err != nil {
		return errRedisOperation
	}
	return nil
}

// Run drains the stream until ctx is cancelled. Each iteration first reclaims
// entries other consumers left pending (crash recovery), then reads a fresh
// batch. Entries are handled by a bounded pool of concurrency goroutines
// (sequentially when concurrency <= 1). Read/transport errors are logged and
// retried with a short backoff; ctx cancellation returns ctx.Err().
func (c *Consumer) Run(ctx context.Context, handler Handler) error {
	if err := c.EnsureGroup(ctx); err != nil {
		return err
	}
	c.logMessage(slog.LevelInfo, "pipeline consumer started",
		"stream", c.stream, "group", c.group, "consumer", c.name, "concurrency", c.concurrency)
	maintenanceCtx, cancelMaintenance := context.WithCancel(ctx)
	trimDone := make(chan struct{})
	go func() {
		defer close(trimDone)
		c.runRetention(maintenanceCtx)
	}()
	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		c.runConsumerCleanup(maintenanceCtx)
	}()
	defer func() {
		cancelMaintenance()
		<-trimDone
		<-cleanupDone
		cleanupCtx, cancel := context.WithTimeout(context.Background(), defaultCleanupTimeout)
		_, err := callCleanupCurrentConsumer(cleanupCtx, c.rdb, c.stream, c.group, c.name)
		cancel()
		if err != nil {
			c.logMessage(slog.LevelWarn, "pipeline: current consumer cleanup failed; metadata preserved")
		}
	}()
	if c.concurrency <= 1 {
		return c.runSequential(ctx, handler)
	}
	return c.runPool(ctx, handler)
}

// runConsumerCleanup 只维护当前 managed group 的 consumer 元数据。
// 数据安全仅依赖脚本内 pending==0；idle 只决定回收候选，绝不删除消费组。
func (c *Consumer) runConsumerCleanup(ctx context.Context) {
	ticker := time.NewTicker(c.cleanupEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCleanupTimeout)
			outcome, err := callCleanupStaleConsumers(cleanupCtx, c.rdb, c.stream, c.group, c.name,
				c.cleanupIdle, c.cleanupEvery, c.cleanupBatch)
			cancel()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				c.logMessage(slog.LevelWarn, "pipeline: stale consumer cleanup failed; metadata preserved")
				continue
			}
			if outcome.Deleted > 0 {
				c.logMessage(slog.LevelInfo, "pipeline: stale consumer metadata removed", "count", outcome.Deleted)
			}
		}
	}
}

// runRetention 周期性在 Redis 单个原子操作内计算所有现存消费组的安全水位。
// 任一组未读、存在更早 PEL、元数据异常或操作失败都会保守地保留正文。
func (c *Consumer) runRetention(ctx context.Context) {
	ticker := time.NewTicker(c.trimEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trimCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultTrimTimeout)
			_, err := callSafeTrim(trimCtx, c.rdb, c.stream, c.retention, c.trimEvery, c.trimBatch)
			cancel()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				c.logMessage(slog.LevelWarn, "pipeline: safe stream retention failed; entries preserved")
			}
		}
	}
}

// runSequential processes one entry at a time in the caller's goroutine.
func (c *Consumer) runSequential(ctx context.Context, handler Handler) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := c.reclaim(ctx, handler); err != nil && !errors.Is(err, context.Canceled) {
			c.logMessage(slog.LevelWarn, "pipeline reclaim failed")
		}
		if _, err := c.readAndHandle(ctx, handler); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.logMessage(slog.LevelError, "pipeline read failed; backing off")
			if !sleep(ctx, time.Second) {
				return ctx.Err()
			}
		}
	}
}

// runPool fans entries out to c.concurrency handler goroutines over an
// unbuffered channel. Because the channel is unbuffered, the reader blocks once
// all workers are busy, so at most c.concurrency entries are in flight and a
// saturated pool backpressures XREADGROUP itself. On any exit the work channel
// is closed and in-flight handlers are drained (their ACKs still land — handleOne
// ACKs with a cancel-detached context), so a clean shutdown loses no completed
// work.
func (c *Consumer) runPool(ctx context.Context, handler Handler) error {
	work := make(chan redis.XMessage)
	var wg sync.WaitGroup
	wg.Add(c.concurrency)
	for i := 0; i < c.concurrency; i++ {
		go func() {
			defer wg.Done()
			for msg := range work {
				c.handleOne(ctx, msg, handler)
			}
		}()
	}
	defer func() {
		close(work)
		wg.Wait()
	}()

	// dispatch hands each message to a worker, blocking for backpressure but
	// abandoning the batch if ctx is cancelled. Returns false to stop the loop.
	dispatch := func(msgs []redis.XMessage) bool {
		for _, msg := range msgs {
			select {
			case work <- msg:
			case <-ctx.Done():
				return false
			}
		}
		return true
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if msgs, err := c.reclaimMessages(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !errors.Is(err, context.Canceled) {
				c.logMessage(slog.LevelWarn, "pipeline reclaim failed")
			}
		} else if len(msgs) > 0 {
			c.logMessage(slog.LevelInfo, "pipeline reclaimed stalled entries", "count", len(msgs))
			if !dispatch(msgs) {
				return ctx.Err()
			}
		}

		msgs, err := c.readMessages(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.logMessage(slog.LevelError, "pipeline read failed; backing off")
			if !sleep(ctx, time.Second) {
				return ctx.Err()
			}
			continue
		}
		if !dispatch(msgs) {
			return ctx.Err()
		}
	}
}

// readMessages 读取一批新条目，并验证单 stream 成功值。
// 阻塞超时且无数据不是错误。
func (c *Consumer) readMessages(ctx context.Context) ([]redis.XMessage, error) {
	res, err := callReadGroup(ctx, c.rdb, &redis.XReadGroupArgs{
		Group:    c.group,
		Consumer: c.name,
		Streams:  []string{c.stream, ">"},
		Count:    c.batch,
		Block:    c.block,
	})
	if err != nil {
		if err == redis.Nil {
			return nil, nil // block elapsed, nothing new
		}
		return nil, errRedisOperation
	}
	return validateReadResult(res, c.stream, c.batch)
}

// reclaimMessages takes over entries pending (delivered but un-ACK'd) longer
// than minIdle — left behind by a crashed/stalled consumer — without handling
// them. minIdle guards against stealing entries a slow-but-alive worker still
// holds.
func (c *Consumer) reclaimMessages(ctx context.Context) ([]redis.XMessage, error) {
	c.reclaimMu.Lock()
	defer c.reclaimMu.Unlock()

	msgs, next, err := callAutoClaim(ctx, c.rdb, &redis.XAutoClaimArgs{
		Stream:   c.stream,
		Group:    c.group,
		Consumer: c.name,
		MinIdle:  c.minIdle,
		Start:    c.reclaimNext,
		Count:    c.batch,
	})
	if err != nil {
		return nil, errRedisOperation
	}
	if err := validateClaimResult(msgs, next, c.batch); err != nil {
		return nil, err
	}
	if next != "0-0" && next == c.reclaimNext {
		return nil, errInvalidRedisResult
	}
	c.reclaimNext = next
	return msgs, nil
}

// readAndHandle reads one batch of new entries and handles each inline. Used by
// the sequential path (and tests); returns the number processed.
func (c *Consumer) readAndHandle(ctx context.Context, handler Handler) (int, error) {
	msgs, err := c.readMessages(ctx)
	if err != nil {
		return 0, err
	}
	for _, msg := range msgs {
		c.handleOne(ctx, msg, handler)
	}
	return len(msgs), nil
}

// reclaim reclaims stalled entries and reprocesses each inline. Used by the
// sequential path (and tests); returns the number reclaimed this pass.
func (c *Consumer) reclaim(ctx context.Context, handler Handler) (int, error) {
	msgs, err := c.reclaimMessages(ctx)
	if err != nil {
		return 0, err
	}
	for _, msg := range msgs {
		c.handleOne(ctx, msg, handler)
	}
	if len(msgs) > 0 {
		c.logMessage(slog.LevelInfo, "pipeline reclaimed stalled entries", "count", len(msgs))
	}
	return len(msgs), nil
}

// handleOne decodes an entry and runs the handler, ACKing on success. An
// undecodable ("poison") entry is ACK'd and dropped so it cannot wedge the group
// forever — but logged loudly。普通 Handler error 留 PEL；固定未知 Agent 类别满足
// grace 与 delivery 下限后原子转入 quarantine。Safe for concurrent use: each call touches only its own
// entry and the shared redis client (itself concurrency-safe).
//
// ACK 使用脱离取消但带 deadline 的 context，让 Handler 已成功的条目
// 在停机时仍有最后确认机会，同时禁止 Worker drain 永久挂起。
func (c *Consumer) handleOne(ctx context.Context, msg redis.XMessage, handler Handler) {
	rec, err := decodeRecord(c.stream, c.auth, msg)
	if err != nil {
		c.logMessage(slog.LevelError, "pipeline: undecodable entry dropped",
			"id", msg.ID, "category", errInvalidStreamRecord.Error())
		c.ack(ctx, msg.ID)
		return
	}
	handlerCtx, cancelHandler := context.WithCancel(ctx)
	lease := c.startHandlerLease(handlerCtx, msg.ID, cancelHandler)
	handlerErr, panicked := invokeHandler(handlerCtx, rec, handler)
	leaseLost := lease.stopAndWait()
	cancelHandler()
	if leaseLost {
		// 续租 error、panic、畸形结果或 owner mismatch 都表示完成权不再可证明。
		// 即使不服从取消的旧 Handler 随后返回成功，也绝不能 ACK 新 owner 的 PEL。
		c.logMessage(slog.LevelWarn, "pipeline: handler lease lost; result ignored",
			"id", msg.ID, "agent", rec.AgentID, "seq", rec.Event.Seq)
		return
	}
	if panicked {
		// Handler 可能来自含存储适配器和扩展分析阶段的长调用链。panic 时保留
		// pending 供稍后重试,且绝不把 recovered value 写入日志。
		c.logMessage(slog.LevelError, "pipeline: handler panic recovered; entry left pending for retry",
			"id", msg.ID, "agent", rec.AgentID, "seq", rec.Event.Seq)
		return
	}
	if handlerErr != nil {
		if handlerErr == ErrUnknownAgent {
			c.handleUnknownAgent(ctx, msg.ID, rec)
			return
		}
		// Handler error 与 panic value 一样来自不可信业务/适配器边界。不要把
		// Error() 交给日志系统,其内容可能包含 DSN、SQL 参数或第三方正文。
		c.logMessage(slog.LevelWarn, "pipeline: handler failed; entry left pending for retry",
			"id", msg.ID, "agent", rec.AgentID, "seq", rec.Event.Seq)
		return
	}
	c.ack(ctx, msg.ID)
}

func (c *Consumer) handleUnknownAgent(ctx context.Context, id string, rec Record) {
	if time.Since(rec.IngestedAt) < c.unknownGrace {
		c.logMessage(slog.LevelWarn, "pipeline: agent identity unresolved; entry left pending",
			"id", id, "agent", rec.AgentID, "seq", rec.Event.Seq)
		return
	}
	quarantineCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.ackTimeout)
	defer cancel()
	outcome, quarantineID, err := callQuarantineUnknown(quarantineCtx, c.rdb, c.stream, c.quarantine,
		c.group, c.name, id, c.unknownTries)
	if err != nil {
		c.logMessage(slog.LevelWarn, "pipeline: unknown agent quarantine failed; entry left pending",
			"id", id, "agent", rec.AgentID, "seq", rec.Event.Seq)
		return
	}
	switch outcome {
	case quarantineMoved:
		c.logMessage(slog.LevelWarn, "pipeline: unknown agent entry quarantined",
			"id", id, "quarantine_id", quarantineID, "agent", rec.AgentID, "seq", rec.Event.Seq)
	case quarantineRetained:
		c.logMessage(slog.LevelWarn, "pipeline: agent identity unresolved; entry left pending",
			"id", id, "agent", rec.AgentID, "seq", rec.Event.Seq)
	default:
		c.logMessage(slog.LevelWarn, "pipeline: unknown agent quarantine ownership lost; result ignored",
			"id", id, "agent", rec.AgentID, "seq", rec.Event.Seq)
	}
}

// invokeHandler 把任意业务 Handler 的 panic 收敛为消费语义。它刻意不返回
// recovered value,避免第三方响应、凭据或事件内容经 panic 字符串进入日志。
func invokeHandler(ctx context.Context, rec Record, handler Handler) (err error, panicked bool) {
	defer func() {
		if recover() != nil {
			err = nil
			panicked = true
		}
	}()
	err = handler(ctx, rec)
	return err, false
}

func (c *Consumer) ack(ctx context.Context, id string) {
	ackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.ackTimeout)
	defer cancel()
	if err := callAck(ackCtx, c.rdb, c.stream, c.group, c.name, id); err != nil {
		c.logMessage(slog.LevelWarn, "pipeline: ack failed", "id", id)
	}
}

type handlerLease struct {
	stop chan struct{}
	done chan struct{}
	lost bool
}

func (l *handlerLease) stopAndWait() bool {
	close(l.stop)
	<-l.done
	return l.lost
}

// startHandlerLease 在 Handler 活跃期间定期刷新当前 consumer 的 PEL idle。
// owner-check 与 touch 由单个 Lua 脚本原子完成，迟到续租不能把已转移条目抢回。
func (c *Consumer) startHandlerLease(ctx context.Context, id string, cancelHandler context.CancelFunc) *handlerLease {
	lease := &handlerLease{stop: make(chan struct{}), done: make(chan struct{})}
	if c.leaseEvery <= 0 || c.leaseTimeout <= 0 {
		lease.lost = true
		cancelHandler()
		close(lease.done)
		return lease
	}
	go func() {
		defer close(lease.done)
		ticker := time.NewTicker(c.leaseEvery)
		defer ticker.Stop()
		for {
			select {
			case <-lease.stop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.leaseTimeout)
				renewed, err := callRefreshLease(refreshCtx, c.rdb, c.stream, c.group, c.name, id)
				cancel()
				if ctx.Err() != nil {
					return
				}
				if err != nil || !renewed {
					lease.lost = true
					cancelHandler()
					return
				}
			}
		}
	}()
	return lease
}

// Close releases the redis connection when this Consumer owns it.
func (c *Consumer) Close() error {
	if c.owned != nil {
		return closeRedis(c.owned)
	}
	return nil
}

// decodeRecord parses a stream entry produced by Producer.Ingest back into a
// Record. The event payload is required; a missing/!string field is a hard
// decode error (treated as poison upstream).
func decodeRecord(stream string, auth *EnvelopeAuth, msg redis.XMessage) (Record, error) {
	agentID, event, ingestedAt, err := decodeStreamRecord(stream, auth, msg.Values)
	if err != nil {
		return Record{ID: msg.ID}, errInvalidStreamRecord
	}
	return Record{ID: msg.ID, AgentID: agentID, Event: event, IngestedAt: ingestedAt}, nil
}

// sleep waits d or until ctx is done; returns false if ctx was cancelled.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
