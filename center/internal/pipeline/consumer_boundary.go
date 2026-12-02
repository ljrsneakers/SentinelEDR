package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/redis/go-redis/v9"
)

const (
	defaultConsumerBatch       = int64(64)
	maxConsumerBatch           = int64(1024)
	maxConsumerWorkers         = 64
	maxStreamNameBytes         = 256
	maxGroupNameBytes          = 128
	maxConsumerNameBytes       = 128
	defaultACKTimeout          = 5 * time.Second
	defaultLeaseTimeout        = 5 * time.Second
	minUnknownAgentGrace       = 5 * time.Minute
	maxUnknownAgentGrace       = 7 * 24 * time.Hour
	minUnknownDeliveries       = int64(2)
	maxUnknownDeliveries       = int64(1024)
	minStreamRetention         = time.Hour
	maxStreamRetention         = 30 * 24 * time.Hour
	minTrimInterval            = 10 * time.Second
	maxTrimInterval            = 24 * time.Hour
	maxTrimBatch               = int64(65536)
	maxRetentionGroups         = int64(128)
	defaultTrimTimeout         = 5 * time.Second
	minConsumerCleanupIdle     = 5 * time.Minute
	maxConsumerCleanupIdle     = 30 * 24 * time.Hour
	minConsumerCleanupInterval = time.Minute
	maxConsumerCleanupInterval = 24 * time.Hour
	maxConsumerCleanupBatch    = int64(256)
	maxConsumerMetadata        = int64(4096)
	defaultCleanupTimeout      = 5 * time.Second
)

const refreshLeaseScript = `
local pending = redis.call('XPENDING', KEYS[1], ARGV[1], ARGV[3], ARGV[3], 1)
if #pending ~= 1 or pending[1][1] ~= ARGV[3] or pending[1][2] ~= ARGV[2] then
  return {0}
end
local claimed = redis.call('XCLAIM', KEYS[1], ARGV[1], ARGV[2], 0, ARGV[3], 'IDLE', 0, 'JUSTID')
if #claimed ~= 1 or claimed[1] ~= ARGV[3] then
  return {-1}
end
return {1, claimed[1]}
`

const ackOwnedScript = `
local pending = redis.call('XPENDING', KEYS[1], ARGV[1], ARGV[3], ARGV[3], 1)
if #pending ~= 1 or pending[1][1] ~= ARGV[3] or pending[1][2] ~= ARGV[2] then
  return 0
end
local acknowledged = redis.call('XACK', KEYS[1], ARGV[1], ARGV[3])
if acknowledged ~= 1 then
  return -1
end
return 1
`

const quarantineUnknownScript = `
local pending = redis.call('XPENDING', KEYS[1], ARGV[1], ARGV[3], ARGV[3], 1)
if #pending ~= 1 or pending[1][1] ~= ARGV[3] or pending[1][2] ~= ARGV[2] then
  return {0}
end
local deliveries = pending[1][4]
local minimum = tonumber(ARGV[4])
if type(deliveries) ~= 'number' or not minimum or minimum < 2 then
  return {-1}
end
if deliveries < minimum then
  return {1, deliveries}
end
local source = redis.call('XRANGE', KEYS[1], ARGV[3], ARGV[3], 'COUNT', 1)
if #source ~= 1 or source[1][1] ~= ARGV[3] or type(source[1][2]) ~= 'table' then
  return {-1}
end
local agent_id = nil
local event = nil
local ingested_at = nil
local sig_v = nil
local kid = nil
local mac = nil
local fields = source[1][2]
if #fields % 2 ~= 0 then
  return {-1}
end
for i = 1, #fields, 2 do
  if fields[i] == 'agent_id' then
    if agent_id ~= nil then return {-1} end
    agent_id = fields[i + 1]
  elseif fields[i] == 'event' then
    if event ~= nil then return {-1} end
    event = fields[i + 1]
  elseif fields[i] == 'ts' then
    if ingested_at ~= nil then return {-1} end
    ingested_at = fields[i + 1]
  elseif fields[i] == 'sig_v' then
    if sig_v ~= nil then return {-1} end
    sig_v = fields[i + 1]
  elseif fields[i] == 'kid' then
    if kid ~= nil then return {-1} end
    kid = fields[i + 1]
  elseif fields[i] == 'mac' then
    if mac ~= nil then return {-1} end
    mac = fields[i + 1]
  end
end
if type(agent_id) ~= 'string' or string.len(agent_id) ~= 36 or
   type(event) ~= 'string' or string.len(event) < 1 or string.len(event) > 8388608 or
   type(ingested_at) ~= 'string' or string.len(ingested_at) < 1 or string.len(ingested_at) > 64 or
   sig_v ~= '1' or type(kid) ~= 'string' or string.len(kid) < 1 or string.len(kid) > 32 or
   type(mac) ~= 'string' or string.len(mac) ~= 43 then
  return {-1}
end
local now = redis.call('TIME')
local quarantine_id = redis.call('XADD', KEYS[2], '*',
  'agent_id', agent_id, 'event', event, 'ts', ingested_at,
  'sig_v', sig_v, 'kid', kid, 'mac', mac,
  'reason', 'agent_not_enrolled', 'source_stream', KEYS[1],
  'source_group', ARGV[1], 'source_id', ARGV[3],
  'deliveries', tostring(deliveries), 'quarantined_unix_us', now[1] .. '.' .. now[2])
local acknowledged = redis.call('XACK', KEYS[1], ARGV[1], ARGV[3])
if acknowledged ~= 1 then
  redis.call('XDEL', KEYS[2], quarantine_id)
  return {-1}
end
return {2, quarantine_id, deliveries}
`

var (
	errInvalidConsumerConfig = errors.New("pipeline: invalid consumer configuration")
	errInvalidRedisResult    = errors.New("pipeline: invalid redis result")
	errRedisOperation        = errors.New("pipeline: redis operation failed")
)

// consumerRedis 只暴露 Consumer 需要的 Redis 能力，便于对不可信成功值做对抗测试。
type consumerRedis interface {
	XGroupCreateMkStream(context.Context, string, string, string) *redis.StatusCmd
	XReadGroup(context.Context, *redis.XReadGroupArgs) *redis.XStreamSliceCmd
	XAutoClaim(context.Context, *redis.XAutoClaimArgs) *redis.XAutoClaimCmd
	Eval(context.Context, string, []string, ...any) *redis.Cmd
}

func normalizeConsumerConfig(cfg ConsumerConfig) (ConsumerConfig, error) {
	if cfg.Stream == "" {
		cfg.Stream = DefaultStream
	}
	if cfg.Group == "" {
		cfg.Group = DefaultGroup
	}
	if cfg.Block == 0 {
		cfg.Block = 5 * time.Second
	}
	if cfg.Batch == 0 {
		cfg.Batch = defaultConsumerBatch
	}
	if cfg.MinIdle == 0 {
		cfg.MinIdle = 60 * time.Second
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = DefaultConcurrency
	}
	if cfg.QuarantineStream == "" {
		cfg.QuarantineStream = DefaultQuarantineStream
	}
	if cfg.UnknownAgentGrace == 0 {
		cfg.UnknownAgentGrace = DefaultUnknownAgentGrace
	}
	if cfg.UnknownAgentDeliveries == 0 {
		cfg.UnknownAgentDeliveries = DefaultUnknownAgentDeliveries
	}
	if cfg.StreamRetention == 0 {
		cfg.StreamRetention = DefaultStreamRetention
	}
	if cfg.TrimInterval == 0 {
		cfg.TrimInterval = DefaultTrimInterval
	}
	if cfg.TrimBatch == 0 {
		cfg.TrimBatch = DefaultTrimBatch
	}
	if cfg.ConsumerCleanupIdle == 0 {
		cfg.ConsumerCleanupIdle = DefaultConsumerCleanupIdle
	}
	if cfg.ConsumerCleanupInterval == 0 {
		cfg.ConsumerCleanupInterval = DefaultConsumerCleanupInterval
	}
	if cfg.ConsumerCleanupBatch == 0 {
		cfg.ConsumerCleanupBatch = DefaultConsumerCleanupBatch
	}
	if !validRedisName(cfg.Stream, maxStreamNameBytes) ||
		!validRedisName(cfg.QuarantineStream, maxStreamNameBytes) ||
		cfg.QuarantineStream == cfg.Stream ||
		!validRedisName(cfg.Group, maxGroupNameBytes) ||
		!validRedisName(cfg.Consumer, maxConsumerNameBytes) ||
		cfg.Block < time.Millisecond || cfg.Block > 30*time.Second ||
		cfg.Batch < 1 || cfg.Batch > maxConsumerBatch ||
		cfg.MinIdle < time.Second || cfg.MinIdle > 24*time.Hour ||
		cfg.Concurrency < 1 || cfg.Concurrency > maxConsumerWorkers ||
		cfg.UnknownAgentGrace < minUnknownAgentGrace || cfg.UnknownAgentGrace > maxUnknownAgentGrace ||
		cfg.UnknownAgentDeliveries < minUnknownDeliveries || cfg.UnknownAgentDeliveries > maxUnknownDeliveries ||
		cfg.StreamRetention < minStreamRetention || cfg.StreamRetention > maxStreamRetention || cfg.StreamRetention%time.Second != 0 ||
		cfg.TrimInterval < minTrimInterval || cfg.TrimInterval > maxTrimInterval || cfg.TrimInterval%time.Second != 0 ||
		cfg.TrimBatch < 1 || cfg.TrimBatch > maxTrimBatch ||
		cfg.ConsumerCleanupIdle < minConsumerCleanupIdle || cfg.ConsumerCleanupIdle > maxConsumerCleanupIdle || cfg.ConsumerCleanupIdle%time.Second != 0 ||
		cfg.ConsumerCleanupInterval < minConsumerCleanupInterval || cfg.ConsumerCleanupInterval > maxConsumerCleanupInterval || cfg.ConsumerCleanupInterval%time.Second != 0 ||
		cfg.ConsumerCleanupBatch < 1 || cfg.ConsumerCleanupBatch > maxConsumerCleanupBatch ||
		!cfg.EnvelopeAuth.valid() {
		return ConsumerConfig{}, errInvalidConsumerConfig
	}
	return cfg, nil
}

func validRedisName(value string, maxBytes int) bool {
	if value == "" || len(value) > maxBytes || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validateReadResult(streams []redis.XStream, stream string, batch int64) ([]redis.XMessage, error) {
	if len(streams) == 0 {
		return nil, nil
	}
	if len(streams) != 1 || streams[0].Stream != stream {
		return nil, errInvalidRedisResult
	}
	if err := validateMessages(streams[0].Messages, batch); err != nil {
		return nil, err
	}
	return streams[0].Messages, nil
}

func validateClaimResult(messages []redis.XMessage, next string, batch int64) error {
	if !validStreamID(next, true) {
		return errInvalidRedisResult
	}
	return validateMessages(messages, batch)
}

func validateMessages(messages []redis.XMessage, batch int64) error {
	if batch < 1 || batch > maxConsumerBatch || int64(len(messages)) > batch {
		return errInvalidRedisResult
	}
	seen := make(map[string]struct{}, len(messages))
	for _, message := range messages {
		if !validStreamID(message.ID, false) {
			return errInvalidRedisResult
		}
		if _, exists := seen[message.ID]; exists {
			return errInvalidRedisResult
		}
		seen[message.ID] = struct{}{}
	}
	return nil
}

func validStreamID(id string, allowZero bool) bool {
	if len(id) < 3 || len(id) > 41 || strings.Count(id, "-") != 1 {
		return false
	}
	left, right, ok := strings.Cut(id, "-")
	if !ok || !canonicalUint(left) || !canonicalUint(right) {
		return false
	}
	return allowZero || id != "0-0"
}

func canonicalUint(value string) bool {
	if value == "" || (len(value) > 1 && value[0] == '0') {
		return false
	}
	_, err := strconv.ParseUint(value, 10, 64)
	return err == nil
}

func callCreateGroup(ctx context.Context, rdb consumerRedis, stream, group string) (err error) {
	defer func() {
		if recover() != nil {
			err = errRedisOperation
		}
	}()
	err = rdb.XGroupCreateMkStream(ctx, stream, group, "0-0").Err()
	if err == nil {
		return nil
	}
	// BUSYGROUP 是唯一可忽略的失败。Error() 只在恢复边界内读取，不进入日志。
	message := err.Error()
	if message == "BUSYGROUP" || strings.HasPrefix(message, "BUSYGROUP ") {
		return nil
	}
	return errRedisOperation
}

func callReadGroup(ctx context.Context, rdb consumerRedis, args *redis.XReadGroupArgs) (result []redis.XStream, err error) {
	defer func() {
		if recover() != nil {
			result = nil
			err = errRedisOperation
		}
	}()
	return rdb.XReadGroup(ctx, args).Result()
}

func callAutoClaim(ctx context.Context, rdb consumerRedis, args *redis.XAutoClaimArgs) (messages []redis.XMessage, next string, err error) {
	defer func() {
		if recover() != nil {
			messages = nil
			next = ""
			err = errRedisOperation
		}
	}()
	return rdb.XAutoClaim(ctx, args).Result()
}

func callRefreshLease(ctx context.Context, rdb consumerRedis, stream, group, consumer, id string) (renewed bool, err error) {
	defer func() {
		if recover() != nil {
			renewed = false
			err = errRedisOperation
		}
	}()
	result, err := rdb.Eval(ctx, refreshLeaseScript, []string{stream}, group, consumer, id).Result()
	if err != nil {
		return false, errRedisOperation
	}
	values, ok := result.([]any)
	if !ok || len(values) < 1 || len(values) > 2 {
		return false, errInvalidRedisResult
	}
	status, ok := values[0].(int64)
	if !ok {
		return false, errInvalidRedisResult
	}
	switch status {
	case 0:
		if len(values) != 1 {
			return false, errInvalidRedisResult
		}
		return false, nil
	case 1:
		if len(values) != 2 {
			return false, errInvalidRedisResult
		}
		returnedID, ok := values[1].(string)
		if !ok || returnedID != id {
			return false, errInvalidRedisResult
		}
		return true, nil
	default:
		return false, errInvalidRedisResult
	}
}

func callAck(ctx context.Context, rdb consumerRedis, stream, group, consumer, id string) (err error) {
	defer func() {
		if recover() != nil {
			err = errRedisOperation
		}
	}()
	result, err := rdb.Eval(ctx, ackOwnedScript, []string{stream}, group, consumer, id).Result()
	if err != nil {
		return errRedisOperation
	}
	acknowledged, ok := result.(int64)
	if !ok || acknowledged != 1 {
		return errInvalidRedisResult
	}
	return nil
}

type quarantineOutcome uint8

const (
	quarantineOwnerLost quarantineOutcome = iota
	quarantineRetained
	quarantineMoved
)

func callQuarantineUnknown(ctx context.Context, rdb consumerRedis, stream, quarantineStream, group, consumer, id string, minDeliveries int64) (outcome quarantineOutcome, quarantineID string, err error) {
	defer func() {
		if recover() != nil {
			outcome = quarantineOwnerLost
			quarantineID = ""
			err = errRedisOperation
		}
	}()
	result, err := rdb.Eval(ctx, quarantineUnknownScript, []string{stream, quarantineStream}, group, consumer, id, minDeliveries).Result()
	if err != nil {
		return quarantineOwnerLost, "", errRedisOperation
	}
	values, ok := result.([]any)
	if !ok || len(values) < 1 || len(values) > 3 {
		return quarantineOwnerLost, "", errInvalidRedisResult
	}
	status, ok := values[0].(int64)
	if !ok {
		return quarantineOwnerLost, "", errInvalidRedisResult
	}
	switch status {
	case 0:
		if len(values) != 1 {
			return quarantineOwnerLost, "", errInvalidRedisResult
		}
		return quarantineOwnerLost, "", nil
	case 1:
		if len(values) != 2 {
			return quarantineOwnerLost, "", errInvalidRedisResult
		}
		deliveries, ok := values[1].(int64)
		if !ok || deliveries < 1 || deliveries >= minDeliveries {
			return quarantineOwnerLost, "", errInvalidRedisResult
		}
		return quarantineRetained, "", nil
	case 2:
		if len(values) != 3 {
			return quarantineOwnerLost, "", errInvalidRedisResult
		}
		id, ok := values[1].(string)
		if !ok || !validStreamID(id, false) {
			return quarantineOwnerLost, "", errInvalidRedisResult
		}
		deliveries, ok := values[2].(int64)
		if !ok || deliveries < minDeliveries {
			return quarantineOwnerLost, "", errInvalidRedisResult
		}
		return quarantineMoved, id, nil
	default:
		return quarantineOwnerLost, "", errInvalidRedisResult
	}
}

// logMessage 隔离可替换 slog Handler 的 panic，日志失效不得中断消费语义。
func (c *Consumer) logMessage(level slog.Level, message string, attrs ...any) {
	defer func() { _ = recover() }()
	c.log.Log(context.Background(), level, message, attrs...)
}
