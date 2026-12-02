package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	replayMarkerNamespace      = "sentineledr:quarantine-replay:"
	quarantineReplayFieldCount = 12
)

var errInvalidQuarantineReplay = errors.New("pipeline: invalid quarantine replay")

// QuarantineReplayConfig 冻结逐条带外回放使用的两个流、来源消费组与 HMAC 密钥环。
// 回放只接受默认格式的 quarantine 证据，不扫描、不批量推断，也不删除原记录。
type QuarantineReplayConfig struct {
	Stream           string
	QuarantineStream string
	SourceGroup      string
	EnvelopeAuth     *EnvelopeAuth
}

// QuarantineReplayResult 返回 raw stream 中的确定 ID。AlreadyReplayed 表示
// marker 已存在；两种结果都保留原 quarantine 记录。
type QuarantineReplayResult struct {
	StreamID        string
	AlreadyReplayed bool
}

// QuarantineReplayer 只持有读取单条 quarantine、执行三键 Lua 和关闭连接的能力。
type QuarantineReplayer struct {
	rdb         quarantineReplayRedis
	stream      string
	quarantine  string
	sourceGroup string
	auth        *EnvelopeAuth
	owned       redisCloser
}

type quarantineReplayRedis interface {
	XRange(context.Context, string, string, string) *redis.XMessageSliceCmd
	Eval(context.Context, string, []string, ...any) *redis.Cmd
}

// quarantineReplayV1Script 的 ARGV 形状为：quarantine ID、原 12 字段值、
// 新 active kid、active MAC。所有可由输入触发的检查均位于首个 XADD 前。
const quarantineReplayV1Script = `
if #KEYS ~= 3 or #ARGV ~= 15 then
  return redis.error_reply('invalid quarantine replay')
end

local marker = redis.pcall('GET', KEYS[3])
if type(marker) == 'table' and marker.err then
  return redis.error_reply('invalid replay marker')
end
if marker then
  return {1, marker}
end

local source = redis.pcall('XRANGE', KEYS[1], ARGV[1], ARGV[1], 'COUNT', 1)
if type(source) == 'table' and source.err then
  return redis.error_reply('invalid quarantine source')
end
if type(source) ~= 'table' or #source ~= 1 or source[1][1] ~= ARGV[1] or
   type(source[1][2]) ~= 'table' or #source[1][2] ~= 24 then
  return {0}
end

local expected = {
  agent_id = ARGV[2], event = ARGV[3], ts = ARGV[4], sig_v = ARGV[5],
  kid = ARGV[6], mac = ARGV[7], reason = ARGV[8], source_stream = ARGV[9],
  source_group = ARGV[10], source_id = ARGV[11], deliveries = ARGV[12],
  quarantined_unix_us = ARGV[13]
}
local seen = {}
local fields = source[1][2]
for index = 1, #fields, 2 do
  local name = fields[index]
  local value = fields[index + 1]
  if type(name) ~= 'string' or type(value) ~= 'string' or expected[name] == nil or
     seen[name] or value ~= expected[name] then
    return {0}
  end
  seen[name] = true
end
for name, _ in pairs(expected) do
  if not seen[name] then
    return {0}
  end
end

local raw_id = redis.call('XADD', KEYS[2], '*',
  'agent_id', ARGV[2], 'event', ARGV[3], 'ts', ARGV[4],
  'sig_v', ARGV[5], 'kid', ARGV[14], 'mac', ARGV[15])
redis.call('SET', KEYS[3], raw_id)
return {2, raw_id}
`

// ValidateQuarantineReplayInput 在数据库和 Redis I/O 前收紧人工提供的逐条身份。
func ValidateQuarantineReplayInput(quarantineID, agentID string) error {
	if !validStreamID(quarantineID, false) || !validCanonicalUUID(agentID) {
		return errInvalidQuarantineReplay
	}
	return nil
}

// NewQuarantineReplayer 封装注入的 Redis 客户端，主要供测试与隔离工具使用。
func NewQuarantineReplayer(rdb quarantineReplayRedis, cfg QuarantineReplayConfig) (*QuarantineReplayer, error) {
	normalized, err := normalizeQuarantineReplayConfig(cfg)
	if err != nil || rdb == nil {
		return nil, errInvalidQuarantineReplay
	}
	return &QuarantineReplayer{
		rdb: rdb, stream: normalized.Stream, quarantine: normalized.QuarantineStream,
		sourceGroup: normalized.SourceGroup, auth: normalized.EnvelopeAuth,
	}, nil
}

// NewQuarantineReplayerFromURL 在共享 URL/TLS/连接预算后建立带外回放客户端。
func NewQuarantineReplayerFromURL(ctx context.Context, url string, cfg QuarantineReplayConfig,
	dialConfig RedisDialConfig,
) (*QuarantineReplayer, error) {
	normalized, err := normalizeQuarantineReplayConfig(cfg)
	if err != nil {
		return nil, errInvalidQuarantineReplay
	}
	client, err := dial(ctx, url, dialConfig)
	if err != nil {
		return nil, err
	}
	replayRedis, ok := client.(quarantineReplayRedis)
	if !ok {
		_ = closeRedis(client)
		return nil, errInvalidQuarantineReplay
	}
	replayer, err := NewQuarantineReplayer(replayRedis, normalized)
	if err != nil {
		_ = closeRedis(client)
		return nil, err
	}
	replayer.owned = client
	return replayer, nil
}

func normalizeQuarantineReplayConfig(cfg QuarantineReplayConfig) (QuarantineReplayConfig, error) {
	if cfg.Stream == "" {
		cfg.Stream = DefaultStream
	}
	if cfg.QuarantineStream == "" {
		cfg.QuarantineStream = DefaultQuarantineStream
	}
	if cfg.SourceGroup == "" {
		cfg.SourceGroup = DefaultGroup
	}
	if !validRedisName(cfg.Stream, maxStreamNameBytes) ||
		!validRedisName(cfg.QuarantineStream, maxStreamNameBytes) ||
		!validRedisName(cfg.SourceGroup, maxGroupNameBytes) ||
		cfg.Stream == cfg.QuarantineStream || !cfg.EnvelopeAuth.valid() {
		return QuarantineReplayConfig{}, errInvalidQuarantineReplay
	}
	return cfg, nil
}

// Replay 逐条复验旧 HMAC/Event/来源元数据，以 current active key 重签并原子写回 raw。
// 当前 Agent/证书授权必须由调用方在本方法之前完成；本类型刻意不持数据库凭据。
func (r *QuarantineReplayer) Replay(ctx context.Context, quarantineID, expectedAgentID string) (QuarantineReplayResult, error) {
	if r == nil || ctx == nil || ctx.Err() != nil || r.rdb == nil ||
		ValidateQuarantineReplayInput(quarantineID, expectedAgentID) != nil {
		return QuarantineReplayResult{}, errInvalidQuarantineReplay
	}
	record, err := r.readAndValidate(ctx, quarantineID, expectedAgentID)
	if err != nil {
		return QuarantineReplayResult{}, err
	}
	newKid, newMAC, ok := r.auth.sign(r.stream, record.agentID, record.event, record.timestamp)
	if !ok {
		return QuarantineReplayResult{}, errInvalidQuarantineReplay
	}
	args := []any{
		quarantineID, record.agentID, record.event, record.timestamp, record.version,
		record.kid, record.mac, record.reason, record.sourceStream, record.sourceGroup,
		record.sourceID, record.deliveries, record.quarantinedAt, newKid, newMAC,
	}
	raw, err := callQuarantineReplayEval(ctx, r.rdb,
		[]string{r.quarantine, r.stream, replayMarkerKey(r.stream, r.quarantine, quarantineID)}, args...)
	if err != nil {
		return QuarantineReplayResult{}, err
	}
	return validateQuarantineReplayResult(raw)
}

type quarantineReplayRecord struct {
	agentID       string
	event         string
	timestamp     string
	version       string
	kid           string
	mac           string
	reason        string
	sourceStream  string
	sourceGroup   string
	sourceID      string
	deliveries    string
	quarantinedAt string
}

func (r *QuarantineReplayer) readAndValidate(ctx context.Context, id, expectedAgentID string) (quarantineReplayRecord, error) {
	messages, err := callQuarantineXRange(ctx, r.rdb, r.quarantine, id)
	if err != nil || len(messages) != 1 || messages[0].ID != id ||
		len(messages[0].Values) != quarantineReplayFieldCount {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	values := messages[0].Values
	field := func(name string) (string, bool) {
		value, ok := values[name].(string)
		return value, ok
	}
	record := quarantineReplayRecord{}
	var ok bool
	if record.agentID, ok = field("agent_id"); !ok || record.agentID != expectedAgentID {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	if record.event, ok = field("event"); !ok {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	if record.timestamp, ok = field("ts"); !ok {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	if record.version, ok = field("sig_v"); !ok {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	if record.kid, ok = field("kid"); !ok {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	if record.mac, ok = field("mac"); !ok {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	if record.reason, ok = field("reason"); !ok || record.reason != "agent_not_enrolled" {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	if record.sourceStream, ok = field("source_stream"); !ok || record.sourceStream != r.stream {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	if record.sourceGroup, ok = field("source_group"); !ok || record.sourceGroup != r.sourceGroup {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	if record.sourceID, ok = field("source_id"); !ok || !validStreamID(record.sourceID, false) {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	if record.deliveries, ok = field("deliveries"); !ok || !validReplayDeliveries(record.deliveries) {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	if record.quarantinedAt, ok = field("quarantined_unix_us"); !ok || !validRedisUnixMicro(record.quarantinedAt) {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	signed := map[string]any{
		"agent_id": record.agentID, "event": record.event, "ts": record.timestamp,
		"sig_v": record.version, "kid": record.kid, "mac": record.mac,
	}
	if _, _, _, err := decodeStreamRecordAt(r.stream, r.auth, signed, time.Now().UTC()); err != nil {
		return quarantineReplayRecord{}, errInvalidQuarantineReplay
	}
	return record, nil
}

func validReplayDeliveries(value string) bool {
	if !canonicalUint(value) {
		return false
	}
	deliveries, err := strconv.ParseUint(value, 10, 64)
	return err == nil && deliveries >= 2
}

func validRedisUnixMicro(value string) bool {
	if len(value) < 3 || len(value) > 32 || strings.Count(value, ".") != 1 {
		return false
	}
	seconds, micros, ok := strings.Cut(value, ".")
	if !ok || !canonicalUint(seconds) || !canonicalUint(micros) || len(micros) > 6 {
		return false
	}
	microValue, err := strconv.ParseUint(micros, 10, 32)
	return err == nil && microValue < 1_000_000
}

func callQuarantineXRange(ctx context.Context, rdb quarantineReplayRedis, stream, id string) (messages []redis.XMessage, err error) {
	defer func() {
		if recover() != nil {
			messages = nil
			err = errRedisOperation
		}
	}()
	if ctx == nil || rdb == nil {
		return nil, errRedisOperation
	}
	messages, err = rdb.XRange(ctx, stream, id, id).Result()
	if err != nil {
		return nil, errRedisOperation
	}
	return messages, nil
}

func callQuarantineReplayEval(ctx context.Context, rdb quarantineReplayRedis, keys []string, args ...any) (result any, err error) {
	defer func() {
		if recover() != nil {
			result = nil
			err = errRedisOperation
		}
	}()
	if ctx == nil || rdb == nil {
		return nil, errRedisOperation
	}
	result, err = rdb.Eval(ctx, quarantineReplayV1Script, keys, args...).Result()
	if err != nil {
		return nil, errRedisOperation
	}
	return result, nil
}

func validateQuarantineReplayResult(raw any) (QuarantineReplayResult, error) {
	values, ok := raw.([]any)
	if !ok || len(values) != 2 {
		return QuarantineReplayResult{}, errInvalidRedisResult
	}
	status, ok := values[0].(int64)
	if !ok || status != 1 && status != 2 {
		return QuarantineReplayResult{}, errInvalidRedisResult
	}
	id, ok := values[1].(string)
	if !ok || !validStreamID(id, false) {
		return QuarantineReplayResult{}, errInvalidRedisResult
	}
	return QuarantineReplayResult{StreamID: id, AlreadyReplayed: status == 1}, nil
}

// ValidQuarantineReplayResult 供带外命令在不信任注入执行器时二次验证成功值。
func ValidQuarantineReplayResult(result QuarantineReplayResult) bool {
	return validStreamID(result.StreamID, false)
}

func replayMarkerKey(stream, quarantineStream, quarantineID string) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte(stream))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(quarantineStream))
	return replayMarkerNamespace + hex.EncodeToString(hash.Sum(nil)) + ":" + quarantineID
}

// Close 仅关闭由 URL 构造器拥有的 Redis 连接。
func (r *QuarantineReplayer) Close() error {
	if r != nil && r.owned != nil {
		return closeRedis(r.owned)
	}
	return nil
}
