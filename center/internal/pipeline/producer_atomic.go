package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/sentineledr/center/internal/model"
)

const (
	ingestCursorNamespace = "sentineledr:ingest-cursor:"
	maxEventSequenceText  = "9223372036854775807"
)

// atomicBatchAcceptScript 在一个 Redis 线性化点内读取 Agent 的持久 high watermark、
// 追加所有 seq>high 的已签名信封，最后推进 cursor。脚本不把 uint64 转成 Lua number：
// 十进制串按长度和字典序比较，覆盖 2^53 以上序号。
//
// Redis Lua 的运行时错误不会回滚先前写命令，因此所有可由输入/状态触发的类型、参数、
// 序号和 cursor 错误都必须在第一个 XADD 前完成验证。通过验证后，每次 XADD 只改变同一
// 已证明为 stream/不存在的 key；SET 是最后一步。容量耗尽、进程崩溃和 AOF 物理故障仍
// 属基础设施完成不明窗口，由 HTTP 503、Agent 重投和下游 (agent,seq) 幂等吸收。
const atomicBatchAcceptScript = `
local max_sequence = '9223372036854775807'

local function valid_sequence(value)
  if type(value) ~= 'string' or #value < 1 or #value > 19 or not string.match(value, '^%d+$') then
    return false
  end
  if #value > 1 and string.sub(value, 1, 1) == '0' then
    return false
  end
  if #value == 19 and value > max_sequence then
    return false
  end
  return true
end

local function greater(left, right)
  if #left ~= #right then
    return #left > #right
  end
  return left > right
end

if #KEYS ~= 2 or #ARGV < 2 or type(ARGV[1]) ~= 'string' then
  return redis.error_reply('invalid atomic batch')
end
local count = tonumber(ARGV[2])
if not count or count < 1 or count > 1024 or count ~= math.floor(count) or #ARGV ~= 2 + count * 6 then
  return redis.error_reply('invalid atomic batch')
end

local cursor_result = redis.pcall('GET', KEYS[2])
if type(cursor_result) == 'table' and cursor_result.err then
  return redis.error_reply('invalid atomic cursor')
end
local high = cursor_result or '0'
if not valid_sequence(high) then
  return redis.error_reply('invalid atomic cursor')
end

-- 在首个副作用前验证所有 seq；Go 已冻结 Event/HMAC/预算，其余 ARGV 都是字符串。
for index = 0, count - 1 do
  local seq = ARGV[3 + index * 6]
  if not valid_sequence(seq) or seq == '0' then
    return redis.error_reply('invalid atomic sequence')
  end
end

local accepted = 0
local new_high = high
local ids = {}
for index = 0, count - 1 do
  local base = 3 + index * 6
  local seq = ARGV[base]
  if greater(seq, high) then
    local id = redis.call('XADD', KEYS[1], '*',
      'agent_id', ARGV[1],
      'event', ARGV[base + 1],
      'ts', ARGV[base + 2],
      'sig_v', ARGV[base + 3],
      'kid', ARGV[base + 4],
      'mac', ARGV[base + 5])
    accepted = accepted + 1
    ids[accepted] = id
    if greater(seq, new_high) then
      new_high = seq
    end
  end
end
if accepted > 0 then
  redis.call('SET', KEYS[2], new_high)
end

local result = {new_high, tostring(accepted)}
for index = 1, accepted do
  result[#result + 1] = ids[index]
end
return result
`

// AcceptBatch 实现 ingest.AtomicBatchAcceptor。整批先在 Go 内验证、编码并签名，
// 任一失败都不会触达 Redis；Lua 成功值随后按固定形状和预算重新验证。
func (p *Producer) AcceptBatch(ctx context.Context, agentID string, events []model.Event) (uint64, int, error) {
	if p == nil || p.configErr != nil || p.rdb == nil {
		return 0, 0, errInvalidProducerConfig
	}
	atomic, ok := p.rdb.(atomicProducerRedis)
	if !ok {
		return 0, 0, errInvalidProducerConfig
	}
	payloads, err := encodeProducerBatch(agentID, events)
	if err != nil {
		return 0, 0, err
	}

	ingestedAt := time.Now().UTC().Format(time.RFC3339Nano)
	args := make([]any, 0, 2+len(events)*6)
	args = append(args, agentID, strconv.Itoa(len(events)))
	maxSeq := uint64(0)
	for index := range events {
		if events[index].Seq > maxSeq {
			maxSeq = events[index].Seq
		}
		kid, mac, signed := p.auth.sign(p.stream, agentID, string(payloads[index]), ingestedAt)
		if !signed {
			return 0, 0, errInvalidProducerConfig
		}
		args = append(args,
			strconv.FormatUint(events[index].Seq, 10), string(payloads[index]), ingestedAt,
			envelopeVersion, kid, mac,
		)
	}

	raw, err := callAtomicBatchEval(ctx, atomic, []string{p.stream, ingestCursorKey(p.stream, agentID)}, args...)
	if err != nil {
		return 0, 0, err
	}
	acked, accepted, err := validateAtomicBatchResult(raw, len(events), maxSeq)
	if err != nil {
		return 0, 0, err
	}
	return acked, accepted, nil
}

func ingestCursorKey(stream, agentID string) string {
	digest := sha256.Sum256([]byte(stream))
	return ingestCursorNamespace + hex.EncodeToString(digest[:]) + ":" + agentID
}

func validateAtomicBatchResult(raw any, batchSize int, maxSeq uint64) (uint64, int, error) {
	values, ok := raw.([]any)
	if !ok || len(values) < 2 || len(values) > batchSize+2 {
		return 0, 0, errInvalidRedisResult
	}
	highText, ok := values[0].(string)
	if !ok || !validUint64Text(highText) {
		return 0, 0, errInvalidRedisResult
	}
	high, err := strconv.ParseUint(highText, 10, 64)
	if err != nil || high < maxSeq {
		return 0, 0, errInvalidRedisResult
	}
	acceptedText, ok := values[1].(string)
	if !ok {
		return 0, 0, errInvalidRedisResult
	}
	accepted64, err := strconv.ParseInt(acceptedText, 10, 32)
	if err != nil || accepted64 < 0 || accepted64 > int64(batchSize) || len(values) != int(accepted64)+2 {
		return 0, 0, errInvalidRedisResult
	}
	ids := make(map[string]struct{}, int(accepted64))
	for _, value := range values[2:] {
		id, ok := value.(string)
		if !ok || !validStreamID(id, false) {
			return 0, 0, errInvalidRedisResult
		}
		if _, duplicate := ids[id]; duplicate {
			return 0, 0, errInvalidRedisResult
		}
		ids[id] = struct{}{}
	}
	return high, int(accepted64), nil
}

func validUint64Text(value string) bool {
	if value == "" || len(value) > len(maxEventSequenceText) || (len(value) > 1 && value[0] == '0') {
		return false
	}
	for index := range value {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	return len(value) < len(maxEventSequenceText) || value <= maxEventSequenceText
}
