package pipeline

import (
	"context"
	"errors"
	"strconv"

	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/model"
)

var errInvalidCursorRetirement = errors.New("pipeline: invalid cursor retirement")

// CursorRetirementResult 描述单个 Agent cursor 的带外回收结果。Deleted=false 表示
// key 在本次线性化点前已不存在；两种状态都可安全重试。
type CursorRetirementResult struct {
	Deleted      bool
	LastSequence uint64
}

// CursorRetirer 只持有单键 Lua 与连接关闭能力；调用方必须先在 PostgreSQL 证明
// Agent 自身 revoked tombstone 与预期证书指纹匹配。
type CursorRetirer struct {
	rdb    cursorRetirementRedis
	stream string
	owned  redisCloser
}

type cursorRetirementRedis interface {
	Eval(context.Context, string, []string, ...any) *redis.Cmd
}

// retireCursorScript 在删除前验证 cursor 是 M4.107a 允许的规范非零 BIGINT 正数。
// DEL 后立即返回，不再执行可能失败的命令；响应丢失可通过重试时 key 缺失收敛。
const retireCursorScript = "#!lua flags=allow-oom\n" + retireCursorScriptBody

const retireCursorScriptBody = `local max_sequence = '` + maxEventSequenceText + `'

local function valid_sequence(value)
  if type(value) ~= 'string' or #value < 1 or #value > 19 or not string.match(value, '^%d+$') then
    return false
  end
  if value == '0' or (#value > 1 and string.sub(value, 1, 1) == '0') then
    return false
  end
  if #value == 19 and value > max_sequence then
    return false
  end
  return true
end

if #KEYS ~= 1 or #ARGV ~= 0 then
  return redis.error_reply('invalid cursor retirement')
end
local value = redis.pcall('GET', KEYS[1])
if type(value) == 'table' and value.err then
  return redis.error_reply('invalid retirement cursor')
end
if not value then
  return {0, '0'}
end
if not valid_sequence(value) then
  return redis.error_reply('invalid retirement cursor')
end
local deleted = redis.call('DEL', KEYS[1])
if deleted ~= 1 then
  return redis.error_reply('cursor retirement failed')
end
return {1, value}
`

// ValidateCursorRetirementInput 在 PostgreSQL/Redis I/O 前验证运维提供的单一身份。
func ValidateCursorRetirementInput(agentID string) error {
	if !validCanonicalUUID(agentID) {
		return errInvalidCursorRetirement
	}
	return nil
}

// NewCursorRetirer 封装注入的 Redis 客户端，供测试和一次性带外工具使用。
func NewCursorRetirer(rdb cursorRetirementRedis, stream string) (*CursorRetirer, error) {
	normalized, err := normalizeProducerStream(stream)
	if err != nil || rdb == nil {
		return nil, errInvalidCursorRetirement
	}
	return &CursorRetirer{rdb: rdb, stream: normalized}, nil
}

// NewCursorRetirerFromURL 经共享 URL/TLS/连接资源边界建立一次性 retire 客户端。
func NewCursorRetirerFromURL(ctx context.Context, url, stream string,
	dialConfig RedisDialConfig,
) (*CursorRetirer, error) {
	normalized, err := normalizeProducerStream(stream)
	if err != nil {
		return nil, errInvalidCursorRetirement
	}
	client, err := dial(ctx, url, dialConfig)
	if err != nil {
		return nil, err
	}
	retirementRedis, ok := client.(cursorRetirementRedis)
	if !ok {
		_ = closeRedis(client)
		return nil, errInvalidCursorRetirement
	}
	retirer, err := NewCursorRetirer(retirementRedis, normalized)
	if err != nil {
		_ = closeRedis(client)
		return nil, err
	}
	retirer.owned = client
	return retirer, nil
}

// Retire 删除一个已由调用方证明永久退役的 Agent cursor。它不扫描、不吊销 Agent，
// 也无法证明 ingest 已静默；这些不可逆前提必须由带外命令显式门控。
func (r *CursorRetirer) Retire(ctx context.Context, agentID string) (CursorRetirementResult, error) {
	if r == nil || ctx == nil || ctx.Err() != nil || r.rdb == nil ||
		ValidateCursorRetirementInput(agentID) != nil {
		return CursorRetirementResult{}, errInvalidCursorRetirement
	}
	raw, err := callCursorRetirementEval(ctx, r.rdb, []string{ingestCursorKey(r.stream, agentID)})
	if err != nil {
		return CursorRetirementResult{}, err
	}
	return validateCursorRetirementResult(raw)
}

// Close 关闭由 URL 构造器持有的 Redis 连接。
func (r *CursorRetirer) Close() error {
	if r != nil && r.owned != nil {
		return closeRedis(r.owned)
	}
	return nil
}

func callCursorRetirementEval(ctx context.Context, rdb cursorRetirementRedis,
	keys []string,
) (result any, err error) {
	defer func() {
		if recover() != nil {
			result = nil
			err = errRedisOperation
		}
	}()
	if ctx == nil || rdb == nil {
		return nil, errRedisOperation
	}
	result, err = rdb.Eval(ctx, retireCursorScript, keys).Result()
	if err != nil {
		return nil, errRedisOperation
	}
	return result, nil
}

func validateCursorRetirementResult(raw any) (CursorRetirementResult, error) {
	values, ok := raw.([]any)
	if !ok || len(values) != 2 {
		return CursorRetirementResult{}, errInvalidRedisResult
	}
	status, ok := values[0].(int64)
	if !ok || status != 0 && status != 1 {
		return CursorRetirementResult{}, errInvalidRedisResult
	}
	sequenceText, ok := values[1].(string)
	if !ok || !validUint64Text(sequenceText) || status == 0 && sequenceText != "0" ||
		status == 1 && sequenceText == "0" {
		return CursorRetirementResult{}, errInvalidRedisResult
	}
	sequence, err := strconv.ParseUint(sequenceText, 10, 64)
	if err != nil {
		return CursorRetirementResult{}, errInvalidRedisResult
	}
	return CursorRetirementResult{Deleted: status == 1, LastSequence: sequence}, nil
}

// ValidCursorRetirementResult 供命令层对不可信注入执行器的成功值做最终复验。
func ValidCursorRetirementResult(result CursorRetirementResult) bool {
	return (result.Deleted && result.LastSequence > 0 && result.LastSequence <= model.MaxEventSequence) ||
		(!result.Deleted && result.LastSequence == 0)
}
