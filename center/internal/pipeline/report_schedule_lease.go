package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

const (
	minReportScheduleLease = time.Hour
	maxReportScheduleLease = 30 * 24 * time.Hour
)

const acquireReportScheduleLeaseScript = `
local ttl_ms = tonumber(ARGV[1])
if not ttl_ms or ttl_ms < 3600000 or ttl_ms > 2592000000 or ttl_ms ~= math.floor(ttl_ms) then
  return {-1}
end
local acquired = redis.call('SET', KEYS[1], '1', 'NX', 'PX', ttl_ms)
if acquired then return {1, ttl_ms} end
local remaining = redis.call('PTTL', KEYS[1])
if type(remaining) ~= 'number' or remaining < 0 or remaining > 2592000000 then return {-1} end
return {0, remaining}
`

// TryAcquireReportSchedule 以当前事件流派生的精确 Redis 键为所有 Worker
// 竞争一个全局 cadence slot。租期至少覆盖完整 schedule，获得后不提供
// release：Generate 成功、失败、panic、完成不明或进程崩溃都等到 TTL 自然失效，
// 避免 Save 已提交却回读失败时被另一副本立即重复。
func (c *Consumer) TryAcquireReportSchedule(ctx context.Context, schedule time.Duration) (bool, error) {
	if c == nil || c.configErr != nil || c.rdb == nil || ctx == nil ||
		schedule < minReportScheduleLease || schedule > maxReportScheduleLease {
		return false, errInvalidConsumerConfig
	}
	return callAcquireReportScheduleLease(ctx, c.rdb, c.stream, schedule)
}

func callAcquireReportScheduleLease(ctx context.Context, rdb consumerRedis, stream string, schedule time.Duration) (acquired bool, err error) {
	defer func() {
		if recover() != nil {
			acquired = false
			err = errRedisOperation
		}
	}()
	if ctx == nil || rdb == nil || schedule < minReportScheduleLease || schedule > maxReportScheduleLease {
		return false, errInvalidConsumerConfig
	}
	ttlMillis := int64(schedule / time.Millisecond)
	if schedule%time.Millisecond != 0 {
		ttlMillis++ // PX 只接受整毫秒；向上取整确保租期不短于 schedule。
	}
	result, callErr := rdb.Eval(ctx, acquireReportScheduleLeaseScript,
		[]string{reportScheduleLeaseKey(stream)}, ttlMillis).Result()
	if callErr != nil {
		return false, errRedisOperation
	}
	values, ok := result.([]any)
	if !ok || len(values) != 2 {
		return false, errInvalidRedisResult
	}
	status, statusOK := values[0].(int64)
	remaining, remainingOK := values[1].(int64)
	if !statusOK || !remainingOK {
		return false, errInvalidRedisResult
	}
	switch status {
	case 1:
		if remaining != ttlMillis {
			return false, errInvalidRedisResult
		}
		return true, nil
	case 0:
		if remaining < 0 || remaining > int64(maxReportScheduleLease/time.Millisecond) {
			return false, errInvalidRedisResult
		}
		return false, nil
	default:
		return false, errInvalidRedisResult
	}
}

func reportScheduleLeaseKey(stream string) string {
	digest := sha256.Sum256([]byte(stream))
	return "sentineledr:report-schedule:" + hex.EncodeToString(digest[:])
}
