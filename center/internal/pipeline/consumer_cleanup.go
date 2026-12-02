package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

const cleanupStaleConsumersScript = `
local stale_ms = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local max_consumers = tonumber(ARGV[3])
local interval_ms = tonumber(ARGV[4])
local group = ARGV[5]
local current = ARGV[6]
if not stale_ms or stale_ms < 300000 or stale_ms > 2592000000 or stale_ms ~= math.floor(stale_ms) or
   not limit or limit < 1 or limit > 256 or limit ~= math.floor(limit) or
   not max_consumers or max_consumers < 1 or max_consumers > 4096 or max_consumers ~= math.floor(max_consumers) or
   not interval_ms or interval_ms < 60000 or interval_ms > 86400000 or interval_ms ~= math.floor(interval_ms) or
   type(group) ~= 'string' or string.len(group) < 1 or string.len(group) > 128 or
   type(current) ~= 'string' or string.len(current) < 1 or string.len(current) > 128 then
  return {-1}
end

local acquired = redis.call('SET', KEYS[2], '1', 'NX', 'PX', interval_ms)
if not acquired then
  local ttl = redis.call('PTTL', KEYS[2])
  if type(ttl) ~= 'number' or ttl < 0 then return {-1} end
  return {2}
end

local consumers = redis.call('XINFO', 'CONSUMERS', KEYS[1], group)
if type(consumers) ~= 'table' or #consumers > max_consumers then return {-1} end

local candidates = {}
local seen = {}
for _, info in ipairs(consumers) do
  if type(info) ~= 'table' or #info % 2 ~= 0 then return {-1} end
  local name = nil
  local pending = nil
  local idle = nil
  for i = 1, #info, 2 do
    if info[i] == 'name' then
      if name ~= nil then return {-1} end
      name = info[i + 1]
    elseif info[i] == 'pending' then
      if pending ~= nil then return {-1} end
      pending = info[i + 1]
    elseif info[i] == 'idle' then
      if idle ~= nil then return {-1} end
      idle = info[i + 1]
    end
  end
  if type(name) ~= 'string' or string.len(name) < 1 or string.len(name) > 128 or string.find(name, '%c') or
     type(pending) ~= 'number' or pending < 0 or pending ~= math.floor(pending) or
     type(idle) ~= 'number' or idle < 0 or idle ~= math.floor(idle) or seen[name] then
    return {-1}
  end
  seen[name] = true
  if name ~= current and pending == 0 and idle >= stale_ms and #candidates < limit then
    candidates[#candidates + 1] = name
  end
end

for _, name in ipairs(candidates) do
  local removed_pending = redis.call('XGROUP', 'DELCONSUMER', KEYS[1], group, name)
  if type(removed_pending) ~= 'number' or removed_pending ~= 0 then return {-1} end
end
return {1, #candidates, #consumers}
`

const cleanupCurrentConsumerScript = `
local pending = redis.call('XPENDING', KEYS[1], ARGV[1], '-', '+', 1, ARGV[2])
if type(pending) ~= 'table' or #pending > 1 then return -1 end
if #pending == 1 then return 0 end
local removed_pending = redis.call('XGROUP', 'DELCONSUMER', KEYS[1], ARGV[1], ARGV[2])
if type(removed_pending) ~= 'number' or removed_pending ~= 0 then return -1 end
return 1
`

type consumerCleanupOutcome struct {
	Deleted   int64
	Scanned   int64
	Ran       bool
	Throttled bool
}

func callCleanupStaleConsumers(ctx context.Context, rdb consumerRedis, stream, group, current string, stale, interval time.Duration, limit int64) (outcome consumerCleanupOutcome, err error) {
	defer func() {
		if recover() != nil {
			outcome = consumerCleanupOutcome{}
			err = errRedisOperation
		}
	}()
	result, err := rdb.Eval(ctx, cleanupStaleConsumersScript, []string{stream, consumerCleanupLeaseKey(stream, group)},
		int64(stale/time.Millisecond), limit, maxConsumerMetadata, int64(interval/time.Millisecond), group, current).Result()
	if err != nil {
		return consumerCleanupOutcome{}, errRedisOperation
	}
	values, ok := result.([]any)
	if !ok || len(values) < 1 || len(values) > 3 {
		return consumerCleanupOutcome{}, errInvalidRedisResult
	}
	status, ok := values[0].(int64)
	if !ok {
		return consumerCleanupOutcome{}, errInvalidRedisResult
	}
	switch status {
	case 1:
		if len(values) != 3 {
			return consumerCleanupOutcome{}, errInvalidRedisResult
		}
		deleted, deletedOK := values[1].(int64)
		scanned, scannedOK := values[2].(int64)
		if !deletedOK || deleted < 0 || deleted > limit || !scannedOK || scanned < deleted || scanned > maxConsumerMetadata {
			return consumerCleanupOutcome{}, errInvalidRedisResult
		}
		return consumerCleanupOutcome{Deleted: deleted, Scanned: scanned, Ran: true}, nil
	case 2:
		if len(values) != 1 {
			return consumerCleanupOutcome{}, errInvalidRedisResult
		}
		return consumerCleanupOutcome{Throttled: true}, nil
	default:
		return consumerCleanupOutcome{}, errInvalidRedisResult
	}
}

func callCleanupCurrentConsumer(ctx context.Context, rdb consumerRedis, stream, group, current string) (removed bool, err error) {
	defer func() {
		if recover() != nil {
			removed = false
			err = errRedisOperation
		}
	}()
	result, err := rdb.Eval(ctx, cleanupCurrentConsumerScript, []string{stream}, group, current).Result()
	if err != nil {
		return false, errRedisOperation
	}
	status, ok := result.(int64)
	if !ok || (status != 0 && status != 1) {
		return false, errInvalidRedisResult
	}
	return status == 1, nil
}

func consumerCleanupLeaseKey(stream, group string) string {
	digest := sha256.Sum256([]byte(stream + "\x00" + group))
	return "sentineledr:consumer-cleanup:" + hex.EncodeToString(digest[:])
}
