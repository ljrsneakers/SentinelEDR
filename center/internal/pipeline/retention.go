package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

const safeTrimScript = `
local retention = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local max_groups = tonumber(ARGV[3])
local interval_ms = tonumber(ARGV[4])
if not retention or retention < 3600 or retention ~= math.floor(retention) or
   not limit or limit < 1 or limit > 65536 or limit ~= math.floor(limit) or
   not max_groups or max_groups < 1 or max_groups > 128 or
   not interval_ms or interval_ms < 10000 or interval_ms > 86400000 or interval_ms ~= math.floor(interval_ms) then
  return {-1}
end

local acquired = redis.call('SET', KEYS[2], '1', 'NX', 'PX', interval_ms)
if not acquired then
  local ttl = redis.call('PTTL', KEYS[2])
  if type(ttl) ~= 'number' or ttl < 0 then return {-1} end
  return {2}
end

local function valid_id(id)
  if type(id) ~= 'string' or string.len(id) < 3 or string.len(id) > 41 then return false end
  local ms, seq = string.match(id, '^(%d+)%-(%d+)$')
  if not ms or not seq then return false end
  if (string.len(ms) > 1 and string.sub(ms, 1, 1) == '0') or
     (string.len(seq) > 1 and string.sub(seq, 1, 1) == '0') then return false end
  return true
end

local function id_less(a, b)
  local ams, aseq = string.match(a, '^(%d+)%-(%d+)$')
  local bms, bseq = string.match(b, '^(%d+)%-(%d+)$')
  if string.len(ams) ~= string.len(bms) then return string.len(ams) < string.len(bms) end
  if ams ~= bms then return ams < bms end
  if string.len(aseq) ~= string.len(bseq) then return string.len(aseq) < string.len(bseq) end
  return aseq < bseq
end

local groups = redis.call('XINFO', 'GROUPS', KEYS[1])
if type(groups) ~= 'table' or #groups == 0 then return {0, 0} end
if #groups > max_groups then return {-1} end

local safe = nil
for _, info in ipairs(groups) do
  if type(info) ~= 'table' or #info % 2 ~= 0 then return {-1} end
  local name = nil
  local pending = nil
  local delivered = nil
  for i = 1, #info, 2 do
    if info[i] == 'name' then
      if name ~= nil then return {-1} end
      name = info[i + 1]
    elseif info[i] == 'pending' then
      if pending ~= nil then return {-1} end
      pending = info[i + 1]
    elseif info[i] == 'last-delivered-id' then
      if delivered ~= nil then return {-1} end
      delivered = info[i + 1]
    end
  end
  if type(name) ~= 'string' or string.len(name) < 1 or string.len(name) > 128 or
     type(pending) ~= 'number' or pending < 0 or pending ~= math.floor(pending) or
     not valid_id(delivered) then
    return {-1}
  end

  local candidate = delivered
  if pending > 0 then
    local first = redis.call('XPENDING', KEYS[1], name, '-', '+', 1)
    if type(first) ~= 'table' or #first ~= 1 or type(first[1]) ~= 'table' or
       #first[1] ~= 4 or not valid_id(first[1][1]) then
      return {-1}
    end
    if id_less(first[1][1], candidate) then candidate = first[1][1] end
  end
  if candidate == '0-0' then return {0, #groups} end
  if safe == nil or id_less(candidate, safe) then safe = candidate end
end

local now = redis.call('TIME')
if type(now) ~= 'table' or #now ~= 2 or type(now[1]) ~= 'string' then return {-1} end
local now_seconds = tonumber(now[1])
if not now_seconds or now_seconds ~= math.floor(now_seconds) then return {-1} end
local cutoff_seconds = now_seconds - retention
if cutoff_seconds <= 0 then return {0, #groups} end
local cutoff = tostring(cutoff_seconds) .. '000-0'
if not valid_id(cutoff) then return {-1} end
if id_less(cutoff, safe) then safe = cutoff end

local deleted = redis.call('XTRIM', KEYS[1], 'MINID', '~', safe, 'LIMIT', limit)
if type(deleted) ~= 'number' or deleted < 0 or deleted > limit then return {-1} end
return {1, safe, deleted, #groups}
`

type trimOutcome struct {
	Boundary  string
	Deleted   int64
	Groups    int64
	Ran       bool
	Throttled bool
}

func callSafeTrim(ctx context.Context, rdb consumerRedis, stream string, retention, interval time.Duration, limit int64) (outcome trimOutcome, err error) {
	defer func() {
		if recover() != nil {
			outcome = trimOutcome{}
			err = errRedisOperation
		}
	}()
	result, err := rdb.Eval(ctx, safeTrimScript, []string{stream, retentionLeaseKey(stream)},
		int64(retention/time.Second), limit, maxRetentionGroups, int64(interval/time.Millisecond)).Result()
	if err != nil {
		return trimOutcome{}, errRedisOperation
	}
	values, ok := result.([]any)
	if !ok || len(values) < 1 || len(values) > 4 {
		return trimOutcome{}, errInvalidRedisResult
	}
	status, ok := values[0].(int64)
	if !ok {
		return trimOutcome{}, errInvalidRedisResult
	}
	switch status {
	case 0:
		if len(values) != 2 {
			return trimOutcome{}, errInvalidRedisResult
		}
		groups, ok := values[1].(int64)
		if !ok || groups < 0 || groups > maxRetentionGroups {
			return trimOutcome{}, errInvalidRedisResult
		}
		return trimOutcome{Groups: groups}, nil
	case 1:
		if len(values) != 4 {
			return trimOutcome{}, errInvalidRedisResult
		}
		boundary, boundaryOK := values[1].(string)
		deleted, deletedOK := values[2].(int64)
		groups, groupsOK := values[3].(int64)
		if !boundaryOK || !validStreamID(boundary, false) || !deletedOK || deleted < 0 || deleted > limit ||
			!groupsOK || groups < 1 || groups > maxRetentionGroups {
			return trimOutcome{}, errInvalidRedisResult
		}
		return trimOutcome{Boundary: boundary, Deleted: deleted, Groups: groups, Ran: true}, nil
	case 2:
		if len(values) != 1 {
			return trimOutcome{}, errInvalidRedisResult
		}
		return trimOutcome{Throttled: true}, nil
	default:
		return trimOutcome{}, errInvalidRedisResult
	}
}

func retentionLeaseKey(stream string) string {
	digest := sha256.Sum256([]byte(stream))
	return "sentineledr:stream-retention:" + hex.EncodeToString(digest[:])
}
