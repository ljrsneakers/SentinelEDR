package pipeline

import (
	"context"
	"errors"

	"github.com/redis/go-redis/v9"
)

var errInvalidProducerConfig = errors.New("pipeline: invalid producer configuration")

// producerRedis 只暴露 Producer 的 XADD 能力，便于隔离 panic 并验证成功 ID。
type producerRedis interface {
	XAdd(context.Context, *redis.XAddArgs) *redis.StringCmd
}

// atomicProducerRedis 是生产批接收额外需要的单脚本能力。保持它与 legacy
// producerRedis 分离，使只测逐条 XADD 的受控 fake 不会被迫模拟 Lua。
type atomicProducerRedis interface {
	Eval(context.Context, string, []string, ...any) *redis.Cmd
}

func normalizeProducerStream(stream string) (string, error) {
	if stream == "" {
		stream = DefaultStream
	}
	if !validRedisName(stream, maxStreamNameBytes) {
		return "", errInvalidProducerConfig
	}
	return stream, nil
}

func callXAdd(ctx context.Context, rdb producerRedis, args *redis.XAddArgs) (id string, err error) {
	defer func() {
		if recover() != nil {
			id = ""
			err = errRedisOperation
		}
	}()
	id, err = rdb.XAdd(ctx, args).Result()
	if err != nil {
		return "", errRedisOperation
	}
	if !validStreamID(id, false) {
		return "", errInvalidRedisResult
	}
	return id, nil
}

func callAtomicBatchEval(ctx context.Context, rdb atomicProducerRedis, keys []string, args ...any) (result any, err error) {
	defer func() {
		if recover() != nil {
			result = nil
			err = errRedisOperation
		}
	}()
	if ctx == nil || rdb == nil {
		return nil, errRedisOperation
	}
	result, err = rdb.Eval(ctx, atomicBatchAcceptScript, keys, args...).Result()
	if err != nil {
		return nil, errRedisOperation
	}
	return result, nil
}
