package pipeline

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/model"
)

var (
	errInvalidRedisURL = errors.New("pipeline: invalid redis configuration")
	errRedisDial       = errors.New("pipeline: redis unavailable")
	errRedisClose      = errors.New("pipeline: redis close failed")
)

// Producer publishes accepted events onto the raw-event stream. It implements
// both ingest.Sink and ingest.AtomicBatchAcceptor structurally. Production ingest
// uses AcceptBatch so the durable cursor and XADD share one Redis script; Ingest
// remains the compatibility Sink method for focused pipeline tests and callers
// that do not need the HTTP ACK cursor contract.
type Producer struct {
	rdb       producerRedis
	stream    string
	auth      *EnvelopeAuth
	configErr error

	// owned is the client to Close when this Producer dialed its own connection
	// (via NewProducerFromURL). nil when the client was injected (tests).
	owned redisCloser
}

// NewProducer 封装已有 Redis 客户端。配置错误在首次 Ingest 前失败关闭。
func NewProducer(rdb producerRedis, stream string, auths ...*EnvelopeAuth) *Producer {
	auth := processEnvelopeAuth
	if len(auths) == 1 {
		auth = auths[0]
	} else if len(auths) > 1 {
		auth = nil
	}
	normalized, configErr := normalizeProducerStream(stream)
	if rdb == nil || !auth.valid() {
		configErr = errInvalidProducerConfig
	}
	return &Producer{rdb: rdb, stream: normalized, auth: auth, configErr: configErr}
}

// NewProducerFromURL dials redis from a URL (redis://[:pass@]host:port/db),
// pings to fail fast on a misconfiguration, and returns a Producer that owns and
// closes the connection.
func NewProducerFromURL(ctx context.Context, url, stream string, auth *EnvelopeAuth, cfg RedisDialConfig) (*Producer, error) {
	normalized, err := normalizeProducerStream(stream)
	if err != nil || !auth.valid() {
		return nil, errInvalidProducerConfig
	}
	client, err := dial(ctx, url, cfg)
	if err != nil {
		return nil, err
	}
	p := NewProducer(client, normalized, auth)
	p.owned = client
	return p, nil
}

// Stream returns the stream key this producer writes to.
func (p *Producer) Stream() string { return p.stream }

// Ingest publishes each event as one stream entry carrying the agent id, the
// event JSON and the ingest timestamp. Making this the Sink method (rather than
// a distinct Publish) lets a *Producer be handed straight to ingest.NewServer.
//
// A marshal or XADD failure is returned to the caller. This compatibility path
// can partially publish；production Server must select AcceptBatch instead，
// letting durable cursor dedup absorb reconnects and cross-instance races.
func (p *Producer) Ingest(ctx context.Context, agentID string, events []model.Event) error {
	if p == nil || p.configErr != nil || p.rdb == nil {
		return errInvalidProducerConfig
	}
	payloads, err := encodeProducerBatch(agentID, events)
	if err != nil {
		return err
	}
	ingestedAt := time.Now().UTC().Format(time.RFC3339Nano)
	ids := make(map[string]struct{}, len(events))
	for i := range events {
		kid, mac, ok := p.auth.sign(p.stream, agentID, string(payloads[i]), ingestedAt)
		if !ok {
			return errInvalidProducerConfig
		}
		args := &redis.XAddArgs{
			Stream: p.stream,
			Values: map[string]any{
				"agent_id": agentID,
				"event":    payloads[i],
				"ts":       ingestedAt,
				"sig_v":    envelopeVersion,
				"kid":      kid,
				"mac":      mac,
			},
		}
		id, err := callXAdd(ctx, p.rdb, args)
		if err != nil {
			return err
		}
		if _, exists := ids[id]; exists {
			return errInvalidRedisResult
		}
		ids[id] = struct{}{}
	}
	return nil
}

// Close releases the redis connection when this Producer owns it.
func (p *Producer) Close() error {
	if p.owned != nil {
		return closeRedis(p.owned)
	}
	return nil
}

type redisCloser interface {
	Close() error
}

type ownedRedisClient interface {
	producerRedis
	consumerRedis
	redisCloser
	Ping(context.Context) *redis.StatusCmd
}

type redisClientFactory func(*redis.Options) ownedRedisClient

// dial 在共享配置边界后创建并验证 Redis 客户端。
func dial(ctx context.Context, url string, cfg RedisDialConfig) (ownedRedisClient, error) {
	return dialWithFactory(ctx, url, cfg, func(opt *redis.Options) ownedRedisClient {
		return redis.NewClient(opt)
	})
}

func dialWithFactory(ctx context.Context, url string, cfg RedisDialConfig, factory redisClientFactory) (ownedRedisClient, error) {
	if ctx == nil || ctx.Err() != nil || factory == nil {
		return nil, errRedisDial
	}
	opt, err := normalizeRedisOptions(url, cfg)
	if err != nil {
		return nil, errInvalidRedisURL
	}
	client, ok := callRedisClientFactory(factory, opt)
	if !ok || client == nil {
		return nil, errRedisDial
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if !callRedisPing(pingCtx, client) {
		_ = closeRedis(client)
		return nil, errRedisDial
	}
	return client, nil
}

func callRedisClientFactory(factory redisClientFactory, opt *redis.Options) (client ownedRedisClient, ok bool) {
	defer func() {
		if recover() != nil {
			client = nil
			ok = false
		}
	}()
	return factory(opt), true
}

func callRedisPing(ctx context.Context, client ownedRedisClient) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return client.Ping(ctx).Err() == nil
}

func closeRedis(client redisCloser) (err error) {
	defer func() {
		if recover() != nil {
			err = errRedisClose
		}
	}()
	if err := client.Close(); err != nil {
		return errRedisClose
	}
	return nil
}
