package pipeline

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/redis/go-redis/v9"
)

func TestRedisOptionsUseBoundedVerifiedDefaults(t *testing.T) {
	opt, err := normalizeRedisOptions("rediss://user:p%40ss@redis.example:6380/7?protocol=3", RedisDialConfig{})
	if err != nil {
		t.Fatalf("normalizeRedisOptions: %v", err)
	}
	if opt.Network != "tcp" || opt.Addr != "redis.example:6380" || opt.DB != 7 ||
		opt.Username != "user" || opt.Password != "p@ss" || opt.Protocol != 3 {
		t.Fatalf("unexpected parsed options: %+v", opt)
	}
	if opt.PoolSize != defaultRedisPoolSize || opt.MaxActiveConns != defaultRedisPoolSize ||
		opt.MaxConcurrentDials != defaultRedisConcurrentDial || !opt.ContextTimeoutEnabled {
		t.Fatalf("unbounded defaults: pool=%d active=%d dials=%d context=%v",
			opt.PoolSize, opt.MaxActiveConns, opt.MaxConcurrentDials, opt.ContextTimeoutEnabled)
	}
	if opt.TLSConfig == nil || opt.TLSConfig.InsecureSkipVerify ||
		opt.TLSConfig.MinVersion < tls.VersionTLS12 || opt.TLSConfig.ServerName != "redis.example" {
		t.Fatalf("unsafe TLS options: %+v", opt.TLSConfig)
	}
}

func TestRedisOptionsAcceptDocumentedHardLimits(t *testing.T) {
	raw := "rediss://redis.example:6380?db=1024&client_name=worker&max_retries=5" +
		"&min_retry_backoff=1ms&max_retry_backoff=5s&dial_timeout=30s" +
		"&read_timeout=60s&write_timeout=30s&pool_timeout=60s" +
		"&pool_size=128&min_idle_conns=32&max_idle_conns=128" +
		"&max_active_conns=128&max_concurrent_dials=32" +
		"&conn_max_idle_time=24h&conn_max_lifetime=168h" +
		"&conn_max_lifetime_jitter=24h"
	opt, err := normalizeRedisOptions(raw, RedisDialConfig{})
	if err != nil {
		t.Fatalf("hard limits rejected: %v", err)
	}
	if opt.DB != maxRedisDB || opt.PoolSize != maxRedisPoolSize ||
		opt.MinIdleConns != maxRedisMinIdleConns || opt.MaxActiveConns != maxRedisActiveConns ||
		opt.MaxConcurrentDials != maxRedisConcurrentDials {
		t.Fatalf("hard limits changed: %+v", opt)
	}
}

func TestRedisOptionsRejectUnsafeURLAndResources(t *testing.T) {
	invalidUTF8 := "rediss://redis.example/" + string([]byte{0xff})
	tests := []struct {
		name string
		raw  string
		cfg  RedisDialConfig
	}{
		{name: "plaintext requires opt in", raw: "redis://redis:6379/0"},
		{name: "unix socket implicit trust", raw: "unix:///run/redis.sock"},
		{name: "uppercase scheme", raw: "REDISS://redis.example/0"},
		{name: "missing host", raw: "rediss:///0"},
		{name: "zero port", raw: "rediss://redis.example:0/0"},
		{name: "oversized port", raw: "rediss://redis.example:65536/0"},
		{name: "empty port", raw: "rediss://redis.example:/0"},
		{name: "noncanonical db", raw: "rediss://redis.example/00"},
		{name: "ambiguous path", raw: "rediss://redis.example/0/1"},
		{name: "db override", raw: "rediss://redis.example/1?db=2"},
		{name: "force query", raw: "rediss://redis.example/0?"},
		{name: "fragment", raw: "rediss://redis.example/0#secret"},
		{name: "encoded path", raw: "rediss://redis.example/%30"},
		{name: "invalid utf8", raw: invalidUTF8},
		{name: "raw control", raw: "rediss://redis.example/0\nsecret"},
		{name: "decoded password control", raw: "rediss://:pass%0Aword@redis.example/0"},
		{name: "decoded client control", raw: "rediss://redis.example/0?client_name=a%0Ab"},
		{name: "oversized url", raw: "rediss://redis.example/0?client_name=" + strings.Repeat("a", maxRedisURLBytes)},
		{name: "tls verification bypass", raw: "rediss://redis.example/0?skip_verify=true"},
		{name: "unknown option", raw: "rediss://redis.example/0?read_buffer_size=1048576"},
		{name: "duplicate option", raw: "rediss://redis.example/0?pool_size=8&pool_size=9"},
		{name: "pool amplification", raw: "rediss://redis.example/0?pool_size=129"},
		{name: "negative pool", raw: "rediss://redis.example/0?pool_size=-1"},
		{name: "idle amplification", raw: "rediss://redis.example/0?min_idle_conns=33"},
		{name: "idle exceeds pool", raw: "rediss://redis.example/0?pool_size=8&min_idle_conns=9"},
		{name: "active below pool", raw: "rediss://redis.example/0?pool_size=64&max_active_conns=32"},
		{name: "dial amplification", raw: "rediss://redis.example/0?max_concurrent_dials=33"},
		{name: "retry amplification", raw: "rediss://redis.example/0?max_retries=6"},
		{name: "disabled dial timeout", raw: "rediss://redis.example/0?dial_timeout=0"},
		{name: "disabled read timeout", raw: "rediss://redis.example/0?read_timeout=-1"},
		{name: "long read timeout", raw: "rediss://redis.example/0?read_timeout=61s"},
		{name: "reversed retry backoff", raw: "rediss://redis.example/0?min_retry_backoff=2s&max_retry_backoff=1s"},
		{name: "plaintext still validates", raw: "redis://redis:6379/0?pool_size=129", cfg: RedisDialConfig{AllowPlaintext: true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			opt, err := normalizeRedisOptions(test.raw, test.cfg)
			if opt != nil || !errors.Is(err, errInvalidRedisURL) {
				t.Fatalf("normalizeRedisOptions = (%+v,%v), want nil fixed error", opt, err)
			}
			if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "pass") {
				t.Fatalf("configuration failure leaked input: %v", err)
			}
		})
	}
}

func TestRedisPlaintextRequiresExplicitOptIn(t *testing.T) {
	opt, err := normalizeRedisOptions("redis://:password@redis:6379/0", RedisDialConfig{AllowPlaintext: true})
	if err != nil {
		t.Fatalf("explicit plaintext rejected: %v", err)
	}
	if opt.TLSConfig != nil || opt.Password != "password" {
		t.Fatalf("unexpected plaintext options: %+v", opt)
	}
}

type dialBoundaryClient struct {
	boundaryRedis
	boundaryProducerRedis
	pingFn  func(context.Context) *redis.StatusCmd
	closeFn func() error
}

func (c *dialBoundaryClient) Ping(ctx context.Context) *redis.StatusCmd {
	if c.pingFn != nil {
		return c.pingFn(ctx)
	}
	return redis.NewStatusResult("PONG", nil)
}

func (c *dialBoundaryClient) Close() error {
	if c.closeFn != nil {
		return c.closeFn()
	}
	return nil
}

func TestRedisDialRejectsBeforeClientCreation(t *testing.T) {
	calls := 0
	client, err := dialWithFactory(context.Background(), "redis://:secret@redis:6379/0", RedisDialConfig{},
		func(*redis.Options) ownedRedisClient {
			calls++
			return &dialBoundaryClient{}
		})
	if client != nil || !errors.Is(err, errInvalidRedisURL) || calls != 0 {
		t.Fatalf("dialWithFactory = (%v,%v), calls=%d; want pre-client rejection", client, err, calls)
	}
}

func TestRedisDialLifecycleFailuresAreSynthetic(t *testing.T) {
	const secret = "redis-lifecycle-secret-sentinel"
	validURL := "redis://redis:6379/0"
	cfg := RedisDialConfig{AllowPlaintext: true}
	tests := []struct {
		name    string
		ctx     context.Context
		factory redisClientFactory
	}{
		{name: "nil context", ctx: nil, factory: func(*redis.Options) ownedRedisClient { return &dialBoundaryClient{} }},
		{name: "cancelled context", ctx: cancelledContext(), factory: func(*redis.Options) ownedRedisClient { return &dialBoundaryClient{} }},
		{name: "factory panic", ctx: context.Background(), factory: func(*redis.Options) ownedRedisClient { panic(secret) }},
		{name: "nil client", ctx: context.Background(), factory: func(*redis.Options) ownedRedisClient { return nil }},
		{name: "ping error", ctx: context.Background(), factory: func(*redis.Options) ownedRedisClient {
			return &dialBoundaryClient{pingFn: func(context.Context) *redis.StatusCmd {
				return redis.NewStatusResult("", errors.New(secret))
			}}
		}},
		{name: "ping panic", ctx: context.Background(), factory: func(*redis.Options) ownedRedisClient {
			return &dialBoundaryClient{pingFn: func(context.Context) *redis.StatusCmd { panic(secret) }}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, err := dialWithFactory(test.ctx, validURL, cfg, test.factory)
			if client != nil || !errors.Is(err, errRedisDial) || strings.Contains(err.Error(), secret) {
				t.Fatalf("unsafe dial result = (%v,%v)", client, err)
			}
		})
	}
}

func TestRedisCloseFailuresAreSynthetic(t *testing.T) {
	const secret = "redis-close-secret-sentinel"
	tests := []struct {
		name    string
		closeFn func() error
	}{
		{name: "error", closeFn: func() error { return errors.New(secret) }},
		{name: "panic", closeFn: func() error { panic(secret) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := closeRedis(&dialBoundaryClient{closeFn: test.closeFn})
			if !errors.Is(err, errRedisClose) || strings.Contains(err.Error(), secret) {
				t.Fatalf("unsafe close error: %v", err)
			}
		})
	}
}

func cancelledContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}
