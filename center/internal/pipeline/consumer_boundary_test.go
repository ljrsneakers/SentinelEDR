package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

type boundaryRedis struct {
	mu sync.Mutex

	groupCalls int
	group      func(context.Context, string, string, string) *redis.StatusCmd
	read       func(context.Context, *redis.XReadGroupArgs) *redis.XStreamSliceCmd
	claim      func(context.Context, *redis.XAutoClaimArgs) *redis.XAutoClaimCmd
	eval       func(context.Context, string, []string, ...any) *redis.Cmd
}

func (f *boundaryRedis) XGroupCreateMkStream(ctx context.Context, stream, group, start string) *redis.StatusCmd {
	f.mu.Lock()
	f.groupCalls++
	f.mu.Unlock()
	if f.group != nil {
		return f.group(ctx, stream, group, start)
	}
	return redis.NewStatusResult("OK", nil)
}

func (f *boundaryRedis) XReadGroup(ctx context.Context, args *redis.XReadGroupArgs) *redis.XStreamSliceCmd {
	if f.read != nil {
		return f.read(ctx, args)
	}
	return redis.NewXStreamSliceCmdResult(nil, redis.Nil)
}

func (f *boundaryRedis) XAutoClaim(ctx context.Context, args *redis.XAutoClaimArgs) *redis.XAutoClaimCmd {
	if f.claim != nil {
		return f.claim(ctx, args)
	}
	return autoClaimResult(nil, "0-0", nil)
}

func (f *boundaryRedis) Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	if f.eval != nil {
		return f.eval(ctx, script, keys, args...)
	}
	switch script {
	case refreshLeaseScript:
		if len(args) != 3 {
			return redis.NewCmdResult(nil, errors.New("invalid test arguments"))
		}
		id, ok := args[2].(string)
		if !ok {
			return redis.NewCmdResult(nil, errors.New("invalid test id"))
		}
		return redis.NewCmdResult([]any{int64(1), id}, nil)
	case ackOwnedScript:
		if len(args) != 3 {
			return redis.NewCmdResult(nil, errors.New("invalid test arguments"))
		}
		return redis.NewCmdResult(int64(1), nil)
	case quarantineUnknownScript:
		if len(args) != 4 {
			return redis.NewCmdResult(nil, errors.New("invalid test arguments"))
		}
		return redis.NewCmdResult([]any{int64(1), int64(1)}, nil)
	case cleanupCurrentConsumerScript:
		if len(args) != 2 {
			return redis.NewCmdResult(nil, errors.New("invalid test arguments"))
		}
		return redis.NewCmdResult(int64(1), nil)
	default:
		return redis.NewCmdResult(nil, errors.New("unexpected test script"))
	}
}

func autoClaimResult(messages []redis.XMessage, next string, err error) *redis.XAutoClaimCmd {
	cmd := redis.NewXAutoClaimCmd(context.Background())
	cmd.SetVal(messages, next)
	cmd.SetErr(err)
	return cmd
}

func TestConsumerRejectsUnsafeConfigBeforeRedis(t *testing.T) {
	tests := []struct {
		name string
		cfg  ConsumerConfig
	}{
		{name: "missing consumer", cfg: ConsumerConfig{}},
		{name: "too many workers", cfg: ConsumerConfig{Consumer: "worker", Concurrency: maxConsumerWorkers + 1}},
		{name: "oversized batch", cfg: ConsumerConfig{Consumer: "worker", Batch: maxConsumerBatch + 1}},
		{name: "negative batch", cfg: ConsumerConfig{Consumer: "worker", Batch: -1}},
		{name: "long block", cfg: ConsumerConfig{Consumer: "worker", Block: 31 * time.Second}},
		{name: "short min idle", cfg: ConsumerConfig{Consumer: "worker", MinIdle: time.Millisecond}},
		{name: "control in group", cfg: ConsumerConfig{Consumer: "worker", Group: "group\nsecret"}},
		{name: "oversized name", cfg: ConsumerConfig{Consumer: strings.Repeat("x", maxConsumerNameBytes+1)}},
		{name: "same quarantine stream", cfg: ConsumerConfig{Consumer: "worker", Stream: "same", QuarantineStream: "same"}},
		{name: "short unknown grace", cfg: ConsumerConfig{Consumer: "worker", UnknownAgentGrace: time.Minute}},
		{name: "long unknown grace", cfg: ConsumerConfig{Consumer: "worker", UnknownAgentGrace: 8 * 24 * time.Hour}},
		{name: "single unknown delivery", cfg: ConsumerConfig{Consumer: "worker", UnknownAgentDeliveries: 1}},
		{name: "too many unknown deliveries", cfg: ConsumerConfig{Consumer: "worker", UnknownAgentDeliveries: maxUnknownDeliveries + 1}},
		{name: "control in quarantine", cfg: ConsumerConfig{Consumer: "worker", QuarantineStream: "events:\nsecret"}},
		{name: "short retention", cfg: ConsumerConfig{Consumer: "worker", StreamRetention: minStreamRetention - time.Second}},
		{name: "long retention", cfg: ConsumerConfig{Consumer: "worker", StreamRetention: maxStreamRetention + time.Second}},
		{name: "fractional retention", cfg: ConsumerConfig{Consumer: "worker", StreamRetention: minStreamRetention + time.Nanosecond}},
		{name: "short trim interval", cfg: ConsumerConfig{Consumer: "worker", TrimInterval: minTrimInterval - time.Second}},
		{name: "long trim interval", cfg: ConsumerConfig{Consumer: "worker", TrimInterval: maxTrimInterval + time.Second}},
		{name: "fractional trim interval", cfg: ConsumerConfig{Consumer: "worker", TrimInterval: minTrimInterval + time.Nanosecond}},
		{name: "negative trim batch", cfg: ConsumerConfig{Consumer: "worker", TrimBatch: -1}},
		{name: "oversized trim batch", cfg: ConsumerConfig{Consumer: "worker", TrimBatch: maxTrimBatch + 1}},
		{name: "short consumer cleanup idle", cfg: ConsumerConfig{Consumer: "worker", ConsumerCleanupIdle: minConsumerCleanupIdle - time.Second}},
		{name: "long consumer cleanup idle", cfg: ConsumerConfig{Consumer: "worker", ConsumerCleanupIdle: maxConsumerCleanupIdle + time.Second}},
		{name: "fractional consumer cleanup idle", cfg: ConsumerConfig{Consumer: "worker", ConsumerCleanupIdle: minConsumerCleanupIdle + time.Nanosecond}},
		{name: "short consumer cleanup interval", cfg: ConsumerConfig{Consumer: "worker", ConsumerCleanupInterval: minConsumerCleanupInterval - time.Second}},
		{name: "long consumer cleanup interval", cfg: ConsumerConfig{Consumer: "worker", ConsumerCleanupInterval: maxConsumerCleanupInterval + time.Second}},
		{name: "fractional consumer cleanup interval", cfg: ConsumerConfig{Consumer: "worker", ConsumerCleanupInterval: minConsumerCleanupInterval + time.Nanosecond}},
		{name: "negative consumer cleanup batch", cfg: ConsumerConfig{Consumer: "worker", ConsumerCleanupBatch: -1}},
		{name: "oversized consumer cleanup batch", cfg: ConsumerConfig{Consumer: "worker", ConsumerCleanupBatch: maxConsumerCleanupBatch + 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &boundaryRedis{}
			consumer := NewConsumer(fake, tt.cfg, nil)
			if err := consumer.EnsureGroup(context.Background()); !errors.Is(err, errInvalidConsumerConfig) {
				t.Fatalf("EnsureGroup error = %v, want fixed config error", err)
			}
			if fake.groupCalls != 0 {
				t.Fatalf("Redis called %d times for rejected config", fake.groupCalls)
			}
		})
	}
}

func TestConsumerAcceptsDocumentedHardLimits(t *testing.T) {
	fake := &boundaryRedis{}
	consumer := NewConsumer(fake, ConsumerConfig{
		Consumer:                strings.Repeat("c", maxConsumerNameBytes),
		Stream:                  strings.Repeat("s", maxStreamNameBytes),
		Group:                   strings.Repeat("g", maxGroupNameBytes),
		Block:                   30 * time.Second,
		Batch:                   maxConsumerBatch,
		MinIdle:                 24 * time.Hour,
		Concurrency:             maxConsumerWorkers,
		QuarantineStream:        strings.Repeat("q", maxStreamNameBytes),
		UnknownAgentGrace:       maxUnknownAgentGrace,
		UnknownAgentDeliveries:  maxUnknownDeliveries,
		StreamRetention:         maxStreamRetention,
		TrimInterval:            maxTrimInterval,
		TrimBatch:               maxTrimBatch,
		ConsumerCleanupIdle:     maxConsumerCleanupIdle,
		ConsumerCleanupInterval: maxConsumerCleanupInterval,
		ConsumerCleanupBatch:    maxConsumerCleanupBatch,
	}, nil)
	if err := consumer.EnsureGroup(context.Background()); err != nil {
		t.Fatalf("EnsureGroup at limits: %v", err)
	}
	if fake.groupCalls != 1 {
		t.Fatalf("group calls = %d, want 1", fake.groupCalls)
	}
}

func TestConsumerFromURLRejectsConfigBeforeDial(t *testing.T) {
	consumer, err := NewConsumerFromURL(context.Background(), "redis://:credential@127.0.0.1:1/0", ConsumerConfig{}, RedisDialConfig{AllowPlaintext: true}, nil)
	if consumer != nil || !errors.Is(err, errInvalidConsumerConfig) {
		t.Fatalf("NewConsumerFromURL = (%v, %v), want fixed config error before dial", consumer, err)
	}
}

func TestGroupAndLoggerPanicsAreContained(t *testing.T) {
	fake := &boundaryRedis{group: func(context.Context, string, string, string) *redis.StatusCmd {
		panic("redis-group-secret")
	}}
	consumer := NewConsumer(fake, ConsumerConfig{Consumer: "worker"}, slog.New(panicSlogHandler{}))
	if err := consumer.EnsureGroup(context.Background()); !errors.Is(err, errRedisOperation) {
		t.Fatalf("group panic error = %v, want fixed operation error", err)
	}
	consumer.logMessage(slog.LevelInfo, "must not escape")
}

func TestOnlyCanonicalBusyGroupErrorIsIgnored(t *testing.T) {
	tests := []struct {
		name    string
		message string
		wantErr bool
	}{
		{name: "redis busy group", message: "BUSYGROUP Consumer Group name already exists"},
		{name: "embedded marker", message: "upstream failure mentioning BUSYGROUP secret", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &boundaryRedis{group: func(context.Context, string, string, string) *redis.StatusCmd {
				return redis.NewStatusResult("", errTest(tt.message))
			}}
			consumer := NewConsumer(fake, ConsumerConfig{Consumer: "worker"}, nil)
			err := consumer.EnsureGroup(context.Background())
			if tt.wantErr != errors.Is(err, errRedisOperation) {
				t.Fatalf("EnsureGroup error = %v, wantErr=%v", err, tt.wantErr)
			}
		})
	}
}

func TestInvalidRedisURLIsSynthetic(t *testing.T) {
	const secret = "redis-url-secret-sentinel"
	client, err := dial(context.Background(), "://"+secret, RedisDialConfig{})
	if client != nil || !errors.Is(err, errInvalidRedisURL) || strings.Contains(err.Error(), secret) {
		t.Fatalf("dial = (%v, %v), want fixed URL error", client, err)
	}
}

func TestReadMessagesRejectsUntrustedSuccessValues(t *testing.T) {
	tests := []struct {
		name   string
		batch  int64
		result []redis.XStream
	}{
		{name: "extra stream", batch: 2, result: []redis.XStream{{Stream: DefaultStream}, {Stream: "other"}}},
		{name: "wrong stream", batch: 2, result: []redis.XStream{{Stream: "other"}}},
		{name: "over batch", batch: 1, result: []redis.XStream{{Stream: DefaultStream, Messages: []redis.XMessage{{ID: "1-0"}, {ID: "2-0"}}}}},
		{name: "duplicate id", batch: 2, result: []redis.XStream{{Stream: DefaultStream, Messages: []redis.XMessage{{ID: "1-0"}, {ID: "1-0"}}}}},
		{name: "zero id", batch: 2, result: []redis.XStream{{Stream: DefaultStream, Messages: []redis.XMessage{{ID: "0-0"}}}}},
		{name: "noncanonical id", batch: 2, result: []redis.XStream{{Stream: DefaultStream, Messages: []redis.XMessage{{ID: "01-0"}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &boundaryRedis{read: func(context.Context, *redis.XReadGroupArgs) *redis.XStreamSliceCmd {
				return redis.NewXStreamSliceCmdResult(tt.result, nil)
			}}
			consumer := NewConsumer(fake, ConsumerConfig{Consumer: "worker", Batch: tt.batch}, nil)
			if _, err := consumer.readMessages(context.Background()); !errors.Is(err, errInvalidRedisResult) {
				t.Fatalf("readMessages error = %v, want fixed result error", err)
			}
		})
	}
}

func TestReclaimCursorAdvancesAndWraps(t *testing.T) {
	var starts []string
	call := 0
	fake := &boundaryRedis{claim: func(_ context.Context, args *redis.XAutoClaimArgs) *redis.XAutoClaimCmd {
		starts = append(starts, args.Start)
		call++
		if call == 1 {
			return autoClaimResult(nil, "100-0", nil)
		}
		return autoClaimResult([]redis.XMessage{{ID: "101-0"}}, "0-0", nil)
	}}
	consumer := NewConsumer(fake, ConsumerConfig{Consumer: "worker"}, nil)
	first, err := consumer.reclaimMessages(context.Background())
	if err != nil || len(first) != 0 {
		t.Fatalf("first reclaim = (%v, %v), want empty success", first, err)
	}
	second, err := consumer.reclaimMessages(context.Background())
	if err != nil || len(second) != 1 || second[0].ID != "101-0" {
		t.Fatalf("second reclaim = (%v, %v), want later PEL entry", second, err)
	}
	want := []string{"0-0", "100-0"}
	if len(starts) != len(want) || starts[0] != want[0] || starts[1] != want[1] {
		t.Fatalf("XAUTOCLAIM starts = %v, want %v", starts, want)
	}
	if consumer.reclaimNext != "0-0" {
		t.Fatalf("cursor after completed scan = %q, want wrap to 0-0", consumer.reclaimNext)
	}
}

func TestReclaimRejectsBadCursorWithoutAdvancing(t *testing.T) {
	fake := &boundaryRedis{claim: func(context.Context, *redis.XAutoClaimArgs) *redis.XAutoClaimCmd {
		return autoClaimResult(nil, "secret\ninvalid", nil)
	}}
	consumer := NewConsumer(fake, ConsumerConfig{Consumer: "worker"}, nil)
	if _, err := consumer.reclaimMessages(context.Background()); !errors.Is(err, errInvalidRedisResult) {
		t.Fatalf("reclaim error = %v, want fixed result error", err)
	}
	if consumer.reclaimNext != "0-0" {
		t.Fatalf("invalid result advanced cursor to %q", consumer.reclaimNext)
	}
}

func TestRedisErrorsAreSynthetic(t *testing.T) {
	const secret = "redis-error-secret-sentinel"
	fake := &boundaryRedis{
		read: func(context.Context, *redis.XReadGroupArgs) *redis.XStreamSliceCmd {
			return redis.NewXStreamSliceCmdResult(nil, errTest(secret))
		},
		claim: func(context.Context, *redis.XAutoClaimArgs) *redis.XAutoClaimCmd {
			return autoClaimResult(nil, "", errTest(secret))
		},
	}
	consumer := NewConsumer(fake, ConsumerConfig{Consumer: "worker"}, nil)
	if _, err := consumer.readMessages(context.Background()); !errors.Is(err, errRedisOperation) || strings.Contains(err.Error(), secret) {
		t.Fatalf("read error was not synthetic: %v", err)
	}
	if _, err := consumer.reclaimMessages(context.Background()); !errors.Is(err, errRedisOperation) || strings.Contains(err.Error(), secret) {
		t.Fatalf("reclaim error was not synthetic: %v", err)
	}
}

func TestAckHasDetachedDeadlineAndContainsFailure(t *testing.T) {
	fake := &boundaryRedis{eval: func(ctx context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
		<-ctx.Done()
		return redis.NewCmdResult(nil, ctx.Err())
	}}
	consumer := NewConsumer(fake, ConsumerConfig{Consumer: "worker"}, nil)
	consumer.ackTimeout = 20 * time.Millisecond

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	consumer.ack(cancelled, "1-0")
	if elapsed := time.Since(started); elapsed < 15*time.Millisecond || elapsed > time.Second {
		t.Fatalf("detached ACK elapsed %v, want bounded timeout", elapsed)
	}
}

func TestRedisPanicsAreSynthetic(t *testing.T) {
	fake := &boundaryRedis{
		read: func(context.Context, *redis.XReadGroupArgs) *redis.XStreamSliceCmd {
			panic("redis-read-secret")
		},
		claim: func(context.Context, *redis.XAutoClaimArgs) *redis.XAutoClaimCmd {
			panic("redis-claim-secret")
		},
		eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			panic("redis-ack-secret")
		},
	}
	consumer := NewConsumer(fake, ConsumerConfig{Consumer: "worker"}, nil)
	if _, err := consumer.readMessages(context.Background()); !errors.Is(err, errRedisOperation) {
		t.Fatalf("read panic error = %v", err)
	}
	if _, err := consumer.reclaimMessages(context.Background()); !errors.Is(err, errRedisOperation) {
		t.Fatalf("claim panic error = %v", err)
	}
	consumer.ack(context.Background(), "1-0")
}

func TestRefreshLeaseValidatesUntrustedSuccessValues(t *testing.T) {
	tests := []struct {
		name     string
		result   any
		wantLost bool
	}{
		{name: "owner lost", result: []any{int64(0)}, wantLost: true},
		{name: "wrong id", result: []any{int64(1), "2-0"}},
		{name: "missing id", result: []any{int64(1)}},
		{name: "extra lost field", result: []any{int64(0), "1-0"}},
		{name: "script invariant", result: []any{int64(-1)}},
		{name: "wrong status type", result: []any{"1", "1-0"}},
		{name: "wrong envelope", result: int64(1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &boundaryRedis{eval: func(context.Context, string, []string, ...any) *redis.Cmd {
				return redis.NewCmdResult(tt.result, nil)
			}}
			renewed, err := callRefreshLease(context.Background(), fake, DefaultStream, DefaultGroup, "worker", "1-0")
			if tt.wantLost {
				if renewed || err != nil {
					t.Fatalf("refresh = (%v,%v), want clean owner loss", renewed, err)
				}
				return
			}
			if renewed || !errors.Is(err, errInvalidRedisResult) {
				t.Fatalf("refresh = (%v,%v), want fixed invalid result", renewed, err)
			}
		})
	}
}

func TestRefreshAndOwnedAckFailuresAreSynthetic(t *testing.T) {
	const secret = "lease-boundary-secret-sentinel"
	tests := []struct {
		name string
		eval func(context.Context, string, []string, ...any) *redis.Cmd
	}{
		{name: "error", eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult(nil, errTest(secret))
		}},
		{name: "panic", eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			panic(secret)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &boundaryRedis{eval: tt.eval}
			if renewed, err := callRefreshLease(context.Background(), fake, DefaultStream, DefaultGroup, "worker", "1-0"); renewed || !errors.Is(err, errRedisOperation) || strings.Contains(err.Error(), secret) {
				t.Fatalf("unsafe refresh result = (%v,%v)", renewed, err)
			}
			if err := callAck(context.Background(), fake, DefaultStream, DefaultGroup, "worker", "1-0"); !errors.Is(err, errRedisOperation) || strings.Contains(err.Error(), secret) {
				t.Fatalf("unsafe ACK result: %v", err)
			}
		})
	}
}

func TestOwnedAckRejectsMissingOrMalformedSuccess(t *testing.T) {
	for _, result := range []any{int64(0), int64(-1), int64(2), "1", []any{int64(1)}} {
		fake := &boundaryRedis{eval: func(context.Context, string, []string, ...any) *redis.Cmd {
			return redis.NewCmdResult(result, nil)
		}}
		if err := callAck(context.Background(), fake, DefaultStream, DefaultGroup, "worker", "1-0"); !errors.Is(err, errInvalidRedisResult) {
			t.Fatalf("ACK result %#v error = %v, want fixed invalid result", result, err)
		}
	}
}

type panicSlogHandler struct{}

func (panicSlogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (panicSlogHandler) Handle(context.Context, slog.Record) error {
	panic("log-handler-secret")
}
func (panicSlogHandler) WithAttrs([]slog.Attr) slog.Handler { return panicSlogHandler{} }
func (panicSlogHandler) WithGroup(string) slog.Handler      { return panicSlogHandler{} }
