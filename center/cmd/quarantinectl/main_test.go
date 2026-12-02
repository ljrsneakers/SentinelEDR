package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/storage"
)

const (
	testAgent       = "aaaaaaaa-1111-4a11-8b11-111111111111"
	testFingerprint = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testHMACKey     = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="
)

type fakeReplayStore struct {
	authErr     error
	panicAuth   bool
	closePanic  bool
	calls       int
	agent       string
	fingerprint string
}

func (s *fakeReplayStore) AuthorizeAgent(_ context.Context, agent, fingerprint string) error {
	s.calls++
	s.agent, s.fingerprint = agent, fingerprint
	if s.panicAuth {
		panic("authorization secret sentinel")
	}
	return s.authErr
}

func (s *fakeReplayStore) Close() {
	if s.closePanic {
		panic("store close secret sentinel")
	}
}

type fakeReplayExecutor struct {
	result     pipeline.QuarantineReplayResult
	err        error
	panicCall  bool
	closePanic bool
	calls      int
	id         string
	agent      string
}

func (r *fakeReplayExecutor) Replay(_ context.Context, id, agent string) (pipeline.QuarantineReplayResult, error) {
	r.calls++
	r.id, r.agent = id, agent
	if r.panicCall {
		panic("replayer secret sentinel")
	}
	return r.result, r.err
}

func (r *fakeReplayExecutor) Close() error {
	if r.closePanic {
		panic("replayer close secret sentinel")
	}
	return nil
}

type replayHarness struct {
	store        *fakeReplayStore
	replayer     *fakeReplayExecutor
	storeOpens   int
	replayOpens  int
	redisURL     string
	stream       string
	allowPlain   bool
	allowPGPlain bool
}

func (h *replayHarness) dependencies() replayDependencies {
	return replayDependencies{
		openStore: func(_ context.Context, _ string, _ *slog.Logger, dial storage.PostgresDialConfig) (replayAuthorizer, error) {
			h.storeOpens++
			h.allowPGPlain = dial.AllowPlaintext
			return h.store, nil
		},
		openReplayer: func(_ context.Context, url string, cfg pipeline.QuarantineReplayConfig,
			dial pipeline.RedisDialConfig,
		) (replayExecutor, error) {
			h.replayOpens++
			h.redisURL, h.stream, h.allowPlain = url, cfg.Stream, dial.AllowPlaintext
			return h.replayer, nil
		},
	}
}

func replayEnvironment(overrides map[string]string) func(string) string {
	values := map[string]string{
		"DATABASE_URL":             "postgres://configured",
		"POSTGRES_ALLOW_PLAINTEXT": "1",
		"REDIS_URL":                "redis://configured",
		"REDIS_ALLOW_PLAINTEXT":    "1",
		"EVENTS_STREAM":            pipeline.DefaultStream,
		"EVENTS_GROUP":             pipeline.DefaultGroup,
		"EVENTS_HMAC_ACTIVE_KID":   "active-v1",
		"EVENTS_HMAC_KEYS":         "active-v1:" + testHMACKey,
	}
	for key, value := range overrides {
		values[key] = value
	}
	return func(key string) string { return values[key] }
}

func replayArgs() []string {
	return []string{
		"-id", "1700000000000-1",
		"-agent", testAgent,
		"-fingerprint", testFingerprint,
		"-approve-unbound-source",
	}
}

func replayTestLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRunAuthorizesBeforeOpeningRedisAndReplaysExactIdentity(t *testing.T) {
	harness := &replayHarness{
		store: &fakeReplayStore{},
		replayer: &fakeReplayExecutor{result: pipeline.QuarantineReplayResult{
			StreamID: "1700000001000-0",
		}},
	}
	result, sourceID, err := run(context.Background(), replayArgs(), replayEnvironment(nil), replayTestLog(), harness.dependencies())
	if err != nil || result.StreamID != "1700000001000-0" || sourceID != "1700000000000-1" ||
		harness.storeOpens != 1 || harness.store.calls != 1 || harness.replayOpens != 1 ||
		harness.store.agent != testAgent || harness.store.fingerprint != testFingerprint ||
		harness.replayer.calls != 1 || harness.replayer.id != sourceID || harness.replayer.agent != testAgent ||
		harness.redisURL != "redis://configured" || harness.stream != pipeline.DefaultStream ||
		!harness.allowPlain || !harness.allowPGPlain {
		t.Fatalf("result=%+v source=%q err=%v harness=%+v", result, sourceID, err, harness)
	}
}

func TestRunSyntheticFactoryFailures(t *testing.T) {
	tests := []struct {
		name string
		deps replayDependencies
	}{
		{name: "store error", deps: replayDependencies{
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (replayAuthorizer, error) {
				return nil, errors.New("store factory secret sentinel")
			},
			openReplayer: func(context.Context, string, pipeline.QuarantineReplayConfig, pipeline.RedisDialConfig) (replayExecutor, error) {
				t.Fatal("Redis opened after store failure")
				return nil, nil
			},
		}},
		{name: "store panic", deps: replayDependencies{
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (replayAuthorizer, error) {
				panic("store factory secret sentinel")
			},
			openReplayer: func(context.Context, string, pipeline.QuarantineReplayConfig, pipeline.RedisDialConfig) (replayExecutor, error) {
				t.Fatal("Redis opened after store panic")
				return nil, nil
			},
		}},
		{name: "replayer error", deps: replayDependencies{
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (replayAuthorizer, error) {
				return &fakeReplayStore{}, nil
			},
			openReplayer: func(context.Context, string, pipeline.QuarantineReplayConfig, pipeline.RedisDialConfig) (replayExecutor, error) {
				return nil, errors.New("replayer factory secret sentinel")
			},
		}},
		{name: "replayer panic", deps: replayDependencies{
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (replayAuthorizer, error) {
				return &fakeReplayStore{}, nil
			},
			openReplayer: func(context.Context, string, pipeline.QuarantineReplayConfig, pipeline.RedisDialConfig) (replayExecutor, error) {
				panic("replayer factory secret sentinel")
			},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := run(context.Background(), replayArgs(), replayEnvironment(nil), replayTestLog(), test.deps); !errors.Is(err, errReplayFailed) || strings.Contains(err.Error(), "sentinel") {
				t.Fatalf("unsafe factory result: %v", err)
			}
		})
	}
}

func TestRunRejectsInvalidOrUnapprovedInputBeforeDependencies(t *testing.T) {
	tests := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{name: "approval missing", args: replayArgs()[:6]},
		{name: "bad source id", args: append([]string{}, replayArgs()...), env: nil},
		{name: "bad agent", args: []string{"-id", "1-0", "-agent", "bad", "-fingerprint", testFingerprint, "-approve-unbound-source"}},
		{name: "bad fingerprint", args: []string{"-id", "1-0", "-agent", testAgent, "-fingerprint", strings.ToUpper(testFingerprint), "-approve-unbound-source"}},
		{name: "missing database", args: replayArgs(), env: map[string]string{"DATABASE_URL": ""}},
		{name: "missing redis", args: replayArgs(), env: map[string]string{"REDIS_URL": ""}},
		{name: "bad hmac", args: replayArgs(), env: map[string]string{"EVENTS_HMAC_KEYS": "secret"}},
	}
	// 单独改写第一项有效参数，避免表定义里复制整组 flag。
	tests[1].args[1] = "01-0"
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := &replayHarness{store: &fakeReplayStore{}, replayer: &fakeReplayExecutor{}}
			if _, _, err := run(context.Background(), test.args, replayEnvironment(test.env), replayTestLog(), harness.dependencies()); !errors.Is(err, errReplayFailed) || harness.storeOpens != 0 || harness.replayOpens != 0 {
				t.Fatalf("err=%v store opens=%d replay opens=%d", err, harness.storeOpens, harness.replayOpens)
			}
		})
	}
}

func TestRunAuthorizationFailureOrPanicPerformsZeroRedis(t *testing.T) {
	stores := []*fakeReplayStore{
		{authErr: storage.ErrAgentUnauthorized},
		{authErr: storage.ErrNotFound},
		{authErr: errors.New("database secret sentinel")},
		{panicAuth: true},
	}
	for index, store := range stores {
		harness := &replayHarness{store: store, replayer: &fakeReplayExecutor{}}
		if _, _, err := run(context.Background(), replayArgs(), replayEnvironment(nil), replayTestLog(), harness.dependencies()); !errors.Is(err, errReplayFailed) || harness.replayOpens != 0 || harness.replayer.calls != 0 {
			t.Fatalf("case %d err=%v replay opens=%d calls=%d", index, err, harness.replayOpens, harness.replayer.calls)
		}
	}
}

func TestRunSyntheticDependencyFailuresAndClosePanics(t *testing.T) {
	tests := []struct {
		name      string
		store     *fakeReplayStore
		replayer  *fakeReplayExecutor
		wantError bool
	}{
		{name: "replay error", store: &fakeReplayStore{}, replayer: &fakeReplayExecutor{err: errors.New("redis secret sentinel")}, wantError: true},
		{name: "replay panic", store: &fakeReplayStore{}, replayer: &fakeReplayExecutor{panicCall: true}, wantError: true},
		{name: "malformed success", store: &fakeReplayStore{}, replayer: &fakeReplayExecutor{
			result: pipeline.QuarantineReplayResult{StreamID: "0-0"},
		}, wantError: true},
		{name: "close panic after success", store: &fakeReplayStore{closePanic: true}, replayer: &fakeReplayExecutor{
			result: pipeline.QuarantineReplayResult{StreamID: "2-0"}, closePanic: true,
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := &replayHarness{store: test.store, replayer: test.replayer}
			result, _, err := run(context.Background(), replayArgs(), replayEnvironment(nil), replayTestLog(), harness.dependencies())
			if test.wantError && !errors.Is(err, errReplayFailed) || !test.wantError && (err != nil || result.StreamID != "2-0") {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}
