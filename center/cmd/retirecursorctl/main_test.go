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
	testRetiredAgent = "aaaaaaaa-1111-4a11-8b11-111111111111"
	testFingerprint  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

type fakeRetirementStore struct {
	err         error
	panicVerify bool
	closePanic  bool
	calls       int
	agent       string
	fingerprint string
}

func (s *fakeRetirementStore) VerifyRetiredAgent(_ context.Context, agentID, fingerprint string) error {
	s.calls++
	s.agent, s.fingerprint = agentID, fingerprint
	if s.panicVerify {
		panic("retirement database secret sentinel")
	}
	return s.err
}

func (s *fakeRetirementStore) Close() {
	if s.closePanic {
		panic("retirement store close secret sentinel")
	}
}

type fakeRetirementExecutor struct {
	result     pipeline.CursorRetirementResult
	err        error
	panicCall  bool
	closePanic bool
	calls      int
	agent      string
}

func (r *fakeRetirementExecutor) Retire(_ context.Context, agentID string) (pipeline.CursorRetirementResult, error) {
	r.calls++
	r.agent = agentID
	if r.panicCall {
		panic("retirement redis secret sentinel")
	}
	return r.result, r.err
}

func (r *fakeRetirementExecutor) Close() error {
	if r.closePanic {
		panic("retirement close secret sentinel")
	}
	return nil
}

type retirementHarness struct {
	store        *fakeRetirementStore
	retirer      *fakeRetirementExecutor
	storeOpens   int
	retirerOpens int
	redisURL     string
	stream       string
	allowPlain   bool
	allowPGPlain bool
}

func (h *retirementHarness) dependencies() retirementDependencies {
	return retirementDependencies{
		openStore: func(_ context.Context, _ string, _ *slog.Logger, dial storage.PostgresDialConfig) (retirementVerifier, error) {
			h.storeOpens++
			h.allowPGPlain = dial.AllowPlaintext
			return h.store, nil
		},
		openRetirer: func(_ context.Context, redisURL, stream string,
			dial pipeline.RedisDialConfig,
		) (retirementExecutor, error) {
			h.retirerOpens++
			h.redisURL, h.stream, h.allowPlain = redisURL, stream, dial.AllowPlaintext
			return h.retirer, nil
		},
	}
}

func retirementEnvironment(overrides map[string]string) func(string) string {
	values := map[string]string{
		"DATABASE_URL":             "postgres://configured",
		"POSTGRES_ALLOW_PLAINTEXT": "1",
		"REDIS_URL":                "redis://configured",
		"REDIS_ALLOW_PLAINTEXT":    "1",
		"EVENTS_STREAM":            pipeline.DefaultStream,
	}
	for key, value := range overrides {
		values[key] = value
	}
	return func(key string) string { return values[key] }
}

func retirementArgs() []string {
	return []string{
		"-agent", testRetiredAgent,
		"-fingerprint", testFingerprint,
		"-approve-permanent-retirement",
		"-approve-ingest-quiesced",
	}
}

func retirementTestLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRunVerifiesRetirementBeforeOpeningRedis(t *testing.T) {
	harness := &retirementHarness{
		store:   &fakeRetirementStore{},
		retirer: &fakeRetirementExecutor{result: pipeline.CursorRetirementResult{Deleted: true, LastSequence: 42}},
	}
	result, agentID, err := run(context.Background(), retirementArgs(), retirementEnvironment(nil),
		retirementTestLog(), harness.dependencies())
	if err != nil || !result.Deleted || result.LastSequence != 42 || agentID != testRetiredAgent ||
		harness.storeOpens != 1 || harness.store.calls != 1 || harness.retirerOpens != 1 ||
		harness.store.agent != testRetiredAgent || harness.store.fingerprint != testFingerprint ||
		harness.retirer.calls != 1 || harness.retirer.agent != testRetiredAgent ||
		harness.redisURL != "redis://configured" || harness.stream != pipeline.DefaultStream ||
		!harness.allowPlain || !harness.allowPGPlain {
		t.Fatalf("result=%+v agent=%q err=%v harness=%+v", result, agentID, err, harness)
	}
}

func TestRunRejectsInvalidOrUnapprovedInputBeforeDependencies(t *testing.T) {
	tests := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{name: "permanent approval missing", args: retirementArgs()[:4]},
		{name: "quiescence approval missing", args: retirementArgs()[:5]},
		{name: "bad agent", args: []string{"-agent", "bad", "-fingerprint", testFingerprint, "-approve-permanent-retirement", "-approve-ingest-quiesced"}},
		{name: "bad fingerprint", args: []string{"-agent", testRetiredAgent, "-fingerprint", strings.ToUpper(testFingerprint), "-approve-permanent-retirement", "-approve-ingest-quiesced"}},
		{name: "missing database", args: retirementArgs(), env: map[string]string{"DATABASE_URL": ""}},
		{name: "missing redis", args: retirementArgs(), env: map[string]string{"REDIS_URL": ""}},
	}
	// quiesced-only 保留停流确认但去掉永久退役确认。
	tests[0].args = []string{"-agent", testRetiredAgent, "-fingerprint", testFingerprint, "-approve-ingest-quiesced"}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := &retirementHarness{store: &fakeRetirementStore{}, retirer: &fakeRetirementExecutor{}}
			if _, _, err := run(context.Background(), test.args, retirementEnvironment(test.env),
				retirementTestLog(), harness.dependencies()); !errors.Is(err, errCursorRetirementFailed) ||
				harness.storeOpens != 0 || harness.retirerOpens != 0 {
				t.Fatalf("err=%v store=%d redis=%d", err, harness.storeOpens, harness.retirerOpens)
			}
		})
	}
}

func TestRunRetirementVerificationFailuresPerformZeroRedis(t *testing.T) {
	stores := []*fakeRetirementStore{
		{err: storage.ErrAgentUnauthorized},
		{err: storage.ErrNotFound},
		{err: errors.New("database secret sentinel")},
		{panicVerify: true},
	}
	for index, store := range stores {
		harness := &retirementHarness{store: store, retirer: &fakeRetirementExecutor{}}
		if _, _, err := run(context.Background(), retirementArgs(), retirementEnvironment(nil),
			retirementTestLog(), harness.dependencies()); !errors.Is(err, errCursorRetirementFailed) ||
			harness.retirerOpens != 0 || harness.retirer.calls != 0 {
			t.Fatalf("case %d err=%v opens=%d calls=%d", index, err, harness.retirerOpens, harness.retirer.calls)
		}
	}
}

func TestRunSyntheticDependencyFailuresAndClosePanics(t *testing.T) {
	tests := []struct {
		name      string
		deps      retirementDependencies
		store     *fakeRetirementStore
		retirer   *fakeRetirementExecutor
		wantError bool
	}{
		{name: "store error", wantError: true, deps: retirementDependencies{
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (retirementVerifier, error) {
				return nil, errors.New("store factory secret sentinel")
			},
			openRetirer: func(context.Context, string, string, pipeline.RedisDialConfig) (retirementExecutor, error) {
				t.Fatal("Redis opened after store failure")
				return nil, nil
			},
		}},
		{name: "store panic", wantError: true, deps: retirementDependencies{
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (retirementVerifier, error) {
				panic("store factory secret sentinel")
			},
			openRetirer: func(context.Context, string, string, pipeline.RedisDialConfig) (retirementExecutor, error) {
				t.Fatal("Redis opened after store panic")
				return nil, nil
			},
		}},
		{name: "retirer error", store: &fakeRetirementStore{}, wantError: true, deps: retirementDependencies{
			openStore: func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (retirementVerifier, error) {
				return &fakeRetirementStore{}, nil
			},
			openRetirer: func(context.Context, string, string, pipeline.RedisDialConfig) (retirementExecutor, error) {
				return nil, errors.New("retirer factory secret sentinel")
			},
		}},
		{name: "retire error", store: &fakeRetirementStore{}, retirer: &fakeRetirementExecutor{err: errors.New("redis secret sentinel")}, wantError: true},
		{name: "retire panic", store: &fakeRetirementStore{}, retirer: &fakeRetirementExecutor{panicCall: true}, wantError: true},
		{name: "malformed success", store: &fakeRetirementStore{}, retirer: &fakeRetirementExecutor{result: pipeline.CursorRetirementResult{LastSequence: 1}}, wantError: true},
		{name: "close panic after success", store: &fakeRetirementStore{closePanic: true}, retirer: &fakeRetirementExecutor{result: pipeline.CursorRetirementResult{}, closePanic: true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			deps := test.deps
			if deps.openStore == nil {
				harness := &retirementHarness{store: test.store, retirer: test.retirer}
				deps = harness.dependencies()
			}
			result, _, err := run(context.Background(), retirementArgs(), retirementEnvironment(nil), retirementTestLog(), deps)
			if test.wantError && !errors.Is(err, errCursorRetirementFailed) ||
				!test.wantError && (err != nil || result.Deleted || result.LastSequence != 0) {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}
