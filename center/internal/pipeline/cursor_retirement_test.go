package pipeline

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/redis/go-redis/v9"
)

// miniredis 尚不解析 Redis 7 Eval shebang；真实 redisacl/redismemory 门禁执行完整
// allow-oom 脚本，包内单测只剥离首行以覆盖相同 Lua 主体与边界。
type cursorRetirementMiniRedis struct{ *redis.Client }

func (r cursorRetirementMiniRedis) Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	return r.Client.Eval(ctx, strings.TrimPrefix(script, "#!lua flags=allow-oom\n"), keys, args...)
}

func TestCursorRetirementDeletesExactCursorAndIsIdempotent(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	key := ingestCursorKey(DefaultStream, testAgentID)
	if err := client.Set(ctx, key, "42", 0).Err(); err != nil {
		t.Fatal(err)
	}
	if err := client.XAdd(ctx, &redis.XAddArgs{Stream: DefaultStream, Values: map[string]any{"v": "raw"}}).Err(); err != nil {
		t.Fatal(err)
	}
	if err := client.XAdd(ctx, &redis.XAddArgs{Stream: DefaultQuarantineStream, Values: map[string]any{"v": "evidence"}}).Err(); err != nil {
		t.Fatal(err)
	}

	retirer, err := NewCursorRetirer(cursorRetirementMiniRedis{client}, DefaultStream)
	if err != nil {
		t.Fatal(err)
	}
	first, err := retirer.Retire(ctx, testAgentID)
	if err != nil || !first.Deleted || first.LastSequence != 42 {
		t.Fatalf("first retirement = (%+v,%v)", first, err)
	}
	second, err := retirer.Retire(ctx, testAgentID)
	if err != nil || second.Deleted || second.LastSequence != 0 {
		t.Fatalf("second retirement = (%+v,%v)", second, err)
	}
	if client.Exists(ctx, key).Val() != 0 || client.XLen(ctx, DefaultStream).Val() != 1 ||
		client.XLen(ctx, DefaultQuarantineStream).Val() != 1 {
		t.Fatal("retirement changed evidence or left cursor")
	}
}

func TestCursorRetirementConcurrentCallsConverge(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	if err := client.Set(ctx, ingestCursorKey(DefaultStream, testAgentID), "7", 0).Err(); err != nil {
		t.Fatal(err)
	}
	retirer, err := NewCursorRetirer(cursorRetirementMiniRedis{client}, DefaultStream)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan CursorRetirementResult, 2)
	errorsSeen := make(chan error, 2)
	var start sync.WaitGroup
	start.Add(1)
	for range 2 {
		go func() {
			start.Wait()
			result, callErr := retirer.Retire(ctx, testAgentID)
			results <- result
			errorsSeen <- callErr
		}()
	}
	start.Done()
	deleted := 0
	for range 2 {
		if callErr := <-errorsSeen; callErr != nil {
			t.Fatal(callErr)
		}
		result := <-results
		if result.Deleted {
			deleted++
			if result.LastSequence != 7 {
				t.Fatalf("deleted sequence = %d", result.LastSequence)
			}
		} else if result.LastSequence != 0 {
			t.Fatalf("absent sequence = %d", result.LastSequence)
		}
	}
	if deleted != 1 {
		t.Fatalf("deleted calls = %d, want 1", deleted)
	}
}

func TestCursorRetirementRejectsCorruptCursorWithoutDeletion(t *testing.T) {
	for _, value := range []string{"0", "01", "9223372036854775808", "18446744073709551615", "unsafe"} {
		t.Run(value, func(t *testing.T) {
			_, client := newTestRedis(t)
			ctx := context.Background()
			key := ingestCursorKey(DefaultStream, testAgentID)
			if err := client.Set(ctx, key, value, 0).Err(); err != nil {
				t.Fatal(err)
			}
			retirer, err := NewCursorRetirer(cursorRetirementMiniRedis{client}, DefaultStream)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := retirer.Retire(ctx, testAgentID); !errors.Is(err, errRedisOperation) {
				t.Fatalf("error = %v", err)
			}
			if got := client.Get(ctx, key).Val(); got != value {
				t.Fatalf("cursor = %q, want %q", got, value)
			}
		})
	}

	_, client := newTestRedis(t)
	ctx := context.Background()
	key := ingestCursorKey(DefaultStream, testAgentID)
	if err := client.LPush(ctx, key, "wrong-type").Err(); err != nil {
		t.Fatal(err)
	}
	retirer, err := NewCursorRetirer(cursorRetirementMiniRedis{client}, DefaultStream)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := retirer.Retire(ctx, testAgentID); !errors.Is(err, errRedisOperation) || client.Exists(ctx, key).Val() != 1 {
		t.Fatalf("wrong-type result = %v exists=%d", err, client.Exists(ctx, key).Val())
	}
}

type cursorRetirementAfterCommitRedis struct {
	*redis.Client
	once sync.Once
}

func (r *cursorRetirementAfterCommitRedis) Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	result := r.Client.Eval(ctx, strings.TrimPrefix(script, "#!lua flags=allow-oom\n"), keys, args...)
	lost := false
	r.once.Do(func() { lost = true })
	if !lost {
		return result
	}
	if _, err := result.Result(); err != nil {
		return redis.NewCmdResult(nil, err)
	}
	return redis.NewCmdResult(nil, errors.New("retirement-response-secret"))
}

func TestCursorRetirementResponseLossRetryIsAbsent(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	key := ingestCursorKey(DefaultStream, testAgentID)
	if err := client.Set(ctx, key, "9", 0).Err(); err != nil {
		t.Fatal(err)
	}
	wrapped := &cursorRetirementAfterCommitRedis{Client: client}
	retirer, err := NewCursorRetirer(wrapped, DefaultStream)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := retirer.Retire(ctx, testAgentID); !errors.Is(err, errRedisOperation) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("unsafe response-loss error: %v", err)
	}
	retry, err := NewCursorRetirer(cursorRetirementMiniRedis{client}, DefaultStream)
	if err != nil {
		t.Fatal(err)
	}
	result, err := retry.Retire(ctx, testAgentID)
	if err != nil || result.Deleted || result.LastSequence != 0 || client.Exists(ctx, key).Val() != 0 {
		t.Fatalf("retry = (%+v,%v)", result, err)
	}
}

type cursorRetirementBoundaryRedis struct {
	calls  int
	result any
	err    error
	panic  bool
}

func (r *cursorRetirementBoundaryRedis) Eval(context.Context, string, []string, ...any) *redis.Cmd {
	r.calls++
	if r.panic {
		panic("cursor-retirement-panic-secret")
	}
	return redis.NewCmdResult(r.result, r.err)
}

func TestCursorRetirementBoundsInputFailuresAndSuccessValues(t *testing.T) {
	fake := &cursorRetirementBoundaryRedis{panic: true}
	retirer, err := NewCursorRetirer(fake, DefaultStream)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := retirer.Retire(context.Background(), "not-a-uuid"); !errors.Is(err, errInvalidCursorRetirement) || fake.calls != 0 {
		t.Fatalf("invalid identity = %v calls=%d", err, fake.calls)
	}

	invalid := []any{
		nil, "unsafe", []any{}, []any{int64(0)}, []any{int64(2), "1"},
		[]any{int64(0), "1"}, []any{int64(1), "0"}, []any{int64(1), "01"},
		[]any{int64(1), "9223372036854775808"}, []any{"1", "1"},
	}
	for index, raw := range invalid {
		bounded, createErr := NewCursorRetirer(&cursorRetirementBoundaryRedis{result: raw}, DefaultStream)
		if createErr != nil {
			t.Fatal(createErr)
		}
		if _, err := bounded.Retire(context.Background(), testAgentID); !errors.Is(err, errInvalidRedisResult) {
			t.Fatalf("result[%d] error = %v", index, err)
		}
	}
	for _, redisFake := range []*cursorRetirementBoundaryRedis{
		{err: errors.New("cursor-retirement-error-secret")}, {panic: true},
	} {
		bounded, createErr := NewCursorRetirer(redisFake, DefaultStream)
		if createErr != nil {
			t.Fatal(createErr)
		}
		if _, err := bounded.Retire(context.Background(), testAgentID); !errors.Is(err, errRedisOperation) || strings.Contains(err.Error(), "secret") {
			t.Fatalf("unsafe Redis failure: %v", err)
		}
	}
	for _, result := range []CursorRetirementResult{
		{Deleted: true, LastSequence: 1}, {Deleted: true, LastSequence: 1<<63 - 1}, {},
	} {
		if !ValidCursorRetirementResult(result) {
			t.Fatalf("valid result rejected: %+v", result)
		}
	}
	for _, result := range []CursorRetirementResult{
		{Deleted: true}, {Deleted: true, LastSequence: 1 << 63}, {LastSequence: 1},
	} {
		if ValidCursorRetirementResult(result) {
			t.Fatalf("invalid result accepted: %+v", result)
		}
	}
}
