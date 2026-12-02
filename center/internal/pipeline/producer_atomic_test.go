package pipeline

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/model"
)

func TestAtomicBatchConcurrentProducersCommitOnce(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	first := NewProducer(client, "")
	second := NewProducer(client, "")
	events := []model.Event{sampleEvent(1), sampleEvent(2), sampleEvent(3)}

	type outcome struct {
		high     uint64
		accepted int
		err      error
	}
	results := make(chan outcome, 2)
	var start sync.WaitGroup
	start.Add(1)
	for _, producer := range []*Producer{first, second} {
		go func(p *Producer) {
			start.Wait()
			high, accepted, err := p.AcceptBatch(ctx, testAgentID, events)
			results <- outcome{high: high, accepted: accepted, err: err}
		}(producer)
	}
	start.Done()

	acceptedTotal := 0
	for range 2 {
		result := <-results
		if result.err != nil || result.high != 3 {
			t.Fatalf("atomic result = %+v, want high=3", result)
		}
		acceptedTotal += result.accepted
	}
	if acceptedTotal != 3 || client.XLen(ctx, DefaultStream).Val() != 3 {
		t.Fatalf("accepted=%d stream=%d, want 3/3", acceptedTotal, client.XLen(ctx, DefaultStream).Val())
	}
	if cursor := client.Get(ctx, ingestCursorKey(DefaultStream, testAgentID)).Val(); cursor != "3" {
		t.Fatalf("cursor = %q, want 3", cursor)
	}
}

func TestAtomicBatchUsesExactBigintTextAndRejectsLowerReplay(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	producer := NewProducer(client, "")
	highSeq := model.MaxEventSequence
	first := []model.Event{sampleEvent(highSeq), sampleEvent(1), sampleEvent(1 << 53)}
	high, accepted, err := producer.AcceptBatch(ctx, testAgentID, first)
	if err != nil || high != highSeq || accepted != len(first) {
		t.Fatalf("first atomic batch = (%d,%d,%v)", high, accepted, err)
	}
	if cursor := client.Get(ctx, ingestCursorKey(DefaultStream, testAgentID)).Val(); cursor != maxEventSequenceText {
		t.Fatalf("large cursor = %q", cursor)
	}

	// durable high 已在极大值，较小的独立批次必须是纯重放；比较不得经过 Lua double。
	high, accepted, err = producer.AcceptBatch(ctx, testAgentID, []model.Event{sampleEvent(1 << 53), sampleEvent(9)})
	if err != nil || high != highSeq || accepted != 0 || client.XLen(ctx, DefaultStream).Val() != 3 {
		t.Fatalf("large replay = (%d,%d,%v) stream=%d", high, accepted, err, client.XLen(ctx, DefaultStream).Val())
	}
}

type atomicAfterCommitRedis struct {
	*redis.Client
	once sync.Once
	err  error
}

func (r *atomicAfterCommitRedis) Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	result := r.Client.Eval(ctx, script, keys, args...)
	lost := false
	r.once.Do(func() { lost = true })
	if !lost {
		return result
	}
	if _, err := result.Result(); err != nil {
		return redis.NewCmdResult(nil, err)
	}
	return redis.NewCmdResult(nil, r.err)
}

func TestAtomicBatchCommitUnknownRetryDoesNotDuplicate(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	wrapped := &atomicAfterCommitRedis{Client: client, err: errors.New("atomic-response-secret")}
	producer := NewProducer(wrapped, "")
	events := []model.Event{sampleEvent(1), sampleEvent(2)}
	if _, _, err := producer.AcceptBatch(ctx, testAgentID, events); !errors.Is(err, errRedisOperation) ||
		strings.Contains(err.Error(), "atomic-response-secret") {
		t.Fatalf("commit-unknown error = %v", err)
	}
	high, accepted, err := NewProducer(client, "").AcceptBatch(ctx, testAgentID, events)
	if err != nil || high != 2 || accepted != 0 || client.XLen(ctx, DefaultStream).Val() != 2 {
		t.Fatalf("retry = (%d,%d,%v) stream=%d", high, accepted, err, client.XLen(ctx, DefaultStream).Val())
	}
}

func TestAtomicBatchKeepsAgentCursorsIndependent(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	producer := NewProducer(client, "")
	otherAgent := "bbbbbbbb-2222-4b22-8c22-222222222222"
	for _, agent := range []string{testAgentID, otherAgent} {
		high, accepted, err := producer.AcceptBatch(ctx, agent, []model.Event{sampleEvent(1)})
		if err != nil || high != 1 || accepted != 1 {
			t.Fatalf("agent %s result = (%d,%d,%v)", agent, high, accepted, err)
		}
	}
	if client.XLen(ctx, DefaultStream).Val() != 2 ||
		client.Get(ctx, ingestCursorKey(DefaultStream, testAgentID)).Val() != "1" ||
		client.Get(ctx, ingestCursorKey(DefaultStream, otherAgent)).Val() != "1" {
		t.Fatal("agent cursors were not isolated")
	}
}

func TestAtomicBatchRejectsCorruptCursorWithoutPublishing(t *testing.T) {
	for _, value := range []string{"01", "9223372036854775808"} {
		_, client := newTestRedis(t)
		ctx := context.Background()
		key := ingestCursorKey(DefaultStream, testAgentID)
		if err := client.Set(ctx, key, value, 0).Err(); err != nil {
			t.Fatal(err)
		}
		if _, _, err := NewProducer(client, "").AcceptBatch(ctx, testAgentID, []model.Event{sampleEvent(1)}); !errors.Is(err, errRedisOperation) {
			t.Fatalf("corrupt cursor %q error = %v", value, err)
		}
		if client.XLen(ctx, DefaultStream).Val() != 0 || client.Get(ctx, key).Val() != value {
			t.Fatal("corrupt cursor caused a Redis side effect")
		}
	}
}

type atomicBoundaryRedis struct {
	calls  int
	result any
	err    error
	panic  bool
}

func (*atomicBoundaryRedis) XAdd(context.Context, *redis.XAddArgs) *redis.StringCmd {
	return redis.NewStringResult("1-0", nil)
}

func (r *atomicBoundaryRedis) Eval(context.Context, string, []string, ...any) *redis.Cmd {
	r.calls++
	if r.panic {
		panic("atomic-eval-panic-secret")
	}
	return redis.NewCmdResult(r.result, r.err)
}

func TestAtomicBatchRejectsBeforeRedisAndBoundsSuccessValue(t *testing.T) {
	prevalidation := &atomicBoundaryRedis{panic: true}
	producer := NewProducer(prevalidation, "")
	if _, _, err := producer.AcceptBatch(context.Background(), testAgentID, []model.Event{{Seq: 0}}); !errors.Is(err, errInvalidProducerBatch) {
		t.Fatalf("prevalidation error = %v", err)
	}
	if prevalidation.calls != 0 {
		t.Fatalf("invalid batch reached Redis %d times", prevalidation.calls)
	}
	if _, _, err := producer.AcceptBatch(context.Background(), testAgentID,
		[]model.Event{sampleEvent(model.MaxEventSequence + 1)}); !errors.Is(err, errInvalidProducerBatch) {
		t.Fatalf("database overflow sequence error = %v", err)
	}
	if prevalidation.calls != 0 {
		t.Fatalf("database overflow sequence reached Redis %d times", prevalidation.calls)
	}

	validID := "1-0"
	results := []any{
		nil,
		"unsafe",
		[]any{},
		[]any{"1", "0", "extra"},
		[]any{"0", "1", validID},
		[]any{"01", "1", validID},
		[]any{"9223372036854775808", "1", validID},
		[]any{maxEventSequenceText + "0", "1", validID},
		[]any{"1", int64(1), validID},
		[]any{"1", "2", validID},
		[]any{"1", "1", "0-0"},
		[]any{"1", "2", validID, validID},
	}
	for index, result := range results {
		fake := &atomicBoundaryRedis{result: result}
		_, _, err := NewProducer(fake, "").AcceptBatch(context.Background(), testAgentID, []model.Event{sampleEvent(1)})
		if !errors.Is(err, errInvalidRedisResult) {
			t.Fatalf("result[%d] error = %v", index, err)
		}
	}

	for _, fake := range []*atomicBoundaryRedis{
		{err: errors.New("atomic-error-secret")},
		{panic: true},
	} {
		_, _, err := NewProducer(fake, "").AcceptBatch(context.Background(), testAgentID, []model.Event{sampleEvent(1)})
		if !errors.Is(err, errRedisOperation) || strings.Contains(err.Error(), "secret") {
			t.Fatalf("unsafe atomic Redis failure: %v", err)
		}
	}
}
