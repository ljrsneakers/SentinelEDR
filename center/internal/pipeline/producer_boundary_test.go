package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/model"
)

type boundaryProducerRedis struct {
	calls int
	args  []*redis.XAddArgs
	add   func(context.Context, *redis.XAddArgs) *redis.StringCmd
}

func (f *boundaryProducerRedis) XAdd(ctx context.Context, args *redis.XAddArgs) *redis.StringCmd {
	f.calls++
	f.args = append(f.args, args)
	if f.add != nil {
		return f.add(ctx, args)
	}
	return redis.NewStringResult("1-0", nil)
}

func TestProducerNeverRequestsUnconfirmedTrim(t *testing.T) {
	fake := &boundaryProducerRedis{}
	fake.add = func(context.Context, *redis.XAddArgs) *redis.StringCmd {
		return redis.NewStringResult(string(rune('0'+fake.calls))+"-0", nil)
	}
	producer := NewProducer(fake, "")
	if err := producer.Ingest(context.Background(), testAgentID, []model.Event{sampleEvent(1), sampleEvent(2)}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if fake.calls != 2 || len(fake.args) != 2 {
		t.Fatalf("XADD calls = %d args=%d, want two", fake.calls, len(fake.args))
	}
	for i, args := range fake.args {
		if args.MaxLen != 0 || args.MinID != "" || args.Approx || args.Limit != 0 {
			t.Fatalf("XADD[%d] requested unconfirmed trim: %+v", i, args)
		}
		values, ok := args.Values.(map[string]any)
		if !ok || len(values) != 6 {
			t.Fatalf("XADD[%d] envelope fields = %#v", i, args.Values)
		}
		eventJSON, eventOK := values["event"].([]byte)
		agentID, agentOK := values["agent_id"].(string)
		timestamp, timestampOK := values["ts"].(string)
		version, versionOK := values["sig_v"].(string)
		kid, kidOK := values["kid"].(string)
		mac, macOK := values["mac"].(string)
		if !eventOK || !agentOK || !timestampOK || !versionOK || !kidOK || !macOK ||
			version != envelopeVersion || !producer.auth.verify(args.Stream, kid, mac, agentID, string(eventJSON), timestamp) {
			t.Fatalf("XADD[%d] envelope was not authenticated", i)
		}
	}
}

func TestProducerRejectsConfigBeforeXAddOrDial(t *testing.T) {
	tests := []string{" stream", "stream\nsecret", strings.Repeat("s", maxStreamNameBytes+1)}
	for _, stream := range tests {
		fake := &boundaryProducerRedis{}
		producer := NewProducer(fake, stream)
		if err := producer.Ingest(context.Background(), testAgentID, []model.Event{sampleEvent(1)}); !errors.Is(err, errInvalidProducerConfig) {
			t.Fatalf("stream %q error = %v, want fixed config error", stream, err)
		}
		if fake.calls != 0 {
			t.Fatalf("stream %q reached XADD %d times", stream, fake.calls)
		}
	}
	producer := NewProducer(nil, "")
	if err := producer.Ingest(context.Background(), testAgentID, []model.Event{sampleEvent(1)}); !errors.Is(err, errInvalidProducerConfig) {
		t.Fatalf("nil Redis error = %v, want fixed config error", err)
	}
	fromURL, err := NewProducerFromURL(context.Background(), "redis://:credential@127.0.0.1:1/0", "bad\nstream", processEnvelopeAuth, RedisDialConfig{AllowPlaintext: true})
	if fromURL != nil || !errors.Is(err, errInvalidProducerConfig) {
		t.Fatalf("NewProducerFromURL = (%v, %v), want config rejection before dial", fromURL, err)
	}
}

func TestProducerValidatesXAddSuccessIDs(t *testing.T) {
	tests := []struct {
		name string
		ids  []string
	}{
		{name: "empty", ids: []string{""}},
		{name: "zero", ids: []string{"0-0"}},
		{name: "noncanonical", ids: []string{"01-0"}},
		{name: "duplicate", ids: []string{"1-0", "1-0"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fake := &boundaryProducerRedis{}
			fake.add = func(context.Context, *redis.XAddArgs) *redis.StringCmd {
				return redis.NewStringResult(test.ids[fake.calls-1], nil)
			}
			producer := NewProducer(fake, "")
			events := make([]model.Event, len(test.ids))
			for i := range events {
				events[i] = sampleEvent(uint64(i + 1))
			}
			if err := producer.Ingest(context.Background(), testAgentID, events); !errors.Is(err, errInvalidRedisResult) {
				t.Fatalf("Ingest error = %v, want fixed Redis result error", err)
			}
		})
	}
}

func TestProducerRedisFailuresAreSynthetic(t *testing.T) {
	const secret = "redis-xadd-secret-sentinel"
	tests := []struct {
		name string
		add  func(context.Context, *redis.XAddArgs) *redis.StringCmd
	}{
		{name: "error", add: func(context.Context, *redis.XAddArgs) *redis.StringCmd {
			return redis.NewStringResult("", errTest(secret))
		}},
		{name: "panic", add: func(context.Context, *redis.XAddArgs) *redis.StringCmd {
			panic(secret)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			producer := NewProducer(&boundaryProducerRedis{add: test.add}, "")
			err := producer.Ingest(context.Background(), testAgentID, []model.Event{sampleEvent(1)})
			if !errors.Is(err, errRedisOperation) || strings.Contains(err.Error(), secret) {
				t.Fatalf("unsafe producer failure: %v", err)
			}
		})
	}
}
