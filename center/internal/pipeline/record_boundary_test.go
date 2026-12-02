package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sentineledr/center/internal/model"
)

func streamValues(t *testing.T, event model.Event) map[string]any {
	t.Helper()
	payload, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	values := map[string]any{
		"agent_id": testAgentID,
		"event":    string(payload),
		"ts":       time.Now().UTC().Format(time.RFC3339Nano),
	}
	resignStreamValues(t, values)
	return values
}

func resignStreamValues(t *testing.T, values map[string]any) {
	t.Helper()
	agentID, agentOK := values["agent_id"].(string)
	eventJSON, eventOK := values["event"].(string)
	timestamp, timestampOK := values["ts"].(string)
	if !agentOK || !eventOK || !timestampOK {
		t.Fatal("invalid test envelope fields")
	}
	kid, mac, ok := processEnvelopeAuth.sign(DefaultStream, agentID, eventJSON, timestamp)
	if !ok {
		t.Fatal("sign test envelope")
	}
	values["sig_v"] = envelopeVersion
	values["kid"] = kid
	values["mac"] = mac
}

func TestDecodeStreamRecordRejectsUntrustedEnvelopeAndEvent(t *testing.T) {
	valid := streamValues(t, sampleEvent(1))
	clone := func() map[string]any {
		out := make(map[string]any, len(valid))
		for key, value := range valid {
			out[key] = value
		}
		return out
	}

	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "missing agent", mutate: func(v map[string]any) { delete(v, "agent_id") }},
		{name: "non uuid agent", mutate: func(v map[string]any) { v["agent_id"] = "agent-forged" }},
		{name: "non canonical agent", mutate: func(v map[string]any) { v["agent_id"] = strings.ToUpper(testAgentID) }},
		{name: "non v4 agent", mutate: func(v map[string]any) { v["agent_id"] = "aaaaaaaa-1111-1a11-8b11-111111111111" }},
		{name: "missing event", mutate: func(v map[string]any) { delete(v, "event") }},
		{name: "non string event", mutate: func(v map[string]any) { v["event"] = []byte(`{"seq":1}`) }},
		{name: "invalid utf8 event", mutate: func(v map[string]any) { v["event"] = string([]byte{'{', 0xff, '}'}) }},
		{name: "oversized raw document", mutate: func(v map[string]any) {
			v["event"] = strings.Repeat("x", maxStreamBatchPayloadBytes+1)
		}},
		{name: "second json document", mutate: func(v map[string]any) {
			raw, _ := v["event"].(string)
			v["event"] = raw + `{}`
		}},
		{name: "zero sequence", mutate: func(v map[string]any) { v["event"] = `{"seq":0}` }},
		{name: "database overflow sequence", mutate: func(v map[string]any) {
			v["event"] = `{"seq":9223372036854775808}`
		}},
		{name: "oversized dynamic value", mutate: func(v map[string]any) {
			v["event"] = `{"seq":1,"title":"` + strings.Repeat("x", model.MaxEventDynamicBytes+1) + `"}`
		}},
		{name: "excessive depth", mutate: func(v map[string]any) {
			v["event"] = `{"seq":1,"data":{"value":` + strings.Repeat("[", maxStreamEventJSONDepth) + `0` +
				strings.Repeat("]", maxStreamEventJSONDepth) + `}}`
		}},
		{name: "missing timestamp", mutate: func(v map[string]any) { delete(v, "ts") }},
		{name: "invalid timestamp", mutate: func(v map[string]any) { v["ts"] = "not-a-time" }},
		{name: "oversized timestamp", mutate: func(v map[string]any) {
			v["ts"] = strings.Repeat("x", maxStreamTimestampTextBytes+1)
		}},
		{name: "far future timestamp", mutate: func(v map[string]any) {
			v["ts"] = time.Now().Add(maxStreamTimestampFuture + time.Minute).UTC().Format(time.RFC3339Nano)
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := clone()
			test.mutate(values)
			if _, agentOK := values["agent_id"].(string); agentOK {
				if _, eventOK := values["event"].(string); eventOK {
					if _, timestampOK := values["ts"].(string); timestampOK {
						resignStreamValues(t, values)
					}
				}
			}
			agentID, event, ingestedAt, err := decodeStreamRecord(DefaultStream, processEnvelopeAuth, values)
			if !errors.Is(err, errInvalidStreamRecord) || agentID != "" ||
				!reflect.DeepEqual(event, model.Event{}) || !ingestedAt.IsZero() {
				t.Fatalf("decode = (%q,%+v,%v,%v), want zero values and fixed error", agentID, event, ingestedAt, err)
			}
		})
	}
}

func TestProducerRejectsInvalidWholeBatchBeforeXAdd(t *testing.T) {
	_, client := newTestRedis(t)
	producer := NewProducer(client, "")
	tooMany := make([]model.Event, maxStreamEventsPerBatch+1)
	for i := range tooMany {
		tooMany[i] = sampleEvent(uint64(i + 1))
	}
	tooLargeTotal := []model.Event{sampleEvent(1), sampleEvent(2), sampleEvent(3)}
	for i := range tooLargeTotal {
		tooLargeTotal[i].Title = strings.Repeat("x", model.MaxEventDynamicBytes)
	}
	tests := []struct {
		name    string
		agentID string
		events  []model.Event
	}{
		{name: "non canonical agent", agentID: "agent-forged", events: []model.Event{sampleEvent(1)}},
		{name: "non v4 agent", agentID: "aaaaaaaa-1111-1a11-8b11-111111111111", events: []model.Event{sampleEvent(1)}},
		{name: "empty batch", agentID: testAgentID},
		{name: "too many events", agentID: testAgentID, events: tooMany},
		{name: "zero sequence", agentID: testAgentID, events: []model.Event{sampleEvent(0)}},
		{name: "database overflow sequence", agentID: testAgentID, events: []model.Event{sampleEvent(model.MaxEventSequence + 1)}},
		{name: "duplicate sequence", agentID: testAgentID, events: []model.Event{sampleEvent(1), sampleEvent(1)}},
		{name: "oversized event", agentID: testAgentID, events: []model.Event{{Seq: 1, Title: strings.Repeat("x", model.MaxEventDynamicBytes+1)}}},
		{name: "oversized encoded batch", agentID: testAgentID, events: tooLargeTotal},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := producer.Ingest(context.Background(), test.agentID, test.events); !errors.Is(err, errInvalidProducerBatch) {
				t.Fatalf("Ingest error = %v, want fixed invalid batch", err)
			}
			if length := client.XLen(context.Background(), DefaultStream).Val(); length != 0 {
				t.Fatalf("stream length = %d, want zero partial writes", length)
			}
		})
	}
}

func TestPoisonRecordIsDroppedWithoutLeakingBody(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	var logs bytes.Buffer
	consumer := NewConsumer(client, ConsumerConfig{Consumer: "poison-boundary", Block: 50 * time.Millisecond},
		slog.New(slog.NewTextHandler(&logs, nil)))
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	const secret = "redis-poison-secret-sentinel"
	if err := client.XAdd(ctx, &redis.XAddArgs{
		Stream: DefaultStream,
		Values: map[string]any{
			"agent_id": testAgentID,
			"event":    `{"seq":1,"title":"` + secret,
			"ts":       time.Now().UTC().Format(time.RFC3339Nano),
		},
	}).Err(); err != nil {
		t.Fatalf("XAdd poison: %v", err)
	}
	called := false
	if _, err := consumer.readAndHandle(ctx, func(context.Context, Record) error {
		called = true
		return nil
	}); err != nil {
		t.Fatalf("readAndHandle: %v", err)
	}
	if called || pendingCount(t, client, DefaultStream, DefaultGroup) != 0 {
		t.Fatal("poison record reached handler or remained pending")
	}
	if output := logs.String(); !strings.Contains(output, errInvalidStreamRecord.Error()) || strings.Contains(output, secret) {
		t.Fatalf("unsafe poison diagnostic: %q", output)
	}
}
