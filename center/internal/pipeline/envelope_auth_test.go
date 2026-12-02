package pipeline

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func encodedTestKey(fill byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, minEnvelopeKeyBytes))
}

func TestEnvelopeAuthConfigAndRotation(t *testing.T) {
	activeText := encodedTestKey('a')
	previousText := encodedTestKey('p')
	auth, err := NewEnvelopeAuth("active-v2", "active-v2:"+activeText+",previous-v1:"+previousText)
	if err != nil {
		t.Fatalf("NewEnvelopeAuth: %v", err)
	}
	previous, err := NewEnvelopeAuth("previous-v1", "previous-v1:"+previousText)
	if err != nil {
		t.Fatalf("previous auth: %v", err)
	}
	kid, mac, ok := previous.sign(DefaultStream, testAgentID, `{"seq":1}`, "2026-08-16T00:00:00Z")
	if !ok || !auth.verify(DefaultStream, kid, mac, testAgentID, `{"seq":1}`, "2026-08-16T00:00:00Z") {
		t.Fatal("previous key was not accepted during bounded rotation")
	}
	activeKid, _, ok := auth.sign(DefaultStream, testAgentID, `{"seq":1}`, "2026-08-16T00:00:00Z")
	if !ok || activeKid != "active-v2" {
		t.Fatalf("producer key = %q, want active-v2", activeKid)
	}
}

func TestEnvelopeAuthRejectsUnsafeConfig(t *testing.T) {
	valid := encodedTestKey('k')
	short := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{'s'}, minEnvelopeKeyBytes-1))
	long := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{'l'}, maxEnvelopeKeyBytes+1))
	tests := []struct {
		active string
		keys   string
	}{
		{"", "v1:" + valid},
		{"bad:id", "bad:id:" + valid},
		{strings.Repeat("x", maxEnvelopeKeyIDBytes+1), "v1:" + valid},
		{"v1", ""},
		{"v1", "v1:not-base64"},
		{"v1", "v1:" + short},
		{"v1", "v1:" + long},
		{"missing", "v1:" + valid},
		{"v1", "v1:" + valid + ",v1:" + valid},
		{"v1", "v1:" + valid + ",v2:" + valid + ",v3:" + valid},
		{"v1", " v1:" + valid},
		{"v1", strings.Repeat("x", maxEnvelopeKeysText+1)},
	}
	for i, test := range tests {
		auth, err := NewEnvelopeAuth(test.active, test.keys)
		if auth != nil || !errors.Is(err, errInvalidEnvelopeAuth) ||
			(test.keys != "" && strings.Contains(err.Error(), test.keys)) {
			t.Fatalf("case %d = (%v,%v), want fixed rejection", i, auth, err)
		}
	}
}

func TestEnvelopeMACCoversEveryIdentityField(t *testing.T) {
	auth, err := NewEnvelopeAuth("v1", "v1:"+encodedTestKey('k'))
	if err != nil {
		t.Fatalf("NewEnvelopeAuth: %v", err)
	}
	stream := DefaultStream
	agent := testAgentID
	eventJSON := `{"seq":1}`
	timestamp := "2026-08-16T00:00:00Z"
	kid, mac, ok := auth.sign(stream, agent, eventJSON, timestamp)
	if !ok || !auth.verify(stream, kid, mac, agent, eventJSON, timestamp) {
		t.Fatal("valid MAC did not verify")
	}
	tests := []struct{ stream, kid, agent, eventJSON, timestamp string }{
		{stream + ":other", kid, agent, eventJSON, timestamp},
		{stream, "unknown", agent, eventJSON, timestamp},
		{stream, kid, testPoolAgentID, eventJSON, timestamp},
		{stream, kid, agent, eventJSON + " ", timestamp},
		{stream, kid, agent, eventJSON, timestamp + "0"},
	}
	for i, test := range tests {
		if auth.verify(test.stream, test.kid, mac, test.agent, test.eventJSON, test.timestamp) {
			t.Fatalf("mutation %d verified", i)
		}
	}
}

func TestDecodeRejectsMissingUnknownAndTamperedAuthentication(t *testing.T) {
	valid := streamValues(t, sampleEvent(1))
	tests := []struct {
		name   string
		stream string
		mutate func(map[string]any)
	}{
		{name: "missing MAC", mutate: func(v map[string]any) { delete(v, "mac") }},
		{name: "bad MAC", mutate: func(v map[string]any) { v["mac"] = strings.Repeat("A", envelopeMACTextBytes) }},
		{name: "unknown kid", mutate: func(v map[string]any) { v["kid"] = "retired-key" }},
		{name: "wrong version", mutate: func(v map[string]any) { v["sig_v"] = "2" }},
		{name: "extra field", mutate: func(v map[string]any) { v["unsigned"] = "metadata" }},
		{name: "event changed", mutate: func(v map[string]any) {
			raw, _ := v["event"].(string)
			v["event"] = raw + " "
		}},
		{name: "agent changed", mutate: func(v map[string]any) { v["agent_id"] = testPoolAgentID }},
		{name: "timestamp changed", mutate: func(v map[string]any) { v["ts"] = "2026-08-16T00:00:00Z" }},
		{name: "stream changed", stream: "events:other", mutate: func(map[string]any) {}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := make(map[string]any, len(valid)+1)
			for key, value := range valid {
				values[key] = value
			}
			test.mutate(values)
			stream := test.stream
			if stream == "" {
				stream = DefaultStream
			}
			if _, _, _, err := decodeStreamRecord(stream, processEnvelopeAuth, values); !errors.Is(err, errInvalidStreamRecord) {
				t.Fatalf("decode error = %v, want fixed authentication rejection", err)
			}
		})
	}
}

func TestUnsignedKnownAgentRecordNeverReachesHandler(t *testing.T) {
	_, client := newTestRedis(t)
	ctx := context.Background()
	var logs bytes.Buffer
	consumer := NewConsumer(client, ConsumerConfig{Consumer: "unsigned-known", Block: 20 * time.Millisecond},
		slog.New(slog.NewTextHandler(&logs, nil)))
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	values := streamValues(t, sampleEvent(1))
	delete(values, "mac")
	const secret = "unsigned-known-agent-sentinel"
	values["event"] = strings.Replace(values["event"].(string), "suspicious eval", secret, 1)
	if err := client.XAdd(ctx, &redis.XAddArgs{Stream: DefaultStream, Values: values}).Err(); err != nil {
		t.Fatalf("XAdd: %v", err)
	}
	called := false
	if _, err := consumer.readAndHandle(ctx, func(context.Context, Record) error {
		called = true
		return nil
	}); err != nil {
		t.Fatalf("readAndHandle: %v", err)
	}
	if called || pendingCount(t, client, DefaultStream, DefaultGroup) != 0 {
		t.Fatal("unsigned known-Agent record reached Handler or remained pending")
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("unsigned payload leaked to log: %q", logs.String())
	}
}

func TestURLConstructorsRequireAuthBeforeRedisIO(t *testing.T) {
	producer, err := NewProducerFromURL(context.Background(), "redis://:secret@127.0.0.1:1/0", DefaultStream, nil,
		RedisDialConfig{AllowPlaintext: true})
	if producer != nil || !errors.Is(err, errInvalidProducerConfig) {
		t.Fatalf("producer = (%v,%v), want auth rejection", producer, err)
	}
	consumer, err := NewConsumerFromURL(context.Background(), "redis://:secret@127.0.0.1:1/0",
		ConsumerConfig{Consumer: "auth-required"}, RedisDialConfig{AllowPlaintext: true}, nil)
	if consumer != nil || !errors.Is(err, errInvalidConsumerConfig) {
		t.Fatalf("consumer = (%v,%v), want auth rejection", consumer, err)
	}
}
