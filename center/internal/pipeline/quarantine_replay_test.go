package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

const replayTestQuarantineTime = "1720000000.123456"

func replayTestAuth(t *testing.T) (*EnvelopeAuth, *EnvelopeAuth) {
	t.Helper()
	activeText := encodedTestKey('a')
	previousText := encodedTestKey('p')
	keyring, err := NewEnvelopeAuth("active-v2", "active-v2:"+activeText+",previous-v1:"+previousText)
	if err != nil {
		t.Fatal("replay keyring setup failed")
	}
	previous, err := NewEnvelopeAuth("previous-v1", "previous-v1:"+previousText)
	if err != nil {
		t.Fatal("previous key setup failed")
	}
	return keyring, previous
}

func seedReplayQuarantine(t *testing.T, client *redis.Client, signer *EnvelopeAuth, mutate func(map[string]any)) string {
	t.Helper()
	event := sampleEvent(17)
	payload, err := json.Marshal(event)
	if err != nil {
		t.Fatal("event encode failed")
	}
	ingestedAt := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	kid, mac, ok := signer.sign(DefaultStream, testAgentID, string(payload), ingestedAt)
	if !ok {
		t.Fatal("event sign failed")
	}
	values := map[string]any{
		"agent_id": testAgentID, "event": string(payload), "ts": ingestedAt,
		"sig_v": envelopeVersion, "kid": kid, "mac": mac,
		"reason": "agent_not_enrolled", "source_stream": DefaultStream,
		"source_group": DefaultGroup, "source_id": "1700000000000-1",
		"deliveries": "2", "quarantined_unix_us": replayTestQuarantineTime,
	}
	if mutate != nil {
		mutate(values)
	}
	id, err := client.XAdd(context.Background(), &redis.XAddArgs{
		Stream: DefaultQuarantineStream,
		Values: values,
	}).Result()
	if err != nil {
		t.Fatal("quarantine seed failed")
	}
	return id
}

func newReplayTestClient(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	t.Helper()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return server, client
}

func TestQuarantineReplayResignsActivePreservesEvidenceAndIsIdempotent(t *testing.T) {
	_, client := newReplayTestClient(t)
	keyring, previous := replayTestAuth(t)
	quarantineID := seedReplayQuarantine(t, client, previous, nil)
	replayer, err := NewQuarantineReplayer(client, QuarantineReplayConfig{EnvelopeAuth: keyring})
	if err != nil {
		t.Fatal("replayer setup failed")
	}

	first, err := replayer.Replay(context.Background(), quarantineID, testAgentID)
	if err != nil || first.AlreadyReplayed || !validStreamID(first.StreamID, false) {
		t.Fatalf("first replay = (%+v,%v)", first, err)
	}
	second, err := replayer.Replay(context.Background(), quarantineID, testAgentID)
	if err != nil || !second.AlreadyReplayed || second.StreamID != first.StreamID {
		t.Fatalf("second replay = (%+v,%v), first=%+v", second, err, first)
	}
	if client.XLen(context.Background(), DefaultQuarantineStream).Val() != 1 ||
		client.XLen(context.Background(), DefaultStream).Val() != 1 {
		t.Fatal("replay changed evidence count or duplicated raw record")
	}
	raw, err := client.XRange(context.Background(), DefaultStream, first.StreamID, first.StreamID).Result()
	if err != nil || len(raw) != 1 || raw[0].Values["kid"] != "active-v2" {
		t.Fatalf("active replay envelope = (%v,%v)", raw, err)
	}
	if agentID, event, _, err := decodeStreamRecord(DefaultStream, keyring, raw[0].Values); err != nil ||
		agentID != testAgentID || event.Seq != 17 {
		t.Fatalf("replayed record = agent:%q seq:%d err:%v", agentID, event.Seq, err)
	}
	marker := replayMarkerKey(DefaultStream, DefaultQuarantineStream, quarantineID)
	if got, err := client.Get(context.Background(), marker).Result(); err != nil || got != first.StreamID {
		t.Fatalf("marker = (%q,%v), want %q", got, err, first.StreamID)
	}
}

func TestQuarantineReplayConcurrentCallsPublishOnce(t *testing.T) {
	_, client := newReplayTestClient(t)
	keyring, previous := replayTestAuth(t)
	quarantineID := seedReplayQuarantine(t, client, previous, nil)
	replayer, err := NewQuarantineReplayer(client, QuarantineReplayConfig{EnvelopeAuth: keyring})
	if err != nil {
		t.Fatal("replayer setup failed")
	}

	results := make(chan QuarantineReplayResult, 2)
	errors := make(chan error, 2)
	var start sync.WaitGroup
	start.Add(1)
	for range 2 {
		go func() {
			start.Wait()
			result, callErr := replayer.Replay(context.Background(), quarantineID, testAgentID)
			results <- result
			errors <- callErr
		}()
	}
	start.Done()
	seenNew := 0
	ids := map[string]struct{}{}
	for range 2 {
		if err := <-errors; err != nil {
			t.Fatal("concurrent replay failed")
		}
		result := <-results
		if !result.AlreadyReplayed {
			seenNew++
		}
		ids[result.StreamID] = struct{}{}
	}
	if seenNew != 1 || len(ids) != 1 || client.XLen(context.Background(), DefaultStream).Val() != 1 {
		t.Fatalf("new=%d ids=%d raw=%d", seenNew, len(ids), client.XLen(context.Background(), DefaultStream).Val())
	}
}

func TestQuarantineReplayRejectsUntrustedEvidenceWithoutSideEffects(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(map[string]any)
		expectedID string
		activeOnly bool
	}{
		{name: "agent mismatch", expectedID: testPoolAgentID},
		{name: "bad reason", mutate: func(v map[string]any) { v["reason"] = "other" }},
		{name: "wrong source", mutate: func(v map[string]any) { v["source_stream"] = "other:raw" }},
		{name: "wrong source group", mutate: func(v map[string]any) { v["source_group"] = "other-group" }},
		{name: "bad source id", mutate: func(v map[string]any) { v["source_id"] = "01-0" }},
		{name: "bad deliveries", mutate: func(v map[string]any) { v["deliveries"] = "1" }},
		{name: "bad quarantine time", mutate: func(v map[string]any) { v["quarantined_unix_us"] = "1.1000000" }},
		{name: "extra field", mutate: func(v map[string]any) { v["extra"] = "unsafe" }},
		{name: "bad mac", mutate: func(v map[string]any) { v["mac"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }},
		{name: "retired kid", activeOnly: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, client := newReplayTestClient(t)
			keyring, previous := replayTestAuth(t)
			quarantineID := seedReplayQuarantine(t, client, previous, test.mutate)
			if test.activeOnly {
				var err error
				keyring, err = NewEnvelopeAuth("active-v2", "active-v2:"+encodedTestKey('a'))
				if err != nil {
					t.Fatal("active-only key setup failed")
				}
			}
			replayer, err := NewQuarantineReplayer(client, QuarantineReplayConfig{EnvelopeAuth: keyring})
			if err != nil {
				t.Fatal("replayer setup failed")
			}
			expectedID := test.expectedID
			if expectedID == "" {
				expectedID = testAgentID
			}
			if _, err := replayer.Replay(context.Background(), quarantineID, expectedID); err == nil {
				t.Fatal("untrusted evidence was replayed")
			}
			if client.XLen(context.Background(), DefaultStream).Val() != 0 ||
				client.Exists(context.Background(), replayMarkerKey(DefaultStream, DefaultQuarantineStream, quarantineID)).Val() != 0 ||
				client.XLen(context.Background(), DefaultQuarantineStream).Val() != 1 {
				t.Fatal("rejected evidence changed Redis state")
			}
		})
	}
}

type mutateReplayEvalClient struct {
	*redis.Client
	once   sync.Once
	mutate func()
}

func (c *mutateReplayEvalClient) Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	c.once.Do(c.mutate)
	return c.Client.Eval(ctx, script, keys, args...)
}

func TestQuarantineReplayScriptRejectsEvidenceChangedAfterRead(t *testing.T) {
	_, client := newReplayTestClient(t)
	keyring, previous := replayTestAuth(t)
	quarantineID := seedReplayQuarantine(t, client, previous, nil)
	wrapped := &mutateReplayEvalClient{Client: client, mutate: func() {
		if client.XDel(context.Background(), DefaultQuarantineStream, quarantineID).Err() != nil {
			t.Fatal("source mutation delete failed")
		}
	}}
	replayer, err := NewQuarantineReplayer(wrapped, QuarantineReplayConfig{EnvelopeAuth: keyring})
	if err != nil {
		t.Fatal("replayer setup failed")
	}
	if _, err := replayer.Replay(context.Background(), quarantineID, testAgentID); err == nil {
		t.Fatal("changed evidence was replayed")
	}
	if client.XLen(context.Background(), DefaultStream).Val() != 0 ||
		client.XLen(context.Background(), DefaultQuarantineStream).Val() != 0 {
		t.Fatal("TOCTOU rejection changed stream state")
	}
}

type loseReplayResponseClient struct {
	*redis.Client
	once sync.Once
}

func (c *loseReplayResponseClient) Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	command := c.Client.Eval(ctx, script, keys, args...)
	if _, err := command.Result(); err != nil {
		return command
	}
	lost := false
	c.once.Do(func() { lost = true })
	if !lost {
		return command
	}
	failed := redis.NewCmd(ctx)
	failed.SetErr(errors.New("replay response secret sentinel"))
	return failed
}

func TestQuarantineReplayCommitResponseLossRetriesFromMarker(t *testing.T) {
	_, client := newReplayTestClient(t)
	keyring, previous := replayTestAuth(t)
	quarantineID := seedReplayQuarantine(t, client, previous, nil)
	replayer, err := NewQuarantineReplayer(&loseReplayResponseClient{Client: client}, QuarantineReplayConfig{EnvelopeAuth: keyring})
	if err != nil {
		t.Fatal("replayer setup failed")
	}
	if _, err := replayer.Replay(context.Background(), quarantineID, testAgentID); err == nil {
		t.Fatal("lost response was reported as success")
	}
	result, err := replayer.Replay(context.Background(), quarantineID, testAgentID)
	if err != nil || !result.AlreadyReplayed || client.XLen(context.Background(), DefaultStream).Val() != 1 ||
		client.XLen(context.Background(), DefaultQuarantineStream).Val() != 1 {
		t.Fatalf("retry = (%+v,%v) raw=%d evidence=%d", result, err,
			client.XLen(context.Background(), DefaultStream).Val(),
			client.XLen(context.Background(), DefaultQuarantineStream).Val())
	}
}

type replayResultClient struct {
	*redis.Client
	value any
	panic bool
}

func (c *replayResultClient) Eval(ctx context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	if c.panic {
		panic("replay eval secret sentinel")
	}
	command := redis.NewCmd(ctx)
	command.SetVal(c.value)
	return command
}

func TestQuarantineReplayRejectsPanicAndMalformedRedisSuccess(t *testing.T) {
	tests := []replayResultClient{
		{value: nil},
		{value: []any{int64(2)}},
		{value: []any{int64(0), "1-0"}},
		{value: []any{int64(2), "0-0"}},
		{panic: true},
	}
	for index := range tests {
		_, client := newReplayTestClient(t)
		keyring, previous := replayTestAuth(t)
		quarantineID := seedReplayQuarantine(t, client, previous, nil)
		tests[index].Client = client
		replayer, err := NewQuarantineReplayer(&tests[index], QuarantineReplayConfig{EnvelopeAuth: keyring})
		if err != nil {
			t.Fatal("replayer setup failed")
		}
		if _, err := replayer.Replay(context.Background(), quarantineID, testAgentID); err == nil {
			t.Fatalf("case %d accepted unsafe Redis result", index)
		}
		if client.XLen(context.Background(), DefaultStream).Val() != 0 {
			t.Fatalf("case %d changed raw stream", index)
		}
	}
}

func TestValidateQuarantineReplayInput(t *testing.T) {
	if err := ValidateQuarantineReplayInput("1-0", testAgentID); err != nil {
		t.Fatal("valid replay input rejected")
	}
	for _, input := range [][2]string{
		{"0-0", testAgentID}, {"01-0", testAgentID}, {"1-0", "not-an-agent"},
	} {
		if err := ValidateQuarantineReplayInput(input[0], input[1]); err == nil {
			t.Fatalf("invalid replay input accepted: %q %q", input[0], input[1])
		}
	}
}

func TestQuarantineReplayRejectsInvalidConfiguredSourceGroup(t *testing.T) {
	keyring, _ := replayTestAuth(t)
	_, client := newReplayTestClient(t)
	for _, group := range []string{" bad-group", "bad-group\n", strings.Repeat("g", maxGroupNameBytes+1)} {
		if _, err := NewQuarantineReplayer(client, QuarantineReplayConfig{
			SourceGroup: group, EnvelopeAuth: keyring,
		}); err == nil {
			t.Fatal("invalid source group was accepted")
		}
	}
}
