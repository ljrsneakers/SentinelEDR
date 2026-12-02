package scan

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/storage"
)

type fakeEventRecordingWriter struct {
	calls  int
	event  int64
	input  storage.RecordingInput
	id     string
	err    error
	panicV any
}

func (f *fakeEventRecordingWriter) SaveEventRecording(_ context.Context, eventID int64, in storage.RecordingInput) (string, error) {
	f.calls++
	if f.panicV != nil {
		panic(f.panicV)
	}
	f.event, f.input = eventID, in
	return f.id, f.err
}

func validRecordingRecord(ts time.Time) pipeline.Record {
	stamp := ts.UTC().Format(time.RFC3339Nano)
	return pipeline.Record{AgentID: "agent-recording", Event: model.Event{
		Seq: 7, Type: "process", Severity: "high", Score: 90, Timestamp: ts,
		Data: map[string]any{"recording_v1": map[string]any{
			"session_kind": "reverse_shell", "actor_user": "uid:1000", "trace_key": "proc:42",
			"started_at": stamp, "ended_at": stamp,
			"timeline": []any{map[string]any{"ts": stamp, "kind": "exec", "detail": "rule=reverse_shell process=bash pid=42 ppid=7"}},
		}},
	}}
}

func TestProcessorPersistsMetadataRecordingByDurableEventID(t *testing.T) {
	store := &fakeStore{}
	writer := &fakeEventRecordingWriter{id: "13500000-0000-4000-8000-000000000031"}
	p := NewProcessor(nil, nil, nil, "", store, nil).WithRecordings(writer)
	if err := p.Handle(context.Background(), validRecordingRecord(time.Date(2026, 8, 20, 1, 2, 3, 0, time.UTC))); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if writer.calls != 1 || writer.event != 1 || writer.input.OrgID != storage.DefaultOrgID ||
		writer.input.ServerID != testProcessorServerID || len(writer.input.Timeline) != 1 {
		t.Fatalf("writer state = %+v calls=%d event=%d", writer.input, writer.calls, writer.event)
	}
}

func TestProcessorMalformedRecordingIsACKedAfterRawEvent(t *testing.T) {
	store := &fakeStore{}
	writer := &fakeEventRecordingWriter{id: "13500000-0000-4000-8000-000000000031"}
	rec := validRecordingRecord(time.Now().UTC())
	payload, ok := rec.Event.Data["recording_v1"].(map[string]any)
	if !ok {
		t.Fatal("missing recording payload fixture")
	}
	payload["actor_user"] = "uid:1000\nsecret"
	p := NewProcessor(nil, nil, nil, "", store, nil).WithRecordings(writer)
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("deterministic invalid recording should ACK: %v", err)
	}
	if len(store.events) != 1 || writer.calls != 0 {
		t.Fatalf("events=%d writer calls=%d", len(store.events), writer.calls)
	}
}

func TestProcessorRecordingStoreFailureRetainsRetry(t *testing.T) {
	for _, writer := range []*fakeEventRecordingWriter{
		{err: errors.New("sensitive recording store error")},
		{err: storage.ErrInvalidEventRecordingLineage},
		{panicV: "sensitive recording store panic"},
		{id: "bad-id"},
	} {
		p := NewProcessor(nil, nil, nil, "", &fakeStore{}, nil).WithRecordings(writer)
		if err := p.Handle(context.Background(), validRecordingRecord(time.Now().UTC())); !errors.Is(err, errRecordingPersistence) {
			t.Fatalf("error = %v, want fixed recording persistence category", err)
		}
	}
}
