package scan

import (
	"context"
	"errors"
	"time"

	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/storage"
)

const recordingPayloadKey = "recording_v1"

var errRecordingPersistence = errors.New("recording persistence failed")

func (p *Processor) ingestEventRecording(ctx context.Context, eventID int64, rec pipeline.Record) error {
	if p.recordings == nil {
		return nil
	}
	_, present := rec.Event.Data[recordingPayloadKey]
	if !present {
		return nil
	}
	ref, err := p.resolveRef(ctx, rec.AgentID)
	if err != nil {
		return err
	}
	in, _, ok := parseEventRecording(eventID, ref.OrgID, ref.ServerID, rec)
	if !ok || storage.ValidateEventRecordingInput(eventID, in) != nil {
		p.safeRecordingLog("invalid recording metadata retained as raw event")
		return nil
	}
	id, failed, invalid := callEventRecordingWriter(ctx, p.recordings, eventID, in)
	if invalid {
		p.safeRecordingLog("invalid recording metadata retained as raw event")
		return nil
	}
	if failed {
		return errRecordingPersistence
	}
	if id == "" || id != lowerASCII(id) || !validUUIDText(id) {
		return errRecordingPersistence
	}
	return nil
}

func (p *Processor) safeRecordingLog(message string) {
	defer func() { _ = recover() }()
	p.log.Warn(message)
}

func callEventRecordingWriter(ctx context.Context, writer storage.EventRecordingWriter, eventID int64, in storage.RecordingInput) (id string, failed, invalid bool) {
	failed = true
	defer func() {
		if recover() != nil {
			id = ""
			failed = true
			invalid = false
		}
	}()
	id, err := writer.SaveEventRecording(ctx, eventID, in)
	if err != nil {
		return "", !errors.Is(err, storage.ErrInvalidEventRecordingInput), errors.Is(err, storage.ErrInvalidEventRecordingInput)
	}
	return id, false, false
}

func parseEventRecording(eventID int64, orgID, serverID string, rec pipeline.Record) (storage.RecordingInput, bool, bool) {
	raw, present := rec.Event.Data[recordingPayloadKey]
	if !present {
		return storage.RecordingInput{}, false, true
	}
	object, ok := raw.(map[string]any)
	if !ok || len(object) != 6 || eventID <= 0 {
		return storage.RecordingInput{}, true, false
	}
	stringField := func(name string) (string, bool) {
		value, exists := object[name]
		if !exists {
			return "", false
		}
		text, typed := value.(string)
		return text, typed
	}
	sessionKind, okKind := stringField("session_kind")
	actorUser, okActor := stringField("actor_user")
	traceKey, okTrace := stringField("trace_key")
	startedRaw, okStarted := stringField("started_at")
	endedRaw, okEnded := stringField("ended_at")
	started, startedErr := time.Parse(time.RFC3339Nano, startedRaw)
	ended, endedErr := time.Parse(time.RFC3339Nano, endedRaw)
	rawTimeline, okTimeline := object["timeline"].([]any)
	if !okKind || !okActor || !okTrace || !okStarted || !okEnded ||
		startedErr != nil || endedErr != nil || !okTimeline || len(rawTimeline) == 0 ||
		len(rawTimeline) > storage.MaxRecordingTimeline {
		return storage.RecordingInput{}, true, false
	}
	timeline := make([]storage.RecordingEvent, 0, len(rawTimeline))
	for _, rawEvent := range rawTimeline {
		fields, typed := rawEvent.(map[string]any)
		if !typed || len(fields) != 3 {
			return storage.RecordingInput{}, true, false
		}
		tsRaw, tsOK := fields["ts"].(string)
		kind, kindOK := fields["kind"].(string)
		detail, detailOK := fields["detail"].(string)
		ts, tsErr := time.Parse(time.RFC3339Nano, tsRaw)
		if !tsOK || !kindOK || !detailOK || tsErr != nil {
			return storage.RecordingInput{}, true, false
		}
		timeline = append(timeline, storage.RecordingEvent{TS: ts, Kind: kind, Detail: detail})
	}
	return storage.RecordingInput{
		OrgID: orgID, ServerID: serverID, SessionKind: sessionKind,
		ActorUser: actorUser, TraceKey: traceKey, Timeline: timeline,
		StartedAt: started, EndedAt: ended,
	}, true, true
}

func lowerASCII(value string) string {
	buf := []byte(value)
	for i, c := range buf {
		if c >= 'A' && c <= 'Z' {
			buf[i] = c + ('a' - 'A')
		}
	}
	return string(buf)
}
