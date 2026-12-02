package storage

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func validRecordingForBoundary() StoredRecording {
	ts := time.Date(2026, 8, 17, 8, 0, 0, 0, time.UTC)
	started := ts
	ended := ts.Add(time.Minute)
	return StoredRecording{
		RecordingMeta: RecordingMeta{
			ID:          "13500000-0000-4000-8000-000000000021",
			ServerID:    "13500000-0000-4000-8000-000000000022",
			SessionKind: "ssh_pty",
			ActorUser:   "root",
			SrcIP:       "45.9.148.99",
			TraceKey:    "trace-safe",
			EventCount:  1,
			StartedAt:   &started,
			EndedAt:     &ended,
			CreatedAt:   ts,
		},
		Timeline:   []RecordingEvent{{TS: ts, Kind: "exec", Detail: "whoami"}},
		StorageRef: "s3://recordings/safe",
	}
}

func TestValidateRecordingMetaListBoundary(t *testing.T) {
	valid := validRecordingForBoundary().RecordingMeta
	if err := ValidateRecordingMetaList([]RecordingMeta{valid}, 1); err != nil {
		t.Fatalf("valid meta: %v", err)
	}

	tests := []struct {
		name string
		edit func(*RecordingMeta)
	}{
		{"bad id", func(m *RecordingMeta) { m.ID = "not-a-uuid" }},
		{"bad server", func(m *RecordingMeta) { m.ServerID = "A3500000-0000-4000-8000-000000000022" }},
		{"bad session", func(m *RecordingMeta) { m.SessionKind = "SSH_PTY" }},
		{"actor oversized", func(m *RecordingMeta) { m.ActorUser = strings.Repeat("a", MaxRecordingActorUserBytes+1) }},
		{"actor invalid utf8", func(m *RecordingMeta) { m.ActorUser = string([]byte{0xff}) }},
		{"actor newline", func(m *RecordingMeta) { m.ActorUser = "root\nsecret" }},
		{"bad ip", func(m *RecordingMeta) { m.SrcIP = "1.2.3.4:22" }},
		{"noncanonical ip", func(m *RecordingMeta) { m.SrcIP = "2001:0db8::1" }},
		{"trace oversized", func(m *RecordingMeta) { m.TraceKey = strings.Repeat("t", MaxRecordingTraceKeyBytes+1) }},
		{"event count", func(m *RecordingMeta) { m.EventCount = MaxRecordingTimeline + 1 }},
		{"zero created", func(m *RecordingMeta) { m.CreatedAt = time.Time{} }},
		{"reversed times", func(m *RecordingMeta) { m.StartedAt, m.EndedAt = m.EndedAt, m.StartedAt }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := valid
			tc.edit(&got)
			if err := ValidateRecordingMetaList([]RecordingMeta{got}, 1); !errors.Is(err, ErrInvalidRecordingResult) {
				t.Fatalf("err=%v, want fixed invalid result", err)
			}
		})
	}
	if err := ValidateRecordingMetaList([]RecordingMeta{valid, valid}, 1); !errors.Is(err, ErrInvalidRecordingResult) {
		t.Fatalf("over-limit err=%v", err)
	}
}

func TestValidateRecordingMetaListRequiresStrictCompositeOrder(t *testing.T) {
	newer := validRecordingForBoundary().RecordingMeta
	older := newer
	older.ID = "13500000-0000-4000-8000-000000000020"
	if err := ValidateRecordingMetaList([]RecordingMeta{newer, older}, 2); err != nil {
		t.Fatalf("valid same-time order: %v", err)
	}
	for _, items := range [][]RecordingMeta{
		{older, newer},
		{newer, newer},
		{newer, func() RecordingMeta { v := older; v.CreatedAt = newer.CreatedAt.Add(time.Second); return v }()},
	} {
		if err := ValidateRecordingMetaList(items, 2); !errors.Is(err, ErrInvalidRecordingResult) {
			t.Fatalf("invalid order err=%v, items=%+v", err, items)
		}
	}
}

func TestValidateRecordingPagination(t *testing.T) {
	before := time.Date(2026, 8, 18, 5, 6, 7, 0, time.UTC)
	id := "13500000-0000-4000-8000-000000000021"
	for _, q := range []RecordingListQuery{{}, {Offset: -1}, {Before: before, BeforeID: id}} {
		if err := ValidateRecordingPagination(q); err != nil {
			t.Fatalf("valid pagination %+v: %v", q, err)
		}
	}
	for _, q := range []RecordingListQuery{
		{Before: before}, {BeforeID: id}, {Before: before, BeforeID: "bad"},
		{Before: before, BeforeID: id, Offset: 1},
	} {
		if err := ValidateRecordingPagination(q); !errors.Is(err, ErrInvalidRecordingResult) {
			t.Fatalf("invalid pagination %+v: %v", q, err)
		}
	}
}

func TestValidateStoredRecordingBoundary(t *testing.T) {
	valid := validRecordingForBoundary()
	valid.Timeline[0].Detail = strings.Repeat("d", MaxRecordingDetail)
	if err := ValidateStoredRecording(valid); err != nil {
		t.Fatalf("exact detail: %v", err)
	}

	tests := []struct {
		name string
		edit func(*StoredRecording)
	}{
		{"count mismatch", func(r *StoredRecording) { r.EventCount = 0 }},
		{"bad event time", func(r *StoredRecording) { r.Timeline[0].TS = time.Time{} }},
		{"bad event kind", func(r *StoredRecording) { r.Timeline[0].Kind = "command" }},
		{"detail oversized", func(r *StoredRecording) { r.Timeline[0].Detail = strings.Repeat("x", MaxRecordingDetail+1) }},
		{"detail invalid utf8", func(r *StoredRecording) { r.Timeline[0].Detail = string([]byte{0xff}) }},
		{"storage oversized", func(r *StoredRecording) { r.StorageRef = strings.Repeat("s", MaxRecordingStorageRefBytes+1) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := validRecordingForBoundary()
			tc.edit(&got)
			if err := ValidateStoredRecording(got); !errors.Is(err, ErrInvalidRecordingResult) {
				t.Fatalf("err=%v, want fixed invalid result", err)
			}
		})
	}

	tooMany := validRecordingForBoundary()
	tooMany.Timeline = make([]RecordingEvent, MaxRecordingTimeline+1)
	tooMany.EventCount = len(tooMany.Timeline)
	if err := ValidateStoredRecording(tooMany); !errors.Is(err, ErrInvalidRecordingResult) {
		t.Fatalf("too many events err=%v", err)
	}
}

func TestDecodeRecordingTimelineStrict(t *testing.T) {
	valid := []byte(`[{"ts":"2026-08-17T08:00:00Z","kind":"exec","detail":"ok"}]`)
	got, err := decodeRecordingTimeline(valid)
	if err != nil || len(got) != 1 || got[0].Detail != "ok" {
		t.Fatalf("valid decode=(%+v,%v)", got, err)
	}
	for _, payload := range []string{
		`null`, `{}`, `[null]`,
		`[{"ts":"2026-08-17T08:00:00Z","kind":"exec","extra":"secret"}]`,
		`[{"ts":"2026-08-17T08:00:00Z","kind":"unknown"}]`,
		`[{"ts":"0001-01-01T00:00:00Z","kind":"exec"}]`,
	} {
		if got, err := decodeRecordingTimeline([]byte(payload)); !errors.Is(err, ErrInvalidRecordingResult) || got != nil {
			t.Fatalf("payload %q => (%v,%v), want fixed failure", payload, got, err)
		}
	}
	empty, err := decodeRecordingTimeline([]byte(`[]`))
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty decode=(%#v,%v), want non-nil empty", empty, err)
	}
}
