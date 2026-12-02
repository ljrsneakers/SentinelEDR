package pipeline

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/model"
)

const (
	maxStreamEventsPerBatch     = 1_024
	maxStreamBatchPayloadBytes  = 8 << 20
	maxStreamEventJSONDepth     = 20
	maxStreamTimestampTextBytes = 64
	maxStreamTimestampFuture    = time.Hour
)

var (
	errInvalidProducerBatch = errors.New("pipeline: invalid producer batch")
	errInvalidStreamRecord  = errors.New("pipeline: invalid stream record")
)

// encodeProducerBatch 在首次 XADD 前验证并冻结整批事件，防止包内直接调用制造部分队列提交。
func encodeProducerBatch(agentID string, events []model.Event) ([][]byte, error) {
	if !validCanonicalUUID(agentID) || len(events) == 0 || len(events) > maxStreamEventsPerBatch {
		return nil, errInvalidProducerBatch
	}
	payloads := make([][]byte, len(events))
	seen := make(map[uint64]struct{}, len(events))
	total := 0
	for i := range events {
		if events[i].Seq == 0 || events[i].Seq > model.MaxEventSequence ||
			!model.ValidEventSuccessValue(events[i]) {
			return nil, errInvalidProducerBatch
		}
		if _, exists := seen[events[i].Seq]; exists {
			return nil, errInvalidProducerBatch
		}
		seen[events[i].Seq] = struct{}{}
		payload, err := json.Marshal(&events[i])
		if err != nil || len(payload) > maxStreamBatchPayloadBytes-total ||
			!model.JSONDepthWithin(payload, maxStreamEventJSONDepth) {
			return nil, errInvalidProducerBatch
		}
		total += len(payload)
		payloads[i] = payload
	}
	return payloads, nil
}

// decodeStreamRecord 把 Redis 字段视为独立不可信信封；所有失败均折叠为固定毒记录类别。
func decodeStreamRecord(stream string, auth *EnvelopeAuth, values map[string]any) (string, model.Event, time.Time, error) {
	return decodeStreamRecordAt(stream, auth, values, time.Now().UTC())
}

func decodeStreamRecordAt(stream string, auth *EnvelopeAuth, values map[string]any, now time.Time) (string, model.Event, time.Time, error) {
	if len(values) != 6 || !validRedisName(stream, maxStreamNameBytes) || !auth.valid() {
		return "", model.Event{}, time.Time{}, errInvalidStreamRecord
	}
	agentID, ok := values["agent_id"].(string)
	if !ok || !validCanonicalUUID(agentID) {
		return "", model.Event{}, time.Time{}, errInvalidStreamRecord
	}
	raw, ok := values["event"].(string)
	if !ok || raw == "" || len(raw) > maxStreamBatchPayloadBytes || !utf8.ValidString(raw) {
		return "", model.Event{}, time.Time{}, errInvalidStreamRecord
	}
	timestampText, ok := values["ts"].(string)
	if !ok || timestampText == "" || len(timestampText) > maxStreamTimestampTextBytes {
		return "", model.Event{}, time.Time{}, errInvalidStreamRecord
	}
	version, ok := values["sig_v"].(string)
	if !ok || version != envelopeVersion {
		return "", model.Event{}, time.Time{}, errInvalidStreamRecord
	}
	kid, ok := values["kid"].(string)
	if !ok {
		return "", model.Event{}, time.Time{}, errInvalidStreamRecord
	}
	macText, ok := values["mac"].(string)
	if !ok || !auth.verify(stream, kid, macText, agentID, raw, timestampText) {
		return "", model.Event{}, time.Time{}, errInvalidStreamRecord
	}
	if !model.JSONDepthWithin([]byte(raw), maxStreamEventJSONDepth) {
		return "", model.Event{}, time.Time{}, errInvalidStreamRecord
	}
	var event model.Event
	if err := json.Unmarshal([]byte(raw), &event); err != nil || event.Seq == 0 ||
		event.Seq > model.MaxEventSequence ||
		!model.ValidEventSuccessValue(event) {
		return "", model.Event{}, time.Time{}, errInvalidStreamRecord
	}
	ingestedAt, err := time.Parse(time.RFC3339Nano, timestampText)
	if err != nil || ingestedAt.After(now.Add(maxStreamTimestampFuture)) {
		return "", model.Event{}, time.Time{}, errInvalidStreamRecord
	}
	return agentID, event, ingestedAt, nil
}

func validCanonicalUUID(value string) bool {
	if len(value) != 36 || value != strings.ToLower(value) ||
		value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' ||
		value[14] != '4' || !strings.ContainsRune("89ab", rune(value[19])) {
		return false
	}
	for i, char := range []byte(value) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		switch {
		case '0' <= char && char <= '9', 'a' <= char && char <= 'f':
		default:
			return false
		}
	}
	return true
}
