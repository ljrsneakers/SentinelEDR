package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// 录像只读成功值预算。既有写入允许 10,000 条、每条 detail 4 KiB；48 MiB
// 动态预算覆盖该正常上界，64 MiB JSON 文本预算则拒绝控制字符极端膨胀的历史行。
// 本边界只保护读取，不改变 SaveRecording 的兼容写入语义。
const (
	MaxRecordingSessionKindBytes   = 16
	MaxRecordingActorUserBytes     = 256
	MaxRecordingTraceKeyBytes      = 1 << 10
	MaxRecordingStorageRefBytes    = 2 << 10
	MaxRecordingListBatchBytes     = 2 << 20
	MaxRecordingTimelineBatchBytes = 48 << 20
	MaxRecordingTimelineJSONBytes  = 64 << 20

	recordingMetaFixedCost  = 256
	recordingEventFixedCost = 96
)

// ErrInvalidRecordingResult 是 PostgreSQL 或替代 Store 返回畸形/超量录像成功值时的
// 固定类别。不得包装原字段、时间线正文或 JSON 解码错误。
var ErrInvalidRecordingResult = errors.New("invalid recording result")

// ErrInvalidRecordingFilter 是录像列表筛选器不满足输入预算或枚举契约时的固定类别。
// 它不得包装调用方原值，避免 trace key 进入错误正文或日志。
var ErrInvalidRecordingFilter = errors.New("invalid recording filter")

// ErrInvalidEventRecordingInput 是派生录像输入畸形时的固定确定性类别；错误正文
// 永不包含元数据或时间线字节。
var ErrInvalidEventRecordingInput = errors.New("invalid event recording input")

// ErrInvalidEventRecordingLineage 表示 source_event_id 没有唯一对应同组织、同 Server
// 的已持久 Event，或幂等重放命中了谱系不一致的历史录像。该错误属于可恢复的持久
// 完整性失败，不得与正文确定性畸形混为一类后 ACK。
var ErrInvalidEventRecordingLineage = errors.New("invalid event recording lineage")

// ValidateEventRecordingInput 在 SQL 前验证更严格的 Agent→Worker 录像契约。
// 与兼容旧数据的 SaveRecording 不同，这里绝不归一、截断或把坏值静默改成 NULL。
func ValidateEventRecordingInput(sourceEventID int64, in RecordingInput) error {
	if sourceEventID <= 0 || !validFindingUUID(in.OrgID) || !validFindingUUID(in.ServerID) ||
		!validRecordingSessionKind(in.SessionKind) ||
		!validRecordingStrictText(in.ActorUser, MaxRecordingActorUserBytes) ||
		!validRecordingIP(in.SrcIP) ||
		!validRecordingStrictText(in.TraceKey, MaxRecordingTraceKeyBytes) ||
		in.StorageRef != "" || len(in.Timeline) == 0 || len(in.Timeline) > MaxRecordingTimeline ||
		!validFindingTime(in.StartedAt) || !validFindingTime(in.EndedAt) || in.StartedAt.After(in.EndedAt) {
		return ErrInvalidEventRecordingInput
	}
	used := len(in.ActorUser) + len(in.SrcIP) + len(in.TraceKey)
	for i := range in.Timeline {
		event := in.Timeline[i]
		cost, ok := recordingEventCost(event)
		if !ok || !validRecordingStrictText(event.Detail, MaxRecordingDetail) ||
			event.TS.Before(in.StartedAt) || event.TS.After(in.EndedAt) ||
			cost > MaxRecordingTimelineBatchBytes-used {
			return ErrInvalidEventRecordingInput
		}
		used += cost
	}
	return nil
}

// ValidateRecordingTraceKeyFilter 验证可选的精确 trace_key 筛选器。空值表示不筛选；
// 非空值保持大小写与 Unicode 原样，但必须满足既有录像成功值的字节和行边界。
func ValidateRecordingTraceKeyFilter(value string) error {
	if !validRecordingText(value, MaxRecordingTraceKeyBytes) {
		return ErrInvalidRecordingFilter
	}
	return nil
}

// ValidateRecordingSessionKindFilter 验证可选的精确 session_kind 筛选器。这里刻意
// 不调用 NormalizeSessionKind：未知筛选值必须失败，而不是被收敛成 other 后改变查询含义。
func ValidateRecordingSessionKindFilter(value string) error {
	if value != "" && !validRecordingSessionKind(value) {
		return ErrInvalidRecordingFilter
	}
	return nil
}

// ValidateRecordingMetaList 验证生效页大小、元数据字段及整页累计动态成本。
func ValidateRecordingMetaList(items []RecordingMeta, limit int) error {
	limit = ClampRecordingListLimit(limit)
	if len(items) > limit {
		return ErrInvalidRecordingResult
	}
	used := 0
	seen := make(map[string]struct{}, len(items))
	for i := range items {
		cost, ok := recordingMetaCost(items[i])
		_, duplicate := seen[items[i].ID]
		if !ok || duplicate || cost > MaxRecordingListBatchBytes-used ||
			(i > 0 && !recordingTupleBefore(items[i-1].CreatedAt, items[i-1].ID,
				items[i].CreatedAt, items[i].ID)) {
			return ErrInvalidRecordingResult
		}
		seen[items[i].ID] = struct{}{}
		used += cost
	}
	return nil
}

// recordingTupleBefore 要求 current 在 (created_at DESC,id DESC) 全序中严格位于
// previous 之后。规范 UUID 的小写文本顺序与 PostgreSQL uuid 的字节顺序一致。
func recordingTupleBefore(previousTime time.Time, previousID string, currentTime time.Time, currentID string) bool {
	return currentTime.Before(previousTime) ||
		(currentTime.Equal(previousTime) && currentID < previousID)
}

// ValidateStoredRecording 验证完整元数据、时间线条数/字段/累计成本以及 EventCount
// 一致性。nil 时间线兼容既有空回放语义，API 会将其冻结为非 nil 空数组。
func ValidateStoredRecording(recording StoredRecording) error {
	metaCost, ok := recordingMetaCost(recording.RecordingMeta)
	if !ok || len(recording.Timeline) > MaxRecordingTimeline ||
		recording.EventCount != len(recording.Timeline) ||
		!validRecordingText(recording.StorageRef, MaxRecordingStorageRefBytes) {
		return ErrInvalidRecordingResult
	}
	used := metaCost + len(recording.StorageRef)
	if used > MaxRecordingTimelineBatchBytes {
		return ErrInvalidRecordingResult
	}
	for i := range recording.Timeline {
		cost, valid := recordingEventCost(recording.Timeline[i])
		if !valid || cost > MaxRecordingTimelineBatchBytes-used {
			return ErrInvalidRecordingResult
		}
		used += cost
	}
	return nil
}

func recordingMetaCost(meta RecordingMeta) (int, bool) {
	if !validFindingUUID(meta.ID) || !validFindingUUID(meta.ServerID) ||
		!validRecordingSessionKind(meta.SessionKind) ||
		!validRecordingText(meta.ActorUser, MaxRecordingActorUserBytes) ||
		!validRecordingIP(meta.SrcIP) ||
		!validRecordingText(meta.TraceKey, MaxRecordingTraceKeyBytes) ||
		meta.EventCount < 0 || meta.EventCount > MaxRecordingTimeline ||
		!validFindingTime(meta.CreatedAt) {
		return 0, false
	}
	if meta.StartedAt != nil && !validFindingTime(*meta.StartedAt) {
		return 0, false
	}
	if meta.EndedAt != nil && !validFindingTime(*meta.EndedAt) {
		return 0, false
	}
	if meta.StartedAt != nil && meta.EndedAt != nil && meta.StartedAt.After(*meta.EndedAt) {
		return 0, false
	}
	return recordingMetaFixedCost + len(meta.ID) + len(meta.ServerID) + len(meta.SessionKind) +
		len(meta.ActorUser) + len(meta.SrcIP) + len(meta.TraceKey), true
}

func recordingEventCost(event RecordingEvent) (int, bool) {
	if !validFindingTime(event.TS) || !validRecordingEventKind(event.Kind) ||
		len(event.Detail) > MaxRecordingDetail || !utf8.ValidString(event.Detail) {
		return 0, false
	}
	return recordingEventFixedCost + len(event.Kind) + len(event.Detail), true
}

func validRecordingSessionKind(value string) bool {
	if len(value) == 0 || len(value) > MaxRecordingSessionKindBytes || !utf8.ValidString(value) {
		return false
	}
	_, ok := validSessionKinds[value]
	return ok
}

func validRecordingEventKind(value string) bool {
	if len(value) == 0 || !utf8.ValidString(value) {
		return false
	}
	_, ok := validRecordingEventKinds[value]
	return ok
}

func validRecordingText(value string, maximum int) bool {
	return len(value) <= maximum && utf8.ValidString(value) &&
		!strings.ContainsAny(value, "\x00\r\n")
}

func validRecordingStrictText(value string, maximum int) bool {
	if !validRecordingText(value, maximum) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validRecordingIP(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > MaxChainIPBytes || !utf8.ValidString(value) {
		return false
	}
	addr, err := netip.ParseAddr(value)
	return err == nil && addr.String() == value
}

// decodeRecordingTimeline 严格解码数据库 JSONB 成本已受限的数组。每项只允许
// ts/kind/detail 三个键，拒绝未知键、错误类型、null 与超量数组，并重建全新切片。
func decodeRecordingTimeline(payload []byte) ([]RecordingEvent, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || len(trimmed) > MaxRecordingTimelineJSONBytes || trimmed[0] != '[' {
		return nil, ErrInvalidRecordingResult
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(trimmed, &entries); err != nil || entries == nil || len(entries) > MaxRecordingTimeline {
		return nil, ErrInvalidRecordingResult
	}
	events := make([]RecordingEvent, 0, len(entries))
	for _, raw := range entries {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil || fields == nil || len(fields) < 2 || len(fields) > 3 {
			return nil, ErrInvalidRecordingResult
		}
		var event RecordingEvent
		ts, hasTS := fields["ts"]
		kind, hasKind := fields["kind"]
		if !hasTS || !hasKind || json.Unmarshal(ts, &event.TS) != nil || json.Unmarshal(kind, &event.Kind) != nil {
			return nil, ErrInvalidRecordingResult
		}
		if detail, ok := fields["detail"]; ok && json.Unmarshal(detail, &event.Detail) != nil {
			return nil, ErrInvalidRecordingResult
		}
		for key := range fields {
			if key != "ts" && key != "kind" && key != "detail" {
				return nil, ErrInvalidRecordingResult
			}
		}
		if _, ok := recordingEventCost(event); !ok {
			return nil, ErrInvalidRecordingResult
		}
		events = append(events, event)
	}
	return events, nil
}
