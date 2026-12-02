package storage

// recordings.go 契约的 pgx 实现。方法挂在 storage.go/postgres.go 定义的 *Postgres 上
// (Go 允许同包跨文件为同一类型加方法),直接复用 p.pool、nullStr、nullTime、ErrNotFound
// 等既有符号,不重定义。底层 session_recordings 表在 0001 基线里已存在；M4.237a
// 的 0014 迁移只增加来源 Event 幂等列和 Worker 最小权限。
//
// 两类职责:
//   录像写入(SaveRecording)—— 时间线经 SanitizeTimeline 收束后整存 JSONB;可空文本列用
//     nullStr、src_ip 额外经 validINET 兜掉非法地址(避免 ::inet 转型整行失败);起止时间用
//     nullTime。
//   回放读(ListRecordings/GetRecording)—— 列表用 jsonb_array_length 在库内算事件数(不拉
//     整条时间线),详情把 timeline JSONB 解码回 []RecordingEvent 供前端回放。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/jackc/pgx/v5"
)

// 编译期断言:*Postgres 满足会话录像存储并集契约(写入 + 回放读)。经类型断言在 api/worker
// 装配处取用,不并入 Store 主并集(与 ReportStore/ChainStore/CommandStore 一致)。
var _ RecordingStore = (*Postgres)(nil)
var _ EventRecordingWriter = (*Postgres)(nil)

// SaveRecording 落一条会话录像并返回其生成的 uuid。session_kind 经 NormalizeSessionKind 归一
// 为已知非空值;actor_user/trace_key/storage_ref 用 nullStr(空 => NULL);src_ip 经 validINET
// 校验(非法地址落 NULL,防止 ::inet 转型让整行 INSERT 失败)后再 nullStr + $N::inet 转型;
// timeline 经 SanitizeTimeline 收束(条数/单条长度兜底)后 json.Marshal 成 JSONB,空时间线兜底
// 为 "[]"(与列 DEFAULT '[]' 语义一致,绝不写 JSON null);started_at/ended_at 用 nullTime
// (零时间 => NULL)。org_id/server_id 为必填 uuid,显式 ::uuid 转型。
func (p *Postgres) SaveRecording(ctx context.Context, in RecordingInput) (string, error) {
	// 时间线收束后整存;nil/空切片兜底为非 nil 空切片,使 json.Marshal 得到 "[]" 而非 "null"。
	tl := SanitizeTimeline(in.Timeline)
	if tl == nil {
		tl = []RecordingEvent{}
	}
	timelineJSON, err := json.Marshal(tl)
	if err != nil {
		return "", fmt.Errorf("storage: save recording: marshal timeline: %w", err)
	}

	var id string
	if err := p.pool.QueryRow(ctx,
		`INSERT INTO session_recordings
		   (org_id, server_id, session_kind, actor_user, src_ip, trace_key, timeline, storage_ref, started_at, ended_at)
		 VALUES ($1::uuid, $2::uuid, $3, $4, $5::inet, $6, $7, $8, $9, $10)
		 RETURNING id::text`,
		in.OrgID,
		in.ServerID,
		NormalizeSessionKind(in.SessionKind),
		nullStr(in.ActorUser),
		nullStr(validINET(in.SrcIP)),
		nullStr(in.TraceKey),
		timelineJSON,
		nullStr(in.StorageRef),
		nullTime(in.StartedAt),
		nullTime(in.EndedAt),
	).Scan(&id); err != nil {
		return "", fmt.Errorf("storage: save recording: %w", err)
	}
	return id, nil
}

// SaveEventRecording 保存一条由已持久 Event 派生、经过严格验证的 metadata-only
// 录像。事务先证明 source_event_id 在分区 events 中唯一且 org/server 与录像一致；
// source_event_id 的部分唯一索引使重试只能返回谱系相同的原录像 UUID。
func (p *Postgres) SaveEventRecording(ctx context.Context, sourceEventID int64, in RecordingInput) (string, error) {
	if ValidateEventRecordingInput(sourceEventID, in) != nil {
		return "", ErrInvalidEventRecordingInput
	}
	timelineJSON, err := json.Marshal(in.Timeline)
	if err != nil {
		return "", ErrInvalidEventRecordingInput
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("storage: save event recording: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// events 的分区主键是 (id,created_at)，不能靠一个伪造的单列外键证明来源。
	// 因此必须同时证明该全局 Event ID 恰好出现一次，并继承其冻结 org/server。
	var sourceOK bool
	if err := tx.QueryRow(ctx,
		`SELECT count(*)=1
		        AND COALESCE(bool_and(org_id=$2::uuid AND server_id=$3::uuid),false)
		   FROM events
		  WHERE id=$1`,
		sourceEventID, in.OrgID, in.ServerID,
	).Scan(&sourceOK); err != nil {
		return "", fmt.Errorf("storage: save event recording: validate source event: %w", err)
	}
	if !sourceOK {
		return "", ErrInvalidEventRecordingLineage
	}

	var id string
	err = tx.QueryRow(ctx,
		`INSERT INTO session_recordings
		   (org_id, server_id, session_kind, actor_user, src_ip, trace_key, timeline,
		    storage_ref, started_at, ended_at, source_event_id)
		 VALUES ($1::uuid, $2::uuid, $3, $4, $5::inet, $6, $7, NULL, $8, $9, $10)
		 ON CONFLICT (source_event_id) WHERE source_event_id IS NOT NULL
		 DO NOTHING
		 RETURNING id::text`,
		in.OrgID, in.ServerID, in.SessionKind, nullStr(in.ActorUser), nullStr(in.SrcIP),
		nullStr(in.TraceKey), timelineJSON, in.StartedAt, in.EndedAt, sourceEventID,
	).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx,
			`SELECT id::text
			   FROM session_recordings
			  WHERE source_event_id=$1
			    AND org_id=$2::uuid
			    AND server_id=$3::uuid`,
			sourceEventID, in.OrgID, in.ServerID,
		).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrInvalidEventRecordingLineage
		}
	}
	if err != nil {
		return "", fmt.Errorf("storage: save event recording: %w", err)
	}
	if !validFindingUUID(id) {
		return "", ErrInvalidEventRecordingInput
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("storage: save event recording: commit: %w", err)
	}
	return id, nil
}

// ListRecordings 返回 org 下匹配 q 的录像元信息(不含时间线),按 (created_at,id) 严格倒序分页。事件数
// 用 COALESCE(jsonb_array_length(timeline),0) 在库内算出,故列表不必把整条时间线拉进内存;
// actor_user/trace_key 用 COALESCE(...,”) 折叠 NULL 再由 omitempty 省键;src_ip 用 host()
// 去掉 INET 掩码后 COALESCE 兜底。ServerID/TraceKey/SessionKind 非空才作精确过滤,用与
// ListReports 相同的动态 add() 拼参模式,占位符与 args 一一对应,绝不把用户串嵌入 SQL。
// LIMIT 用 ClampRecordingListLimit；成对 Before/BeforeID 走复合游标，旧 Offset 负数归零。
// started_at/ended_at 扫入 *time.Time(NULL => nil)。结果恒为非 nil 切片(无匹配则为空切片)。
func (p *Postgres) ListRecordings(ctx context.Context, q RecordingListQuery) ([]RecordingMeta, error) {
	if ValidateRecordingPagination(q) != nil {
		return nil, ErrInvalidRecordingResult
	}
	var sb strings.Builder
	sb.WriteString(`SELECT id::text, server_id::text,
       CASE WHEN octet_length(session_kind) BETWEEN 1 AND $2 THEN session_kind ELSE '' END,
       CASE WHEN octet_length(COALESCE(actor_user,'')) <= $3 THEN COALESCE(actor_user,'') ELSE '' END,
       COALESCE(host(src_ip),''),
       CASE WHEN octet_length(COALESCE(trace_key,'')) <= $4 THEN COALESCE(trace_key,'') ELSE '' END,
       CASE WHEN jsonb_typeof(timeline)='array'
            THEN CASE WHEN jsonb_array_length(timeline) <= $5 THEN jsonb_array_length(timeline) ELSE 0 END
            ELSE 0 END,
       started_at, ended_at, created_at,
       (octet_length(session_kind) BETWEEN 1 AND $2
        AND octet_length(COALESCE(actor_user,'')) <= $3
        AND octet_length(COALESCE(trace_key,'')) <= $4
        AND CASE WHEN jsonb_typeof(timeline)='array'
                 THEN jsonb_array_length(timeline) <= $5 ELSE FALSE END) AS fields_ok
  FROM session_recordings WHERE org_id=$1`)

	args := []any{q.OrgID, MaxRecordingSessionKindBytes, MaxRecordingActorUserBytes,
		MaxRecordingTraceKeyBytes, MaxRecordingTimeline}
	n := 5
	add := func(v any) int {
		args = append(args, v)
		n++
		return n
	}

	if q.ServerID != "" {
		fmt.Fprintf(&sb, " AND server_id=$%d", add(q.ServerID))
	}
	if q.TraceKey != "" {
		fmt.Fprintf(&sb, " AND trace_key=$%d", add(q.TraceKey))
	}
	if q.SessionKind != "" {
		fmt.Fprintf(&sb, " AND session_kind=$%d", add(q.SessionKind))
	}
	if !q.Before.IsZero() {
		timeArg := add(q.Before)
		idArg := add(q.BeforeID)
		fmt.Fprintf(&sb, " AND (created_at, id) < ($%d, $%d::uuid)", timeArg, idArg)
	}

	limit := ClampRecordingListLimit(q.Limit)
	offset := q.Offset
	if offset < 0 {
		offset = 0
	}
	fmt.Fprintf(&sb, " ORDER BY created_at DESC, id DESC LIMIT $%d", add(limit))
	if q.Before.IsZero() {
		fmt.Fprintf(&sb, " OFFSET $%d", add(offset))
	}

	rows, err := p.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list recordings: %w", err)
	}
	defer rows.Close()

	recs := make([]RecordingMeta, 0, limit)
	for rows.Next() {
		var m RecordingMeta
		var fieldsOK bool
		// started_at/ended_at 扫入 *time.Time:NULL => nil(见结构体注释),非空 => 具体时刻。
		if err := rows.Scan(
			&m.ID, &m.ServerID, &m.SessionKind,
			&m.ActorUser, &m.SrcIP, &m.TraceKey,
			&m.EventCount, &m.StartedAt, &m.EndedAt, &m.CreatedAt, &fieldsOK,
		); err != nil {
			return nil, fmt.Errorf("storage: list recordings: scan: %w", err)
		}
		if !fieldsOK {
			return nil, ErrInvalidRecordingResult
		}
		recs = append(recs, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list recordings: rows: %w", err)
	}
	if err := ValidateRecordingMetaList(recs, limit); err != nil {
		return nil, ErrInvalidRecordingResult
	}
	return recs, nil
}

// GetRecording 返回单条录像(含时间线)。按 id+org 双条件定位:id=$2::uuid 显式转型,org_id=$1
// 保证租户隔离,故 pgx.ErrNoRows 既覆盖"不存在"也覆盖"不属于该 org",一律映射为 ErrNotFound,
// 让 api 层回 404 而非 500;其它错误包裹返回。actor_user/trace_key/storage_ref 用 COALESCE(...,”)
// 兜底 NULL,src_ip 用 host() 去掩码,started_at/ended_at 扫入 *time.Time 保留 NULL 语义;timeline
// JSONB 解码回 []RecordingEvent(空数组 => nil 时间线),EventCount 由 len(Timeline) 回填。
func (p *Postgres) GetRecording(ctx context.Context, orgID, id string) (StoredRecording, error) {
	var r StoredRecording
	var tlBytes []byte
	var fieldsOK bool
	err := p.pool.QueryRow(ctx,
		`SELECT id::text, server_id::text,
       CASE WHEN octet_length(session_kind) BETWEEN 1 AND $3 THEN session_kind ELSE '' END,
       CASE WHEN octet_length(COALESCE(actor_user,'')) <= $4 THEN COALESCE(actor_user,'') ELSE '' END,
       COALESCE(host(src_ip),''),
       CASE WHEN octet_length(COALESCE(trace_key,'')) <= $5 THEN COALESCE(trace_key,'') ELSE '' END,
       CASE WHEN jsonb_typeof(timeline)='array'
            THEN CASE WHEN jsonb_array_length(timeline) <= $6
                           AND octet_length(timeline::text) <= $7
                      THEN timeline ELSE '[]'::jsonb END
            ELSE '[]'::jsonb END,
       CASE WHEN octet_length(COALESCE(storage_ref,'')) <= $8 THEN COALESCE(storage_ref,'') ELSE '' END,
       started_at, ended_at, created_at,
       (octet_length(session_kind) BETWEEN 1 AND $3
        AND octet_length(COALESCE(actor_user,'')) <= $4
        AND octet_length(COALESCE(trace_key,'')) <= $5
        AND CASE WHEN jsonb_typeof(timeline)='array'
                 THEN jsonb_array_length(timeline) <= $6
                      AND octet_length(timeline::text) <= $7
                 ELSE FALSE END
        AND octet_length(COALESCE(storage_ref,'')) <= $8) AS fields_ok
  FROM session_recordings WHERE id=$2::uuid AND org_id=$1`,
		orgID, id, MaxRecordingSessionKindBytes, MaxRecordingActorUserBytes,
		MaxRecordingTraceKeyBytes, MaxRecordingTimeline, MaxRecordingTimelineJSONBytes,
		MaxRecordingStorageRefBytes,
	).Scan(
		&r.ID, &r.ServerID, &r.SessionKind,
		&r.ActorUser, &r.SrcIP, &r.TraceKey,
		&tlBytes, &r.StorageRef, &r.StartedAt, &r.EndedAt, &r.CreatedAt, &fieldsOK,
	)
	switch {
	case err == nil:
		if !fieldsOK {
			return StoredRecording{}, ErrInvalidRecordingResult
		}
		timeline, decodeErr := decodeRecordingTimeline(tlBytes)
		if decodeErr != nil {
			return StoredRecording{}, ErrInvalidRecordingResult
		}
		r.Timeline = timeline
		r.EventCount = len(r.Timeline)
		if validateErr := ValidateStoredRecording(r); validateErr != nil {
			return StoredRecording{}, ErrInvalidRecordingResult
		}
		return r, nil
	case errors.Is(err, pgx.ErrNoRows):
		return StoredRecording{}, ErrNotFound
	default:
		return StoredRecording{}, fmt.Errorf("storage: get recording: %w", err)
	}
}

// validINET 校验来源地址:能被 net.ParseIP 解析(IPv4 或 IPv6)才原样返回,否则返回空串(由
// 调用方 nullStr 落成 NULL)。防止 agent 送来畸形/带端口/带主机名的 src_ip 让 $N::inet 转型
// 抛错、连累整行录像写入失败。
func validINET(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if net.ParseIP(s) == nil {
		return ""
	}
	return s
}
