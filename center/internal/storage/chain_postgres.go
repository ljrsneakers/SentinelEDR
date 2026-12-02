package storage

// chain.go 契约的 pgx 实现。方法挂在 storage.go/postgres.go 定义的 *Postgres 上
// (Go 允许同包跨文件为同一类型加方法),直接复用 p.pool、nullStr、nullTime、
// marshalJSONObject、NormalizeSeverity、ErrNotFound 等既有符号,不重定义。底层
// attack_chains + attack_chain_events 两张表在 0001 基线里已存在,本文件只做无状态
// CRUD;"哪些事件属于同一条链"的关联身份由内存关联器持有,不落存储层。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// 编译期断言:*Postgres 满足攻击链读写并集契约(读列表/详情 + 写创建/汇总/追加)。
var _ ChainStore = (*Postgres)(nil)

// chainColumns 是 ListChains/GetChain 链头共用的投影列。集中一处,保证列表与详情的
// SELECT 顺序、Scan 顺序完全一致,改列时只改这里。可空文本列(site_id/src_ip/title/
// stage)在 SQL 层 COALESCE 成空串以便 omitempty;src_ip 用 host() 去掉 INET 的掩码
// 后缀;event_count 由相关子查询聚合(避免前端 N+1);started_at/last_at 保留 NULL 语义
// 交给 *time.Time 扫描(见 scanChain)。
var chainColumns = fmt.Sprintf(
	`c.id::text, c.server_id::text, COALESCE(c.site_id::text,''), `+
		`COALESCE(host(c.src_ip),''), `+
		`CASE WHEN c.title IS NULL OR octet_length(c.title)<=%d THEN COALESCE(c.title,'') ELSE '' END, `+
		`CASE WHEN c.stage IS NULL OR octet_length(c.stage)<=%d THEN COALESCE(c.stage,'') ELSE '' END, `+
		`c.total_score, c.severity::text, c.status::text, `+
		`LEAST((SELECT count(*) FROM attack_chain_events e WHERE e.chain_id=c.id),%d), `+
		`c.started_at, c.last_at, c.created_at, `+
		`((c.title IS NULL OR octet_length(c.title)<=%d) AND `+
		`(c.stage IS NULL OR octet_length(c.stage)<=%d))`,
	MaxChainTitleBytes, MaxChainStageBytes, MaxChainTimelineEvents+1,
	MaxChainTitleBytes, MaxChainStageBytes,
)

// chainTimelineQuery 是 GetChain 的时间线查询。attack_chain_events 没有 org_id 列,
// 因此除 chain_id 外再以 EXISTS 证明该链头属于调用组织($7);同组织结果与只按 chain_id
// 过滤完全相同,跨组织恒为空集。这样租户隔离不再只依赖前置链头查询的语句顺序。
const chainTimelineQuery = `SELECT seq, COALESCE(finding_id::text,''), occurred_at, ` +
	`CASE WHEN tactic IS NULL OR octet_length(tactic)<=$2 THEN COALESCE(tactic,'') ELSE '' END, ` +
	`CASE WHEN octet_length(action)<=$3 THEN action ELSE '' END, ` +
	`CASE WHEN description IS NULL OR octet_length(description)<=$4 THEN COALESCE(description,'') ELSE '' END, ` +
	`CASE WHEN entity_before IS NULL OR (jsonb_typeof(entity_before)='object' AND ` +
	`octet_length(entity_before::text)<=$5) THEN COALESCE(entity_before,'{}'::jsonb) ELSE '{}'::jsonb END, ` +
	`CASE WHEN entity_after IS NULL OR (jsonb_typeof(entity_after)='object' AND ` +
	`octet_length(entity_after::text)<=$5) THEN COALESCE(entity_after,'{}'::jsonb) ELSE '{}'::jsonb END, ` +
	`((tactic IS NULL OR octet_length(tactic)<=$2) AND octet_length(action)<=$3 AND ` +
	`(description IS NULL OR octet_length(description)<=$4) AND ` +
	`(entity_before IS NULL OR (jsonb_typeof(entity_before)='object' AND ` +
	`octet_length(entity_before::text)<=$5)) AND ` +
	`(entity_after IS NULL OR (jsonb_typeof(entity_after)='object' AND ` +
	`octet_length(entity_after::text)<=$5))) ` +
	`FROM attack_chain_events WHERE chain_id=$1 ` +
	`AND EXISTS (SELECT 1 FROM attack_chains c WHERE c.id=$1 AND c.org_id=$7) ` +
	`ORDER BY seq ASC LIMIT $6`

// scanChain 按 chainColumns 的顺序把一行扫入 Chain。started_at/last_at 可空,直接扫入
// *time.Time(NULL => nil,避免前端把零值时间误当真实时间);event_count 扫入 int。
// scanner 抽象为 pgx.Row,使 ListChains(rows)与 GetChain(单行)共用。
func scanChain(row pgx.Row) (Chain, bool, error) {
	var c Chain
	var fieldsOK bool
	err := row.Scan(
		&c.ID, &c.ServerID, &c.SiteID, &c.SrcIP, &c.Title, &c.Stage,
		&c.TotalScore, &c.Severity, &c.Status, &c.EventCount,
		&c.StartedAt, &c.LastAt, &c.CreatedAt, &fieldsOK,
	)
	return c, fieldsOK, err
}

// decodeChainEntities 把一列 JSONB 实体快照反序列化为 map[string]string。空字节
// (SQL NULL)与空对象 {} 一律归一为 nil —— 前者是真的没有,后者是写入侧 nil map 被
// marshalJSONObject 兜底成的 '{}' 噪音,呈现层都不需要,借 omitempty 省掉键。
func decodeChainEntities(b []byte) (map[string]string, error) {
	if len(b) == 0 {
		return nil, nil
	}
	m := make(map[string]string)
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if len(m) == 0 {
		return nil, nil
	}
	return m, nil
}

// CreateChain 插入一条新链并返回其生成的 uuid。可空文本列(site_id/src_ip/title/stage)
// 用 nullStr 映射空串为 NULL;severity 经 NormalizeSeverity 归一为合法 severity_t;
// started_at/last_at 用 nullTime 把零时间映射为 NULL 再由 SQL 的 COALESCE 兜底为 now();
// status 不在本行暴露,采用 DB 默认 'open'。site_id/src_ip 显式带 ::uuid / ::inet 转型,
// 使 NULL 也能落到正确列类型(org_id/server_id 为 NOT NULL 外键,按既有 finding 写法直接
// 传字符串,由 pgx 描述参数类型自动定型)。
func (p *Postgres) CreateChain(ctx context.Context, row ChainRow) (string, error) {
	var id string
	if err := p.pool.QueryRow(ctx,
		`INSERT INTO attack_chains
		   (org_id, server_id, site_id, src_ip, title, stage, total_score, severity, started_at, last_at)
		 VALUES ($1,$2,$3::uuid,$4::inet,$5,$6,$7,$8::severity_t, COALESCE($9,now()), COALESCE($10,now()))
		 RETURNING id::text`,
		row.OrgID,
		row.ServerID,
		nullStr(row.SiteID),
		nullStr(row.SrcIP),
		nullStr(row.Title),
		nullStr(row.Stage),
		row.TotalScore,
		NormalizeSeverity(row.Severity),
		nullTime(row.StartedAt),
		nullTime(row.LastAt),
	).Scan(&id); err != nil {
		return "", fmt.Errorf("storage: create chain: %w", err)
	}
	return id, nil
}

// UpdateChainRollup 刷新链的汇总字段(每并入一步新事件后调用)。空 title/stage/status
// 用 nullStr 映射为 NULL,配合 COALESCE 保持原值;severity 空 => nil(保持原值)、非空 =>
// NormalizeSeverity 归一;last_at 用 nullTime,零时间不更新最近活动;total_score 直接整体
// 覆盖(关联器已算好并入后的新总分)。链不存在(id+org 不匹配)时影响行数为 0 => 返回
// ErrNotFound,让 api 层据此回 404 而非静默成功。
func (p *Postgres) UpdateChainRollup(ctx context.Context, orgID, chainID string, r ChainRollup) error {
	// severity 的"空即保持原值"语义与文本列一致,但需先归一化再入库,故单独构造:空串
	// 保持 nil(触发 COALESCE 回退),非空归一为合法 severity_t。
	var severity any
	if r.Severity != "" {
		severity = NormalizeSeverity(r.Severity)
	}

	tag, err := p.pool.Exec(ctx,
		`UPDATE attack_chains SET
		   title=COALESCE($3,title),
		   stage=COALESCE($4,stage),
		   total_score=$5,
		   severity=COALESCE($6::severity_t,severity),
		   status=COALESCE($7::finding_status,status),
		   last_at=COALESCE($8,last_at)
		 WHERE id=$2 AND org_id=$1`,
		orgID,
		chainID,
		nullStr(r.Title),
		nullStr(r.Stage),
		r.TotalScore,
		severity,
		nullStr(r.Status),
		nullTime(r.LastAt),
	)
	if err != nil {
		return fmt.Errorf("storage: update chain rollup: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// AppendChainEvent 向链追加一步时间线并返回其自增 id。可空文本列(finding_id/tactic/
// description)用 nullStr 映射空串为 NULL;occurred_at 用 nullTime 把零时间映射为 NULL 再由
// COALESCE 兜底 now();entity_before/after 用 marshalJSONObject 渲染(nil map => '{}');
// action 由业务保证非空,原样写入。chain_id/finding_id 显式 ::uuid 转型,使 NULL 也能落到
// uuid 列;实体列显式 ::jsonb 转型,把文本负载解析为 JSONB。
func (p *Postgres) AppendChainEvent(ctx context.Context, row ChainEventRow) (int64, error) {
	before, err := marshalJSONObject(row.EntityBefore)
	if err != nil {
		return 0, fmt.Errorf("storage: append chain event: marshal entity_before: %w", err)
	}
	after, err := marshalJSONObject(row.EntityAfter)
	if err != nil {
		return 0, fmt.Errorf("storage: append chain event: marshal entity_after: %w", err)
	}

	var id int64
	if err := p.pool.QueryRow(ctx,
		`INSERT INTO attack_chain_events
		   (chain_id, finding_id, seq, occurred_at, tactic, action, entity_before, entity_after, description)
		 VALUES ($1::uuid,$2::uuid,$3,COALESCE($4,now()),$5,$6,$7::jsonb,$8::jsonb,$9)
		 RETURNING id`,
		row.ChainID,
		nullStr(row.FindingID),
		row.Seq,
		nullTime(row.OccurredAt),
		nullStr(row.Tactic),
		row.Action,
		before,
		after,
		nullStr(row.Description),
	).Scan(&id); err != nil {
		return 0, fmt.Errorf("storage: append chain event: %w", err)
	}
	return id, nil
}

// ListChains 返回 org 下匹配 q 的攻击链,按 COALESCE(last_at, created_at) DESC,id DESC
// 严格全序(最近活跃优先;链从未活动过则回落建行时间)。过滤条件用与 ListServers 相同的 add() 动态拼参模式,
// 保证占位符与 args 一一对应、绝不把用户串嵌入 SQL。limit 经 ClampChainLimit 收束到
// [1, MaxChainLimit],offset 负数归零。结果恒为非 nil 切片(无匹配则为空切片)。
func (p *Postgres) ListChains(ctx context.Context, q ChainQuery) ([]Chain, error) {
	var sb strings.Builder
	sb.WriteString(`SELECT ` + chainColumns + ` FROM attack_chains c WHERE c.org_id=$1`)

	args := []any{q.OrgID}
	n := 1
	add := func(v any) int {
		args = append(args, v)
		n++
		return n
	}

	if q.ServerID != "" {
		fmt.Fprintf(&sb, " AND c.server_id=$%d", add(q.ServerID))
	}
	if len(q.Severity) > 0 {
		fmt.Fprintf(&sb, " AND c.severity = ANY($%d::severity_t[])", add(q.Severity))
	}
	if len(q.Status) > 0 {
		fmt.Fprintf(&sb, " AND c.status = ANY($%d::finding_status[])", add(q.Status))
	}

	limit := ClampChainLimit(q.Limit)
	offset := q.Offset
	if offset < 0 {
		offset = 0
	}
	fmt.Fprintf(&sb, " ORDER BY COALESCE(c.last_at, c.created_at) DESC, c.id DESC LIMIT $%d", add(limit))
	fmt.Fprintf(&sb, " OFFSET $%d", add(offset))

	rows, err := p.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list chains: %w", err)
	}
	defer rows.Close()

	chains := make([]Chain, 0, limit)
	for rows.Next() {
		c, fieldsOK, err := scanChain(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: list chains: scan: %w", err)
		}
		if !fieldsOK {
			return nil, ErrInvalidChainResult
		}
		chains = append(chains, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list chains: rows: %w", err)
	}
	if err := ValidateChainList(chains, limit); err != nil {
		return nil, err
	}
	return chains, nil
}

// GetChain 返回单条链及其按 seq 升序的时间线(GET /chains/{id})。先按 id+org 查链头,
// pgx.ErrNoRows(不存在或不属于该 org)映射为 ErrNotFound,让 api 层回 404 而非 500;再查
// attack_chain_events 组装时间线,JSONB 实体反序列化为 map[string]string(空对象 => nil,
// 见 decodeChainEntities)。Timeline 恒为非 nil 切片(空链序列化为 [] 而非 null)。
func (p *Postgres) GetChain(ctx context.Context, orgID, chainID string) (ChainDetail, error) {
	head, fieldsOK, err := scanChain(p.pool.QueryRow(ctx,
		`SELECT `+chainColumns+` FROM attack_chains c WHERE c.id=$2 AND c.org_id=$1`,
		orgID, chainID,
	))
	switch {
	case err == nil:
		// 命中,继续查时间线。
	case errors.Is(err, pgx.ErrNoRows):
		return ChainDetail{}, ErrNotFound
	default:
		return ChainDetail{}, fmt.Errorf("storage: get chain: %w", err)
	}
	if !fieldsOK {
		return ChainDetail{}, ErrInvalidChainResult
	}
	if err := ValidateChainList([]Chain{head}, 1); err != nil {
		return ChainDetail{}, err
	}

	detail := ChainDetail{Chain: head, Timeline: make([]ChainEvent, 0, min(head.EventCount, MaxChainTimelineEvents))}

	rows, err := p.pool.Query(ctx, chainTimelineQuery,
		head.ID,
		MaxChainStageBytes,
		MaxChainActionBytes,
		MaxChainDescriptionBytes,
		MaxChainEntitiesJSONBytes,
		MaxChainTimelineEvents+1,
		orgID,
	)
	if err != nil {
		return ChainDetail{}, fmt.Errorf("storage: get chain: timeline: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			ev          ChainEvent
			beforeBytes []byte
			afterBytes  []byte
			fieldsOK    bool
		)
		if err := rows.Scan(
			&ev.Seq, &ev.FindingID, &ev.OccurredAt, &ev.Tactic,
			&ev.Action, &ev.Description, &beforeBytes, &afterBytes, &fieldsOK,
		); err != nil {
			return ChainDetail{}, fmt.Errorf("storage: get chain: scan event: %w", err)
		}
		if !fieldsOK || len(detail.Timeline) == MaxChainTimelineEvents {
			return ChainDetail{}, ErrInvalidChainResult
		}
		if ev.EntityBefore, err = decodeChainEntities(beforeBytes); err != nil {
			return ChainDetail{}, ErrInvalidChainResult
		}
		if ev.EntityAfter, err = decodeChainEntities(afterBytes); err != nil {
			return ChainDetail{}, ErrInvalidChainResult
		}
		detail.Timeline = append(detail.Timeline, ev)
	}
	if err := rows.Err(); err != nil {
		return ChainDetail{}, fmt.Errorf("storage: get chain: timeline rows: %w", err)
	}
	if err := ValidateChainDetail(detail); err != nil {
		return ChainDetail{}, err
	}
	return detail, nil
}
