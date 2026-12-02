package storage

// reports.go 契约的 pgx 实现。方法挂在 storage.go/postgres.go 定义的 *Postgres 上
// (Go 允许同包跨文件为同一类型加方法),直接复用 p.pool、nullStr、nullTime、
// chainColumns、scanChain、ErrNotFound 等既有符号,不重定义。底层 reports 表与
// findings/attack_chains 表都在 0001 基线里已存在,本文件只做"窗口聚合读 + 报告产物 CRUD",
// 不新增迁移。
//
// 两类职责:
//   窗口聚合读(FindingsInWindow/ChainsInWindow)—— 使用报告专用最小投影，只读取
//     Aggregate 真正使用的字段，并在 pgx 物化前限界动态 TEXT/JSON 提取值。
//   报告产物读写(SaveReport/ListReports/GetReport)—— 对 reports 表的无状态 CRUD。

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// 编译期断言:*Postgres 满足 AI 报告存储并集契约(窗口聚合读 + 报告产物读写)。经类型断言
// 在 api/worker 装配处取用,不并入 Store 主并集(与 ChainStore/CommandStore 一致)。
var _ ReportStore = (*Postgres)(nil)

// FindingsInWindow 返回 [From,To) 内匹配的 findings,按 (created_at,id) 严格倒序,至多 ClampReportScan(Limit)
// 行(命中上限时保留的是最近的)。只提取 server/type/title/severity/source-IP/created_at；
// description、AI summary 与整个 entities JSONB 绝不进入 Go。ServerID 非空才收窄。
const reportFindingSourceIPSQL = `COALESCE(NULLIF(entities->>'src_ip',''), ` +
	`NULLIF(entities->>'ip',''), NULLIF(entities->>'remote_addr',''), ` +
	`NULLIF(entities->>'client_ip',''), '')`

func (p *Postgres) FindingsInWindow(ctx context.Context, q ReportWindowQuery) ([]ReportFindingFact, error) {
	var sb strings.Builder
	// 只投影 Aggregate 实际使用的字段。title 与固定优先级 source IP 在 pgx 物化前
	// 先做 CASE；超限只返回空常量 + false，不把原正文带入 Go。
	sb.WriteString(`SELECT id::text, server_id::text, type::text, ` +
		`CASE WHEN octet_length(title) <= $4 THEN title ELSE '' END, severity::text, ` +
		`CASE WHEN octet_length(` + reportFindingSourceIPSQL + `) <= $5 THEN ` +
		reportFindingSourceIPSQL + ` ELSE '' END, created_at, ` +
		`octet_length(title) <= $4 AND octet_length(` + reportFindingSourceIPSQL + `) <= $5 ` +
		`FROM findings WHERE org_id=$1 AND created_at >= $2 AND created_at < $3`)

	// $4/$5 是固定字段预算；后续可选过滤从 $6 起顺延。
	args := []any{q.OrgID, q.From, q.To, MaxReportFactTitleBytes, MaxReportFactIPBytes}
	n := 5
	add := func(v any) int {
		args = append(args, v)
		n++
		return n
	}

	if q.ServerID != "" {
		fmt.Fprintf(&sb, " AND server_id=$%d", add(q.ServerID))
	}

	limit := ClampReportScan(q.Limit)
	fmt.Fprintf(&sb, " ORDER BY created_at DESC, id DESC LIMIT $%d", add(limit))

	rows, err := p.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: findings in window: %w", err)
	}
	defer rows.Close()

	findings := make([]ReportFindingFact, 0, limit)
	used := 0
	for rows.Next() {
		if len(findings) >= limit {
			return nil, ErrInvalidReportWindowFacts
		}
		var f ReportFindingFact
		var fieldsOK bool
		if err := rows.Scan(
			&f.ID, &f.ServerID, &f.Type, &f.Title, &f.Severity, &f.SourceIP, &f.CreatedAt, &fieldsOK,
		); err != nil {
			return nil, fmt.Errorf("storage: findings in window: scan: %w", err)
		}
		// entities 里的 src_ip/ip/remote_addr/client_ip 是采集器/Agent 的自由文本,并不保证
		// 是规范 IP:nginx 缺地址记 "-"、反向代理写主机名、或写成 host:port。这些形态合法但
		// 非 IP 的短值长度仍在预算内(fields_ok 为真),却会被 reportFindingFactCost 的
		// validReportFactIP 判废,把整批窗口读打成 ErrInvalidReportWindowFacts —— 该租户该
		// 时间窗的报告随之永久 500(等该毒化 finding 滚出窗口才恢复)。source IP 在报告里只是
		// 尽力而为的来源归组(aggregate.topSourceIPs 对空值直接跳过),故此处把任何非规范 IP
		// 归一为空,让 finding 照常计入其余聚合。超预算的值仍由上面的 fields_ok=false 按既有
		// 尺寸红线整批失败,不在此放宽。
		if !validReportFactIP(f.SourceIP) {
			f.SourceIP = ""
		}
		cost, valid := reportFindingFactCost(f)
		if !fieldsOK || !valid || cost > MaxReportWindowFactBatchBytes-used {
			return nil, ErrInvalidReportWindowFacts
		}
		used += cost
		findings = append(findings, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: findings in window: rows: %w", err)
	}
	if err := ValidateReportFindingFacts(findings, limit); err != nil {
		return nil, err
	}
	return findings, nil
}

// ChainsInWindow 返回 [From,To) 内活跃的攻击链,按
// (COALESCE(last_at,created_at),id) 严格倒序,至多
// ClampReportScan(Limit) 行。落窗口用 COALESCE(last_at, created_at)(链从未活动过则回落建行时间),
// 与 ListChains 的排序键一致，但只读取 Aggregate 使用的链头字段；ServerID 非空才收窄。
func (p *Postgres) ChainsInWindow(ctx context.Context, q ReportWindowQuery) ([]ReportChainFact, error) {
	var sb strings.Builder
	sb.WriteString(`SELECT c.id::text, COALESCE(host(c.src_ip),''), ` +
		`CASE WHEN octet_length(COALESCE(c.title,'')) <= $4 THEN COALESCE(c.title,'') ELSE '' END, ` +
		`CASE WHEN octet_length(COALESCE(c.stage,'')) <= $5 THEN COALESCE(c.stage,'') ELSE '' END, ` +
		`c.total_score, c.severity::text, ` +
		`(SELECT count(*) FROM attack_chain_events e WHERE e.chain_id=c.id), c.last_at, ` +
		`COALESCE(c.last_at,c.created_at), ` +
		`octet_length(COALESCE(c.title,'')) <= $4 AND octet_length(COALESCE(c.stage,'')) <= $5 ` +
		`FROM attack_chains c WHERE c.org_id=$1 ` +
		`AND COALESCE(c.last_at, c.created_at) >= $2 AND COALESCE(c.last_at, c.created_at) < $3`)

	args := []any{q.OrgID, q.From, q.To, MaxReportFactTitleBytes, MaxReportFactStageBytes}
	n := 5
	add := func(v any) int {
		args = append(args, v)
		n++
		return n
	}

	if q.ServerID != "" {
		fmt.Fprintf(&sb, " AND c.server_id=$%d", add(q.ServerID))
	}

	limit := ClampReportScan(q.Limit)
	fmt.Fprintf(&sb, " ORDER BY COALESCE(c.last_at, c.created_at) DESC, c.id DESC LIMIT $%d", add(limit))

	rows, err := p.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: chains in window: %w", err)
	}
	defer rows.Close()

	chains := make([]ReportChainFact, 0, limit)
	used := 0
	for rows.Next() {
		if len(chains) >= limit {
			return nil, ErrInvalidReportWindowFacts
		}
		var c ReportChainFact
		var fieldsOK bool
		if err := rows.Scan(
			&c.ID, &c.SrcIP, &c.Title, &c.Stage, &c.TotalScore, &c.Severity,
			&c.EventCount, &c.LastAt, &c.ActivityAt, &fieldsOK,
		); err != nil {
			return nil, fmt.Errorf("storage: chains in window: scan: %w", err)
		}
		cost, valid := reportChainFactCost(c)
		if !fieldsOK || !valid || cost > MaxReportWindowFactBatchBytes-used {
			return nil, ErrInvalidReportWindowFacts
		}
		used += cost
		chains = append(chains, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: chains in window: rows: %w", err)
	}
	if err := ValidateReportChainFacts(chains, limit); err != nil {
		return nil, err
	}
	return chains, nil
}

// SaveReport 落一条渲染完成的报告产物并返回其生成的 uuid。server_id 用 nullStr(空 => NULL,
// 机构级报告)并显式 ::uuid 转型,使 NULL 也能落到 uuid 列(与 chain 的 site_id 写法一致);
// period_from/period_to 理论上非零,仍用 nullTime 稳妥兜底(零时间 => NULL)。元数据与
// content 均在参数编码前验证；storage_ref 列本期不用,采用 DB 默认(NULL)。
func (p *Postgres) SaveReport(ctx context.Context, row ReportRow) (StoredReport, error) {
	// 必须在 QueryRow/参数编码前拒绝，避免畸形元数据或超限正文进入 pgx/PostgreSQL。
	if err := ValidateReportRowMetadata(row); err != nil {
		return StoredReport{}, err
	}
	if err := ValidateReportContent(row.Content); err != nil {
		return StoredReport{}, err
	}
	if (row.GenerationSource != ReportGenerationManual && row.GenerationSource != ReportGenerationScheduled) ||
		(row.GenerationSource == ReportGenerationManual && !ValidLoginUUID(row.ActorUserID)) ||
		(row.GenerationSource == ReportGenerationScheduled && row.ActorUserID != "") ||
		!ValidLoginUUID(row.OrgID) || row.PeriodFrom.IsZero() || row.PeriodTo.IsZero() {
		return StoredReport{}, ErrInvalidReportMetadata
	}
	var stored StoredReport
	if err := p.pool.QueryRow(ctx,
		`SELECT report_id::text,COALESCE(server_id::text,''),kind,format,
		        period_from,period_to,created_at,content,inserted
		   FROM public.sentineledr_save_report_with_audit(
		     $1::uuid,$2::uuid,$3::text,$4::uuid,$5::text,$6::uuid,$7::timestamptz,
		     $8::timestamptz,$9::text,$10::text,$11::text)`,
		row.OrgID,
		nullStr(row.ActorUserID),
		row.GenerationSource,
		nullStr(row.RequestID),
		nullStr(row.RequestFingerprint),
		nullStr(row.ServerID),
		nullTime(row.PeriodFrom),
		nullTime(row.PeriodTo),
		row.Kind,
		row.Format,
		row.Content,
	).Scan(&stored.ID, &stored.ServerID, &stored.Kind, &stored.Format,
		&stored.PeriodFrom, &stored.PeriodTo, &stored.CreatedAt, &stored.Content, &stored.Inserted); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			switch pgErr.Code {
			case "42501":
				return StoredReport{}, ErrReportActorUnauthorized
			case "P4201":
				return StoredReport{}, ErrReportRequestConflict
			}
		}
		return StoredReport{}, fmt.Errorf("storage: save report: %w", err)
	}
	if ValidateReportMeta(stored.ReportMeta) != nil || ValidateReportContent(stored.Content) != nil {
		return StoredReport{}, ErrInvalidReportMetadata
	}
	return stored, nil
}

// ListReports 返回 org 下匹配 q 的报告元信息(不含正文,便于分页廉价返回),按
// (created_at,id) 严格倒序。
// kind/format 先经长度 CASE + valid-bit 隔离，旧坏 TEXT 不进入 Go。ServerID/Kind 非空才
// 收窄；新客户端用 created_at+id 复合游标，OFFSET 仅保留给未发送游标的旧客户端。
// LIMIT 用 ClampReportListLimit 收束。结果恒为非 nil 切片。
func (p *Postgres) ListReports(ctx context.Context, q ReportListQuery) ([]ReportMeta, error) {
	if ValidateOptionalReportServerID(q.ServerID) != nil ||
		(q.Kind != "" && ValidateReportKind(q.Kind) != nil) ||
		ValidateReportListPagination(q) != nil {
		return nil, ErrInvalidReportMetadata
	}
	var sb strings.Builder
	sb.WriteString(`SELECT id::text, COALESCE(server_id::text,''), ` +
		`CASE WHEN octet_length(kind) BETWEEN 1 AND $2 THEN kind ELSE '' END, ` +
		`CASE WHEN octet_length(format) BETWEEN 1 AND $3 THEN format ELSE '' END, ` +
		`period_from, period_to, created_at, ` +
		`octet_length(kind) BETWEEN 1 AND $2 AND octet_length(format) BETWEEN 1 AND $3 ` +
		`FROM reports WHERE org_id=$1`)

	args := []any{q.OrgID, MaxReportMetadataKindBytes, MaxReportMetadataFormatBytes}
	n := 3
	add := func(v any) int {
		args = append(args, v)
		n++
		return n
	}

	if q.ServerID != "" {
		fmt.Fprintf(&sb, " AND server_id=$%d", add(q.ServerID))
	}
	if q.Kind != "" {
		fmt.Fprintf(&sb, " AND kind=$%d", add(q.Kind))
	}
	if !q.Before.IsZero() {
		beforeArg := add(q.Before)
		idArg := add(q.BeforeID)
		fmt.Fprintf(&sb, " AND (created_at < $%d OR (created_at = $%d AND id < $%d::uuid))",
			beforeArg, beforeArg, idArg)
	}

	limit := ClampReportListLimit(q.Limit)
	fmt.Fprintf(&sb, " ORDER BY created_at DESC, id DESC LIMIT $%d", add(limit))
	if q.Before.IsZero() {
		offset := q.Offset
		if offset < 0 {
			offset = 0
		}
		fmt.Fprintf(&sb, " OFFSET $%d", add(offset))
	}

	rows, err := p.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list reports: %w", err)
	}
	defer rows.Close()

	reports := make([]ReportMeta, 0, limit)
	for rows.Next() {
		if len(reports) >= limit {
			return nil, ErrInvalidReportMetadata
		}
		var m ReportMeta
		var fieldsOK bool
		// period_from/period_to 扫入 *time.Time:NULL => nil(见结构体注释),非空 => 具体时刻。
		if err := rows.Scan(
			&m.ID, &m.ServerID, &m.Kind, &m.Format,
			&m.PeriodFrom, &m.PeriodTo, &m.CreatedAt, &fieldsOK,
		); err != nil {
			return nil, fmt.Errorf("storage: list reports: scan: %w", err)
		}
		if !fieldsOK || ValidateReportMeta(m) != nil {
			return nil, ErrInvalidReportMetadata
		}
		reports = append(reports, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list reports: rows: %w", err)
	}
	if ValidateReportMetaList(reports, limit) != nil {
		return nil, ErrInvalidReportMetadata
	}
	return reports, nil
}

// GetReport 返回单条报告(含正文)。按 id+org 双条件定位:id=$2::uuid 显式转型,org_id=$1 保证
// 租户隔离,故 pgx.ErrNoRows 既覆盖"不存在"也覆盖"不属于该 org",一律映射为 ErrNotFound,让 api
// 层回 404 而非 500;其它错误包裹返回。server_id 与 content 用 COALESCE(...,”) 兜底 NULL,
// period_from/period_to 扫入 *time.Time 保留 NULL 语义。
func (p *Postgres) GetReport(ctx context.Context, orgID, id string) (StoredReport, error) {
	var r StoredReport
	var metadataOK bool
	var contentOK bool
	err := p.pool.QueryRow(ctx,
		`SELECT id::text, COALESCE(server_id::text,''), `+
			`CASE WHEN octet_length(kind) BETWEEN 1 AND $4 THEN kind ELSE '' END, `+
			`CASE WHEN octet_length(format) BETWEEN 1 AND $5 THEN format ELSE '' END, `+
			`period_from, period_to, created_at, `+
			`CASE WHEN octet_length(COALESCE(content,'')) <= $3 THEN COALESCE(content,'') ELSE '' END, `+
			`octet_length(kind) BETWEEN 1 AND $4 AND octet_length(format) BETWEEN 1 AND $5, `+
			`octet_length(COALESCE(content,'')) <= $3 `+
			`FROM reports WHERE id=$2::uuid AND org_id=$1`,
		orgID, id, MaxReportContentBytes, MaxReportMetadataKindBytes, MaxReportMetadataFormatBytes,
	).Scan(
		&r.ID, &r.ServerID, &r.Kind, &r.Format,
		&r.PeriodFrom, &r.PeriodTo, &r.CreatedAt, &r.Content, &metadataOK, &contentOK,
	)
	switch {
	case err == nil:
		if !metadataOK || ValidateReportMeta(r.ReportMeta) != nil {
			return StoredReport{}, ErrInvalidReportMetadata
		}
		// false 表示已有行超限；CASE 只返回空常量，正文从未被 pgx 物化为 Go string。禁止把它
		// 折叠为空正文返回 200，也禁止截断。SQL_ASCII 等异常部署仍由 UTF-8 复核兜底。
		if !contentOK || ValidateReportContent(r.Content) != nil {
			return StoredReport{}, ErrInvalidReportContent
		}
		return r, nil
	case errors.Is(err, pgx.ErrNoRows):
		return StoredReport{}, ErrNotFound
	default:
		return StoredReport{}, fmt.Errorf("storage: get report: %w", err)
	}
}

// GetReportByRequest 在任何窗口读、AI 或渲染前收敛手工报告重放。正文只有 fingerprint
// 精确匹配时才可能被 pgx 物化；冲突只返回固定类别，不能成为原报告读取旁路。
func (p *Postgres) GetReportByRequest(ctx context.Context, lookup ReportRequestLookup) (StoredReport, error) {
	if err := ValidateReportRequestLookup(lookup); err != nil {
		return StoredReport{}, err
	}
	var r StoredReport
	var actorOK, found, matches, metadataOK, contentOK bool
	err := p.pool.QueryRow(ctx, `SELECT
       EXISTS (SELECT 1 FROM users u WHERE u.id=$2::uuid AND u.org_id=$1::uuid
                AND u.is_active AND u.deleted_at IS NULL
                AND u.role IN ('owner'::public.user_role_t,'admin'::public.user_role_t,'analyst'::public.user_role_t)),
       COALESCE(rep.id::text,''),COALESCE(rep.server_id::text,''),
       CASE WHEN octet_length(COALESCE(rep.kind,'')) BETWEEN 1 AND $5 THEN rep.kind ELSE '' END,
       CASE WHEN octet_length(COALESCE(rep.format,'')) BETWEEN 1 AND $6 THEN rep.format ELSE '' END,
       rep.period_from,rep.period_to,COALESCE(rep.created_at,'epoch'::timestamptz),
       CASE WHEN rep.request_fingerprint=$4 AND octet_length(COALESCE(rep.content,'')) <= $7
            THEN COALESCE(rep.content,'') ELSE '' END,
       rep.id IS NOT NULL,
       COALESCE(rep.request_fingerprint=$4,false),
       COALESCE(octet_length(rep.kind) BETWEEN 1 AND $5
                AND octet_length(rep.format) BETWEEN 1 AND $6,false),
       COALESCE(octet_length(COALESCE(rep.content,'')) <= $7,false)
  FROM (SELECT 1) seed
  LEFT JOIN LATERAL (
       SELECT * FROM reports WHERE org_id=$1::uuid AND request_id=$3::uuid
  ) rep ON true`, lookup.OrgID, lookup.ActorUserID, lookup.RequestID, lookup.Fingerprint,
		MaxReportMetadataKindBytes, MaxReportMetadataFormatBytes, MaxReportContentBytes,
	).Scan(&actorOK, &r.ID, &r.ServerID, &r.Kind, &r.Format, &r.PeriodFrom, &r.PeriodTo,
		&r.CreatedAt, &r.Content, &found, &matches, &metadataOK, &contentOK)
	if err != nil {
		return StoredReport{}, fmt.Errorf("storage: get report by request: %w", err)
	}
	switch {
	case !actorOK:
		return StoredReport{}, ErrReportActorUnauthorized
	case !found:
		return StoredReport{}, ErrNotFound
	case !matches:
		return StoredReport{}, ErrReportRequestConflict
	case !metadataOK || ValidateReportMeta(r.ReportMeta) != nil:
		return StoredReport{}, ErrInvalidReportMetadata
	case !contentOK || ValidateReportContent(r.Content) != nil:
		return StoredReport{}, ErrInvalidReportContent
	default:
		return r, nil
	}
}
