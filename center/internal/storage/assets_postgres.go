package storage

// assets.go 契约的 pgx 实现。方法挂在 storage.go/postgres.go 定义的 *Postgres 上
// (Go 允许同包跨文件为同一类型加方法),直接复用 p.pool、nullStr 等既有符号,不重定义。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// 编译期断言:*Postgres 满足资产读/写各契约。
var (
	_ AssetReader         = (*Postgres)(nil)
	_ AgentLifecycleStore = (*Postgres)(nil)
	_ HeartbeatWriter     = (*Postgres)(nil)
	_ LivenessSweeper     = (*Postgres)(nil)
)

// serverColumns 是 servers 列表/详情共用的受限投影。CASE 在任意无 CHECK 的动态
// TEXT 进入 Go 前只返回有界原值或空常量，并用 fields_ok 保留整行失败语义；禁止以
// 截断字符串伪装成功。AgentCount 只统计同组织绑定，同时把同一 Server 下任何跨组织
// Agent 视为整行无效，避免异常 lineage 被静默显示成正常资产。primary_ip 用 host()
// 去掉 INET 掩码后缀。
var serverColumns = fmt.Sprintf(`s.id::text,
	CASE WHEN octet_length(s.hostname) BETWEEN 1 AND %[1]d THEN s.hostname ELSE '' END,
	COALESCE(host(s.primary_ip),''),
	CASE WHEN octet_length(COALESCE(s.os,'')) <= %[2]d THEN COALESCE(s.os,'') ELSE '' END,
	CASE WHEN octet_length(COALESCE(s.os_version,'')) <= %[3]d THEN COALESCE(s.os_version,'') ELSE '' END,
	CASE WHEN octet_length(COALESCE(s.panel,'')) <= %[4]d THEN COALESCE(s.panel,'') ELSE '' END,
	s.risk_score, s.status::text, s.last_seen_at, s.created_at,
	(SELECT count(*) FROM agents a WHERE a.server_id=s.id AND a.org_id=s.org_id),
	(octet_length(s.hostname) BETWEEN 1 AND %[1]d
	 AND octet_length(COALESCE(s.os,'')) <= %[2]d
	 AND octet_length(COALESCE(s.os_version,'')) <= %[3]d
	 AND octet_length(COALESCE(s.panel,'')) <= %[4]d
	 AND NOT EXISTS (
	     SELECT 1 FROM agents a
	      WHERE a.server_id=s.id AND a.org_id<>s.org_id
	 )) AS fields_ok`,
	MaxAssetHostnameBytes, MaxAssetOSBytes, MaxAssetOSVersionBytes, MaxAssetPanelBytes)

// agentColumns 是 Agent 列表与详情共用的受限投影。父 Server 的组织关系和动态
// hostname 在 pgx 物化前一并证明；坏谱系或超预算成功值整条失败，禁止只隐藏字段后
// 把异常身份伪装成可用详情。
var agentColumns = fmt.Sprintf(`a.id::text, a.server_id::text,
	CASE WHEN s.org_id=a.org_id
	          AND octet_length(s.hostname) BETWEEN 1 AND %[1]d
	     THEN s.hostname ELSE '' END,
	CASE WHEN octet_length(COALESCE(a.version,'')) <= %[2]d THEN COALESCE(a.version,'') ELSE '' END,
	a.status::text, a.lifecycle_version, a.last_heartbeat, a.enrolled_at, a.revoked_at, a.created_at,
	(s.org_id=a.org_id
	 AND octet_length(s.hostname) BETWEEN 1 AND %[1]d
	 AND octet_length(COALESCE(a.version,'')) <= %[2]d) AS fields_ok`,
	MaxAssetHostnameBytes, MaxAssetVersionBytes)

// scanServer 按 serverColumns 的顺序把一行扫入 Server。last_seen_at 可空,直接扫入
// *time.Time(NULL => nil);agent 计数先扫入 int64 再验证当前 1:1 schema。scanner 抽象为 pgx.Row,使 ListServers
// (rows)与 GetServer(单行)共用。
func scanServer(row pgx.Row) (Server, error) {
	var s Server
	var agentCount int64
	var fieldsOK bool
	err := row.Scan(
		&s.ID, &s.Hostname, &s.PrimaryIP, &s.OS, &s.OSVersion, &s.Panel,
		&s.RiskScore, &s.Status, &s.LastSeenAt, &s.CreatedAt, &agentCount, &fieldsOK,
	)
	if err != nil {
		return Server{}, err
	}
	if !fieldsOK || agentCount < 0 || agentCount > 1 {
		return Server{}, ErrInvalidAssetResult
	}
	s.AgentCount = int(agentCount)
	if err := ValidateServer(s); err != nil {
		return Server{}, err
	}
	return s, nil
}

func scanAgent(row pgx.Row) (Agent, error) {
	var a Agent
	var fieldsOK bool
	if err := row.Scan(
		&a.ID, &a.ServerID, &a.Hostname, &a.Version, &a.Status, &a.LifecycleVersion,
		&a.LastHeartbeat, &a.EnrolledAt, &a.RevokedAt, &a.CreatedAt, &fieldsOK,
	); err != nil {
		return Agent{}, err
	}
	if !fieldsOK || ValidateAgent(a) != nil {
		return Agent{}, ErrInvalidAssetResult
	}
	return a, nil
}

// ListServers 返回 org 下未删除的服务器,按 (created_at,id) 严格倒序。过滤条件用与 ListFindings
// 相同的 add() 动态拼参模式,保证占位符与 args 一一对应。结果恒为非 nil 切片。
func (p *Postgres) ListServers(ctx context.Context, q AssetQuery) ([]Server, error) {
	if ValidateAssetPagination(q) != nil {
		return nil, ErrInvalidAssetResult
	}
	var sb strings.Builder
	sb.WriteString(`SELECT ` + serverColumns +
		` FROM servers s WHERE s.org_id=$1 AND s.deleted_at IS NULL`)

	args := []any{q.OrgID}
	n := 1
	add := func(v any) int {
		args = append(args, v)
		n++
		return n
	}

	if len(q.Status) > 0 {
		fmt.Fprintf(&sb, " AND s.status = ANY($%d::agent_status_t[])", add(q.Status))
	}
	if !q.Before.IsZero() {
		beforeArg := add(q.Before)
		idArg := add(q.BeforeID)
		fmt.Fprintf(&sb, " AND (s.created_at < $%d OR (s.created_at = $%d AND s.id < $%d::uuid))",
			beforeArg, beforeArg, idArg)
	}
	limit := ClampAssetLimit(q.Limit)
	fmt.Fprintf(&sb, " ORDER BY s.created_at DESC, s.id DESC LIMIT $%d", add(limit))
	if q.Before.IsZero() {
		fmt.Fprintf(&sb, " OFFSET $%d", add(clampAssetOffset(q.Offset)))
	}

	rows, err := p.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list servers: %w", err)
	}
	defer rows.Close()

	servers := make([]Server, 0, limit)
	for rows.Next() {
		s, err := scanServer(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: list servers: scan: %w", err)
		}
		servers = append(servers, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list servers: rows: %w", err)
	}
	if err := ValidateServerList(servers, limit); err != nil {
		return nil, err
	}
	return servers, nil
}

// GetServer 按 id+org 查单台未删除服务器;pgx.ErrNoRows(不存在或已软删)映射为
// ErrNotFound,让 api 层据此回 404 而非 500。
func (p *Postgres) GetServer(ctx context.Context, orgID, serverID string) (Server, error) {
	row := p.pool.QueryRow(ctx,
		`SELECT `+serverColumns+
			` FROM servers s WHERE s.id=$2 AND s.org_id=$1 AND s.deleted_at IS NULL`,
		orgID, serverID,
	)
	s, err := scanServer(row)
	switch {
	case err == nil:
		return s, nil
	case errors.Is(err, pgx.ErrNoRows):
		return Server{}, ErrNotFound
	default:
		return Server{}, fmt.Errorf("storage: get server: %w", err)
	}
}

// ListAgents 返回 org 下的 agent,join servers 取主机名,按 (created_at,id) 严格倒序。可空的
// last_heartbeat/enrolled_at 扫入 *time.Time(NULL => nil)。结果恒为非 nil 切片。
// s.deleted_at IS NULL 与 ListServers 对齐:父服务器被软删后,其 agent 不应再出现在
// 机群列表里(否则服务器已隐、探针仍现,面板口径不一致)。
func (p *Postgres) ListAgents(ctx context.Context, q AssetQuery) ([]Agent, error) {
	if ValidateAssetPagination(q) != nil {
		return nil, ErrInvalidAssetResult
	}
	var sb strings.Builder
	sb.WriteString(`SELECT ` + agentColumns + ` ` +
		`FROM agents a JOIN servers s ON s.id=a.server_id ` +
		`WHERE a.org_id=$1 AND s.deleted_at IS NULL`)

	args := []any{q.OrgID}
	n := 1
	add := func(v any) int {
		args = append(args, v)
		n++
		return n
	}

	if len(q.Status) > 0 {
		fmt.Fprintf(&sb, " AND a.status = ANY($%d::agent_status_t[])", add(q.Status))
	}
	// server_id 约束到单台服务器的探针。参数类型由 a.server_id(uuid)对比语境推断,
	// 与 getServer 的 s.id=$N 一致,无需显式 ::uuid。非法 uuid 交由 PG 报错(与
	// getServer 同类暴露)。org 谓词($1)始终生效,跨租户 id 取不到数据。
	if q.ServerID != "" {
		fmt.Fprintf(&sb, " AND a.server_id = $%d", add(q.ServerID))
	}
	if !q.Before.IsZero() {
		beforeArg := add(q.Before)
		idArg := add(q.BeforeID)
		fmt.Fprintf(&sb, " AND (a.created_at < $%d OR (a.created_at = $%d AND a.id < $%d::uuid))",
			beforeArg, beforeArg, idArg)
	}
	limit := ClampAssetLimit(q.Limit)
	fmt.Fprintf(&sb, " ORDER BY a.created_at DESC, a.id DESC LIMIT $%d", add(limit))
	if q.Before.IsZero() {
		fmt.Fprintf(&sb, " OFFSET $%d", add(clampAssetOffset(q.Offset)))
	}

	rows, err := p.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list agents: %w", err)
	}
	defer rows.Close()

	agents := make([]Agent, 0, limit)
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: list agents: scan: %w", err)
		}
		agents = append(agents, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list agents: rows: %w", err)
	}
	if err := ValidateAgentList(agents, limit); err != nil {
		return nil, err
	}
	return agents, nil
}

// GetAgent 按 Agent id+org 读取单条详情。查询仍联接父 Server 并拒绝软删父资产；
// 跨组织目标与未知身份统一 ErrNotFound，异常父组织谱系由 fields_ok 失败关闭。
func (p *Postgres) GetAgent(ctx context.Context, orgID, agentID string) (Agent, error) {
	row := p.pool.QueryRow(ctx,
		`SELECT `+agentColumns+
			` FROM agents a JOIN servers s ON s.id=a.server_id`+
			` WHERE a.id=$2 AND a.org_id=$1 AND s.deleted_at IS NULL`,
		orgID, agentID,
	)
	a, err := scanAgent(row)
	switch {
	case err == nil:
		return a, nil
	case errors.Is(err, pgx.ErrNoRows):
		return Agent{}, ErrNotFound
	default:
		return Agent{}, fmt.Errorf("storage: get agent: %w", err)
	}
}

// UpdateHeartbeat 刷新已授权 agent 心跳并连带复活其父服务器,与离线扫描(SweepOffline)构成
// 完整的"熄灭↔复活"闭环 —— 扫描把沉默的 agent 及其服务器一起标 offline,心跳回来时必须
// 把两者一起点亮,否则服务器会永久卡在 offline。
//
// 单条 CTE 内原子完成两件事:
//   - agent:刷新 last_heartbeat=now()、按需更新 version(空则 COALESCE 保留);状态仅在
//     处于 offline/enrolling 时提升为 online,不覆盖 degraded；revoked、父服务器 revoked/
//     deleted 或证书指纹不匹配均拒绝本次心跳，绝不进入命令通道。
//   - 父服务器(经 RETURNING server_id 联接):last_seen_at=now() 无条件刷新(纯存活遥测,
//     与状态无关,消除面板"最后在线"冻结),status 同样仅从 offline 提升为 online。
//
// 外层 UPDATE servers 的影响行数即返回判据:agent 不存在时 CTE 无返回、外层命中 0 行 =>
// ErrNotFound(让 ingest 回落入册);agent 存在时其 server_id 非空(NOT NULL 外键)必命中
// 恰好 1 行。用 nullStr 把空 version 映射为 NULL 以配合 COALESCE。
func (p *Postgres) UpdateHeartbeat(ctx context.Context, agentID, version, certificateFingerprint string) error {
	if !ValidCertificateFingerprint(certificateFingerprint) {
		return ErrAgentUnauthorized
	}
	tag, err := p.pool.Exec(ctx,
		`WITH beat AS (
		     UPDATE agents
		        SET last_heartbeat = now(),
		            version = COALESCE($2, version),
		            status = CASE WHEN status IN ('offline','enrolling') THEN 'online' ELSE status END
		      WHERE id = $1
		        AND status <> 'revoked'
		        AND cert_fpr = $3
		        AND EXISTS (
		            SELECT 1 FROM servers guard
		             WHERE guard.id = agents.server_id
		               AND guard.org_id = agents.org_id
		               AND guard.status <> 'revoked'
		               AND guard.deleted_at IS NULL
		        )
		      RETURNING server_id, org_id
		 )
		 UPDATE servers s
		    SET last_seen_at = now(),
		        status = CASE WHEN s.status = 'offline' THEN 'online' ELSE s.status END
		   FROM beat
		  WHERE s.id = beat.server_id
		    AND s.org_id = beat.org_id
		    AND s.status <> 'revoked'
		    AND s.deleted_at IS NULL`,
		agentID, nullStr(version), certificateFingerprint,
	)
	if err != nil {
		return fmt.Errorf("storage: update heartbeat: %w", err)
	}
	if tag.RowsAffected() == 0 {
		// 精确区分真正缺行与已知但拒绝。即使状态在两条语句间再次变化，也只会
		// fail-closed 到 unauthorized，绝不把 revoked/mismatch 错送入自愈 Provision。
		if authErr := p.AuthorizeAgent(ctx, agentID, certificateFingerprint); authErr != nil {
			return authErr
		}
		return ErrAgentUnauthorized
	}
	return nil
}

// SweepOffline 在单个事务内把长期未心跳的 agent 及其随之空置的服务器置为 offline。
//
// 判活时间取 COALESCE(last_heartbeat, enrolled_at, created_at):优先看最近心跳,
// 从未心跳过的(刚入册即失联)回落到入册时间,再兜底到建行时间 —— created_at 非空,
// 保证每行都有可比时间,不会因 NULL 比较恒为假而永远漏扫。仅动 status='online' 且
// 父 Server 同组织的行,绝不覆盖 enrolling/degraded/revoked 等由别处维护的状态,也不
// 把异常 lineage 自动改成 offline 冒充修复。
//
// 阈值用 make_interval(secs => $1) 参数化,把 Go 侧 time.Duration 直接映射为区间,
// 避免字符串拼 interval 带来的注入面与精度问题。服务器一步随 agent 状态派生(1:1 亦
// 兼容将来 1:N):某 online 服务器一旦不再拥有任何同组织 online agent 即熄灭；但只要
// 存在任一跨组织 Agent 绑定,该 Server 就跳过本拍,禁止把异常行当作不存在后改写外组织
// 状态。两条 UPDATE 同事务提交,读到的是 agent 熄灭后的一致快照。staleAfter<=0 直接
// 拒绝(否则 now()-0 会把全部在线主机瞬间判死),不触库。
func (p *Postgres) SweepOffline(ctx context.Context, staleAfter time.Duration) (SweepResult, error) {
	if staleAfter <= 0 {
		return SweepResult{}, fmt.Errorf("storage: sweep offline: staleAfter must be positive, got %s", staleAfter)
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return SweepResult{}, fmt.Errorf("storage: sweep offline: begin: %w", err)
	}
	// 提交成功后 Rollback 为 no-op;此处丢弃其错误以免干净路径报出伪失败。
	defer func() { _ = tx.Rollback(ctx) }()

	agentTag, err := tx.Exec(ctx,
		`UPDATE agents SET status='offline'
		 WHERE status='online'
		   AND EXISTS (
		     SELECT 1 FROM servers s
		      WHERE s.id=agents.server_id AND s.org_id=agents.org_id
		   )
		   AND COALESCE(last_heartbeat, enrolled_at, created_at) < now() - make_interval(secs => $1)`,
		staleAfter.Seconds(),
	)
	if err != nil {
		return SweepResult{}, fmt.Errorf("storage: sweep offline: agents: %w", err)
	}

	serverTag, err := tx.Exec(ctx,
		`UPDATE servers s SET status='offline'
		 WHERE s.status='online' AND s.deleted_at IS NULL
		   AND NOT EXISTS (
		     SELECT 1 FROM agents anomaly
		      WHERE anomaly.server_id=s.id AND anomaly.org_id<>s.org_id
		   )
		   AND NOT EXISTS (
		     SELECT 1 FROM agents a
		      WHERE a.server_id=s.id AND a.org_id=s.org_id AND a.status='online'
		   )`,
	)
	if err != nil {
		return SweepResult{}, fmt.Errorf("storage: sweep offline: servers: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return SweepResult{}, fmt.Errorf("storage: sweep offline: commit: %w", err)
	}
	return SweepResult{
		AgentsMarked:  agentTag.RowsAffected(),
		ServersMarked: serverTag.RowsAffected(),
	}, nil
}
