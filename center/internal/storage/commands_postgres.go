package storage

// commands.go 契约的 pgx 实现(契约见 commands.go)。方法挂在 storage.go/postgres.go
// 定义的 *Postgres 上(Go 允许同包跨文件为同一类型加方法),直接复用 p.pool、nullStr
// 等既有符号,不重定义。底层 agent_commands 表在 0004 迁移里已存在。

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// 编译期断言:*Postgres 满足命令队列读写契约(入队/取出下发/回执)。
var _ CommandStore = (*Postgres)(nil)

// 编译期断言:*Postgres 满足命令历史只读契约。
var _ CommandReader = (*Postgres)(nil)

// enqueueAutomatedCommandSQL 是 actor 为空（Worker responder 自动封禁）的唯一入队语句。
// Worker capability 只有 agent_commands 的 INSERT 与 SELECT(id)，没有 users/audit_logs
// 权限（M4.497a W-1）。因此本语句：不引用 users；不携带审计 CTE（自动来源本就不写管理
// 审计，而 PostgreSQL 对数据修改 CTE 的目标表无条件检查写权限，即使 WHERE 恒假）；使用
// 无冲突目标的 ON CONFLICT DO NOTHING——带推断目标/谓词时 PostgreSQL 要求推断列与谓词列
// 的 SELECT（M4.495a 同一范式），所有唯一索引仍是仲裁者，局部唯一索引 ux_agent_cmd_dedup
// 照旧按 status IN ('pending','delivered') 去重；RETURNING 只取 id。主键与
// (agent_id,enqueue_seq) 由 gen_random_uuid 与全局 sequence 分配，正常不会冲突。
// 禁止为此新增任何 GRANT。
const enqueueAutomatedCommandSQL = `WITH target AS (
	     SELECT a.id, a.org_id
	       FROM agents a
	       JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id
	      WHERE a.id=$2::uuid AND a.org_id=$1::uuid
	        AND a.status <> 'revoked'
	        AND s.status <> 'revoked'
	        AND s.deleted_at IS NULL
	        AND ($7::uuid IS NULL OR EXISTS (
	              SELECT 1 FROM findings f
	               WHERE f.id=$7::uuid
	                 AND f.org_id=a.org_id
	                 AND f.server_id=a.server_id
	        ))
	 ), inserted AS (
	     INSERT INTO agent_commands (org_id, agent_id, action, target_ip, reason, ttl_sec, source_finding)
	     SELECT org_id, id, $3::response_type_t, $4::inet, $5, $6, $7::uuid FROM target
	     ON CONFLICT DO NOTHING
	     RETURNING id::text
	 )
	 SELECT inserted.id FROM inserted
	 UNION ALL
	 SELECT '' FROM target WHERE NOT EXISTS (SELECT 1 FROM inserted)
	 LIMIT 1`

// EnqueueCommand 在任何 SQL 前验证整行均可由 heartbeat 下发，插入一条 pending 命令
// 并返回规范 uuid。可空文本/inet/uuid 列
// (target_ip/reason/source_finding)用 nullStr 映射空串为 NULL,并显式带 ::inet /
// ::uuid 转型使 NULL 也落到正确列类型;action 显式 ::response_type_t 归一为枚举。
//
// 授权围栏:target CTE 必须同时匹配 (agent_id,org_id)，证明父 Server 与 Agent 同组织，
// 排除已吊销 Agent 与已吊销/软删除父 Server；可选 source_finding 也必须属于同一 org
// 与同一 Server，非空 actor 还必须是同组织当前有效用户。任一不满足均返回 ErrNotFound，不形成资源存在性预言机，也不创建
// 后续永远无法下发的命令。
// 人工新命令与 command.enqueued 固定审计事实由同一 SQL 语句原子提交；自动来源 actor
// 为空不写管理审计，幂等冲突没有新命令也不写重复审计。审计 detail 不复制 IP/reason/TTL。
// 幂等去重:局部唯一索引 ux_agent_cmd_dedup 覆盖 (agent_id,action,target_ip) 且 status
// IN ('pending','delivered')。冲突时 inserted 为空,target 分支返回空 id,方法返回 ("",nil)。
// actor 为空时改走 enqueueAutomatedCommandSQL（同一 target 谓词与返回语义，只去掉
// users/审计/冲突目标），使 Worker 最小权限在定制与通用计划下均可执行。
func (p *Postgres) EnqueueCommand(ctx context.Context, cmd CommandRow) (string, error) {
	if err := ValidateCommandRow(cmd); err != nil {
		return "", err
	}
	var id string
	var err error
	if cmd.ActorUserID == "" {
		err = p.pool.QueryRow(ctx, enqueueAutomatedCommandSQL,
			cmd.OrgID,
			cmd.AgentID,
			cmd.Action,
			nullStr(cmd.IP),
			nullStr(cmd.Reason),
			cmd.TTLSec,
			nullStr(cmd.SourceFinding),
		).Scan(&id)
		return finishEnqueueCommand(id, err)
	}
	err = p.pool.QueryRow(ctx,
		`WITH target AS (
		     SELECT a.id, a.org_id
		       FROM agents a
		       JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id
		      WHERE a.id=$2::uuid AND a.org_id=$1::uuid
		        AND a.status <> 'revoked'
		        AND s.status <> 'revoked'
		        AND s.deleted_at IS NULL
			        AND ($7::uuid IS NULL OR EXISTS (
		              SELECT 1 FROM findings f
		               WHERE f.id=$7::uuid
		                 AND f.org_id=a.org_id
			                 AND f.server_id=a.server_id
			        ))
			        AND ($8::uuid IS NULL OR EXISTS (
			              SELECT 1 FROM users u
			               WHERE u.id=$8::uuid AND u.org_id=a.org_id
			                 AND u.is_active=true AND u.deleted_at IS NULL
			        ))
		 ), inserted AS (
		     INSERT INTO agent_commands (org_id, agent_id, action, target_ip, reason, ttl_sec, source_finding)
		     SELECT org_id, id, $3::response_type_t, $4::inet, $5, $6, $7::uuid FROM target
		     ON CONFLICT (agent_id, action, target_ip) WHERE status IN ('pending','delivered') DO NOTHING
		     RETURNING id::text,org_id
		 ), audited AS (
		     INSERT INTO audit_logs (org_id,user_id,action,target_type,target_id,detail)
		     SELECT org_id,$8::uuid,'command.enqueued','command',id,
		            jsonb_build_object('version',1,'command_action',$3::text,'agent_id',$2::text)
		       FROM inserted WHERE $8::uuid IS NOT NULL
		     RETURNING 1 AS committed
		 )
		 SELECT inserted.id FROM inserted LEFT JOIN audited ON true
		 UNION ALL
		 SELECT '' FROM target WHERE NOT EXISTS (SELECT 1 FROM inserted)
		 LIMIT 1`,
		cmd.OrgID,
		cmd.AgentID,
		cmd.Action,
		nullStr(cmd.IP),
		nullStr(cmd.Reason),
		cmd.TTLSec,
		nullStr(cmd.SourceFinding),
		nullStr(cmd.ActorUserID),
	).Scan(&id)
	return finishEnqueueCommand(id, err)
}

// finishEnqueueCommand 统一两条入队语句的结果映射：空 id 是幂等去重，非空必须是规范
// UUID；target 无行表示 Agent 不存在、跨租户或不可下发，统一 ErrNotFound。
func finishEnqueueCommand(id string, err error) (string, error) {
	switch {
	case err == nil:
		if err := ValidateCommandEnqueueResult(id); err != nil {
			return "", err
		}
		return id, nil
	case errors.Is(err, pgx.ErrNoRows):
		// target 无行表示 agent 不属于该 org(或不存在);对 API 映射为租户内 404。
		return "", ErrNotFound
	default:
		return "", fmt.Errorf("storage: enqueue command: %w", err)
	}
}

// PendingCommands 原子地"取出并标记 delivered":selected CTE 按 enqueue_seq
// 严格升序选出某 agent 至多 limit 条 pending/delivered 命令，delivered CTE 就地更新，
// 并在取得目标行锁后再次验证状态仍未终结，避免并发 ACK 后由旧 selected 快照把
// acked/failed 覆盖回 delivered。delivered_at 只在 NULL 的首次交付写入，重发
// 保留首个审计时间。最终 SELECT 再按同一键排序后下发。不能依赖 UPDATE RETURNING
// 的未定义行序；Agent
// 会按返回切片顺序执行，同 IP 的 block/unblock 反序会改变最终防火墙状态。覆盖
// delivered 态使某次心跳交付后 agent 崩溃未 ack 的命令下次仍会重发（动作幂等）。
// 可空 target_ip/reason 在 SQL 层用 host()/COALESCE 归一为空串。JOIN agents 同时验证
// 命令的 org_id 仍等于该证书 agent 的真实 org_id，父 Server 也仍与 Agent 同组织；
// 历史异常行不会下发。结果恒非 nil。
func (p *Postgres) PendingCommands(ctx context.Context, agentID string, limit int) ([]Command, error) {
	if err := validatePendingCommandsRequest(agentID, limit); err != nil {
		return nil, err
	}
	rows, err := p.pool.Query(ctx,
		`WITH selected AS MATERIALIZED (
		      SELECT q.id, q.enqueue_seq, q.created_at FROM agent_commands q
		      JOIN agents a ON a.id=q.agent_id AND a.org_id=q.org_id AND a.status <> 'revoked'
		      JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id
		       AND s.status <> 'revoked' AND s.deleted_at IS NULL
		       WHERE q.agent_id = $1::uuid AND q.status IN ('pending','delivered')
		       ORDER BY q.enqueue_seq ASC
		       LIMIT $2
		  ), delivered AS (
		      UPDATE agent_commands c
		         SET status = 'delivered',
		             delivered_at = COALESCE(c.delivered_at, now())
		        FROM selected s
		       WHERE c.id = s.id
		         AND c.status IN ('pending','delivered')
		       RETURNING c.id, c.action, c.target_ip, c.reason, c.ttl_sec,
		                 s.enqueue_seq, s.created_at
		  )
		  SELECT id::text, action::text, COALESCE(host(target_ip), ''),
		         CASE WHEN octet_length(COALESCE(reason, '')) <= $3
		              THEN COALESCE(reason, '') ELSE '' END,
		         ttl_sec, enqueue_seq, created_at,
		         octet_length(COALESCE(reason, '')) <= $3 AS fields_ok
		    FROM delivered
		   ORDER BY enqueue_seq ASC`,
		agentID, limit, MaxCommandReasonBytes,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: pending commands: %w", err)
	}
	defer rows.Close()

	cmds := make([]Command, 0, limit)
	for rows.Next() {
		var c Command
		var fieldsOK bool
		if err := rows.Scan(
			&c.ID, &c.Action, &c.IP, &c.Reason, &c.TTLSec, &c.EnqueueSeq, &c.CreatedAt,
			&fieldsOK,
		); err != nil {
			return nil, fmt.Errorf("storage: pending commands: scan: %w", err)
		}
		if !fieldsOK {
			return nil, ErrInvalidPendingCommands
		}
		cmds = append(cmds, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: pending commands: rows: %w", err)
	}
	if err := ValidatePendingCommandBatch(cmds, limit); err != nil {
		return nil, err
	}
	return cmds, nil
}

// AckCommand 记录一条已下发命令的终态。证书 agentID 在任何 SQL 前要求规范小写 UUID；
// CommandResult 同时要求标准 UUID、精确 acked/failed 与有界无控制字符 detail，禁止
// 把畸形身份交给 PostgreSQL cast 或把未知状态按默认分支确认为成功。
// detail 记录失败/跳过原因(空 => nullStr => NULL)。仅当命令 id、证书 agentID、命令
// agent_id、agents.org_id 与父 Server 组织均一致且状态未终结时生效。未知、跨 agent、
// 租户异常或已终态均影响 0 行并返回 nil;只有真正的 DB 错误才向上包裹。
func (p *Postgres) AckCommand(ctx context.Context, agentID string, res CommandResult) error {
	if err := validateCommandAck(agentID, res); err != nil {
		return err
	}
	_, err := p.pool.Exec(ctx,
		`UPDATE agent_commands c
		    SET status = $2::agent_command_status,
		        acked_at = now(),
		        detail = $3
		   FROM agents a
		   JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id
		    AND s.status <> 'revoked' AND s.deleted_at IS NULL
		  WHERE c.id = $4::uuid
		    AND c.agent_id = $1::uuid
		    AND a.id = c.agent_id
		    AND a.org_id = c.org_id
		    AND a.status <> 'revoked'
		    AND c.status IN ('pending','delivered')`,
		agentID,
		res.Status,
		nullStr(res.Detail),
		res.ID,
	)
	if err != nil {
		return fmt.Errorf("storage: ack command: %w", err)
	}
	return nil
}

// ListCommands 返回 org 下匹配 q 的命令历史,按 (created_at,id) 严格倒序(最新优先)。过滤条件用与
// ListServers 相同的 add() 动态拼参模式,保证占位符与 args 一一对应、绝不把用户串嵌入 SQL。
// action/status 分属不同枚举(response_type_t / agent_command_status),用 ANY(...) 做任一
// 匹配并各自转型。可空 target_ip/source_finding 在 SQL 层用 host()/COALESCE 归一为空串；
// reason/detail 则在物化进 Go 前先以 octet_length + CASE 限界，并返回独立 fields_ok。
// 可空 delivered_at/acked_at 扫入 *time.Time(NULL => nil)。
// limit 经 ClampCommandLimit 收束到 [1, MaxCommandLimit]。新客户端用 created_at+id
// 复合游标；offset 仅保留给未发送游标的旧客户端。结果恒为非 nil 切片。
func (p *Postgres) ListCommands(ctx context.Context, q CommandQuery) ([]CommandView, error) {
	if q.Before.IsZero() != (q.BeforeID == "") ||
		(!q.Before.IsZero() && (!validFindingTime(q.Before) || !validFindingUUID(q.BeforeID) || q.Offset != 0)) {
		return nil, ErrInvalidCommandList
	}
	var sb strings.Builder
	sb.WriteString(`SELECT id::text, agent_id::text, action::text, COALESCE(host(target_ip),''), ` +
		`CASE WHEN reason IS NULL OR octet_length(reason)<=$2 THEN COALESCE(reason,'') ELSE '' END, ` +
		`status::text, ttl_sec, COALESCE(source_finding::text,''), ` +
		`CASE WHEN detail IS NULL OR octet_length(detail)<=$3 THEN COALESCE(detail,'') ELSE '' END, ` +
		`created_at, delivered_at, acked_at, ` +
		`((reason IS NULL OR octet_length(reason)<=$2) AND ` +
		`(detail IS NULL OR octet_length(detail)<=$3)) AS fields_ok ` +
		`FROM agent_commands WHERE org_id=$1::uuid`)

	args := []any{q.OrgID, MaxCommandReasonBytes, MaxCommandDetailBytes}
	n := 3
	add := func(v any) int {
		args = append(args, v)
		n++
		return n
	}

	if q.AgentID != "" {
		fmt.Fprintf(&sb, " AND agent_id=$%d::uuid", add(q.AgentID))
	}
	if len(q.Action) > 0 {
		fmt.Fprintf(&sb, " AND action = ANY($%d::response_type_t[])", add(q.Action))
	}
	if len(q.Status) > 0 {
		fmt.Fprintf(&sb, " AND status = ANY($%d::agent_command_status[])", add(q.Status))
	}
	if !q.Before.IsZero() {
		beforeArg := add(q.Before)
		idArg := add(q.BeforeID)
		fmt.Fprintf(&sb, " AND (created_at < $%d OR (created_at = $%d AND id < $%d::uuid))",
			beforeArg, beforeArg, idArg)
	}

	limit := ClampCommandLimit(q.Limit)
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
		return nil, fmt.Errorf("storage: list commands: %w", err)
	}
	defer rows.Close()

	cmds := make([]CommandView, 0, limit)
	for rows.Next() {
		var (
			c        CommandView
			fieldsOK bool
		)
		if err := rows.Scan(
			&c.ID, &c.AgentID, &c.Action, &c.IP,
			&c.Reason, &c.Status, &c.TTLSec,
			&c.SourceFinding, &c.Detail,
			&c.CreatedAt, &c.DeliveredAt, &c.AckedAt, &fieldsOK,
		); err != nil {
			return nil, fmt.Errorf("storage: list commands: scan: %w", err)
		}
		if !fieldsOK {
			return nil, ErrInvalidCommandList
		}
		cmds = append(cmds, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list commands: rows: %w", err)
	}
	if err := ValidateCommandList(cmds, limit); err != nil {
		return nil, err
	}
	return cmds, nil
}
