package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// 投递历史表有两个唯一约束：主键 (id) 与 0089 为 outbox 复合外键增加的
// alert_delivery_attempts_id_org_unique (id,org_id)。M4.495a 起首写一律使用不带冲突
// 目标的 ON CONFLICT DO NOTHING，使两个唯一约束同时成为仲裁者：PostgreSQL 推测插入
// 协议对全部仲裁索引只做“部分检查”，冲突时撤回本次推测元组并重新预检，不会在持有
// 推测令牌时等待他人。旧的 ON CONFLICT (id) 只仲裁主键，(id,org_id) 按普通唯一检查
// 执行：同组织同 id 的并发首写会在其上报 23505，与 DO UPDATE 的空更新交错时还会
// 形成 40P01 死锁。零行结果再由第二条语句在本组织内按完整身份判定是否为精确重放。
const (
	// alertDeliveryStartInsertSQL 在 Finding 谱系成立时写入 running；任一唯一约束上已有
	// 行时零行返回，绝不改写既有行。
	alertDeliveryStartInsertSQL = `INSERT INTO alert_delivery_attempts
      (id,org_id,finding_id,kind,status)
    SELECT $1::uuid,$2::uuid,f.id,$4,'running'
      FROM findings f WHERE f.id=$3::uuid AND f.org_id=$2::uuid
    ON CONFLICT DO NOTHING
    RETURNING id::text`

	// alertDeliveryStartReplaySQL 只在调用方组织内按 id/finding/kind 与 Finding 谱系完整
	// 匹配既有行；其它组织的同 id 行永远不可见。身份列无更新权限，独立快照读取安全。
	alertDeliveryStartReplaySQL = `SELECT a.id::text
      FROM alert_delivery_attempts a
      JOIN findings f ON f.id=a.finding_id AND f.org_id=a.org_id
     WHERE a.id=$1::uuid AND a.org_id=$2::uuid AND a.finding_id=$3::uuid AND a.kind=$4`

	// alertDeliveryCompleteInsertSQL 在 start 写入失败时补建终态，冲突语义同上。
	alertDeliveryCompleteInsertSQL = `INSERT INTO alert_delivery_attempts
      (id,org_id,finding_id,kind,status,completed_at)
    SELECT $1::uuid,$2::uuid,f.id,$4,$5,statement_timestamp()
      FROM findings f WHERE f.id=$3::uuid AND f.org_id=$2::uuid
    ON CONFLICT DO NOTHING
    RETURNING id::text`

	// alertDeliveryCompleteTransitionSQL 对本组织同一身份的既有行只允许 running 收敛一次，
	// 或相同终态幂等重放；不同终态与跨组织行均得到零行。命中行即令首写零行的冲突行，
	// 其首写已在本语句开始前提交，故取本语句时刻的 completed_at 不早于 attempted_at。
	alertDeliveryCompleteTransitionSQL = `UPDATE alert_delivery_attempts AS a SET
      status=CASE WHEN a.status='running' THEN $5 ELSE a.status END,
      completed_at=CASE WHEN a.status='running' THEN statement_timestamp() ELSE a.completed_at END
      FROM findings f
     WHERE a.id=$1::uuid AND a.org_id=$2::uuid AND a.finding_id=$3::uuid AND a.kind=$4
       AND f.id=a.finding_id AND f.org_id=a.org_id
       AND (a.status='running' OR a.status=$5)
    RETURNING a.id::text`
)

// StartAlertDelivery 在外发前尽力提交 running 身份。精确重放只返回原行；既有终态
// 也保持不变。Finding 的组织谱系在每条语句中证明。
func (p *Postgres) StartAlertDelivery(ctx context.Context, attempt AlertDeliveryAttempt) error {
	if ValidateAlertDeliveryAttempt(attempt) != nil {
		return ErrInvalidAlertDeliveryHistory
	}
	args := []any{attempt.ID, attempt.OrgID, attempt.FindingID, attempt.Kind}
	if err := p.writeAlertDeliveryAttempt(ctx, attempt.ID, alertDeliveryStartInsertSQL,
		alertDeliveryStartReplaySQL, args); err != nil {
		if errors.Is(err, ErrInvalidAlertDeliveryHistory) {
			return err
		}
		return fmt.Errorf("storage: start alert delivery: %w", err)
	}
	return nil
}

// CompleteAlertDelivery 可在 start 写入失败后补建终态；若 start 已提交则只从 running
// 收敛一次。相同终态重放幂等，不同终态不能覆盖已冻结结果。
func (p *Postgres) CompleteAlertDelivery(ctx context.Context, completion AlertDeliveryCompletion) error {
	if ValidateAlertDeliveryCompletion(completion) != nil {
		return ErrInvalidAlertDeliveryHistory
	}
	args := []any{completion.ID, completion.OrgID, completion.FindingID, completion.Kind, completion.Status}
	if err := p.writeAlertDeliveryAttempt(ctx, completion.ID, alertDeliveryCompleteInsertSQL,
		alertDeliveryCompleteTransitionSQL, args); err != nil {
		if errors.Is(err, ErrInvalidAlertDeliveryHistory) {
			return err
		}
		return fmt.Errorf("storage: complete alert delivery: %w", err)
	}
	return nil
}

// writeAlertDeliveryAttempt 先尝试首写；只有零行（谱系不成立或任一唯一约束已有行）
// 才执行第二条本组织内的重放判定。两条语句都必须返回调用方自己的 id，否则失败关闭为
// ErrInvalidAlertDeliveryHistory；数据库错误原样返回由调用方包装。
func (p *Postgres) writeAlertDeliveryAttempt(ctx context.Context, wantID, insertSQL, replaySQL string, args []any) error {
	var id string
	err := p.pool.QueryRow(ctx, insertSQL, args...).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		err = p.pool.QueryRow(ctx, replaySQL, args...).Scan(&id)
	}
	if errors.Is(err, pgx.ErrNoRows) || err == nil && id != wantID {
		return ErrInvalidAlertDeliveryHistory
	}
	return err
}

// ListAlertDeliveryHistory 返回租户内固定最小投影。超过两分钟仍为 running 的行只在
// 读面诚实显示 unknown；不自动重发，也不伪造 completed_at。
func (p *Postgres) ListAlertDeliveryHistory(ctx context.Context, query AlertDeliveryHistoryQuery) ([]AlertDeliveryHistoryItem, error) {
	if !validFindingUUID(query.OrgID) || query.OrgID != strings.ToLower(query.OrgID) ||
		(query.Kind != "" && query.Kind != AlertChannelTelegram && query.Kind != AlertChannelWebhook && query.Kind != AlertChannelEmail) ||
		(query.Status != "" && query.Status != AlertDeliveryRunning && query.Status != AlertDeliveryAccepted && query.Status != AlertDeliveryUnknown) ||
		(query.Before.IsZero() != (query.BeforeID == "")) ||
		(query.BeforeID != "" && (!validFindingUUID(query.BeforeID) || query.BeforeID != strings.ToLower(query.BeforeID))) {
		return nil, ErrInvalidAlertDeliveryHistory
	}

	var sql strings.Builder
	// M4.507a：retry_available 与 CreateAlertDeliveryRetry 共用同一名额谓词，已派生人工
	// 新尝试的原尝试不再投影为可重试，控制台不会展示必然 409 的入口。
	sql.WriteString(`SELECT a.id::text,a.finding_id::text,a.kind,
      CASE WHEN a.status='running' AND a.attempted_at <= statement_timestamp()-interval '2 minutes'
           THEN 'unknown' ELSE a.status END,
      a.attempted_at,a.completed_at,COALESCE(o.source_attempt_id::text,''),
      CASE WHEN (a.status='unknown' OR
             (a.status='running' AND a.attempted_at <= statement_timestamp()-interval '2 minutes'))
             AND o.status IN ('prepared','running','unknown')
             AND o.expires_at > statement_timestamp()
             AND NOT EXISTS (SELECT 1 FROM alert_delivery_outbox child
                  WHERE child.org_id=a.org_id AND child.source_attempt_id=a.id
                    AND ` + alertDeliveryRetryBlockingChild + `)
           THEN true ELSE false END,
      CASE WHEN (a.status='unknown' OR
             (a.status='running' AND a.attempted_at <= statement_timestamp()-interval '2 minutes'))
             AND o.status IN ('prepared','running','unknown')
           THEN o.expires_at ELSE NULL END
    FROM alert_delivery_attempts a
    LEFT JOIN alert_delivery_outbox o ON o.id=a.id AND o.org_id=a.org_id
    WHERE a.org_id=$1::uuid`)
	args := []any{query.OrgID}
	add := func(value any) int {
		args = append(args, value)
		return len(args)
	}
	if query.Kind != "" {
		fmt.Fprintf(&sql, " AND a.kind=$%d", add(query.Kind))
	}
	if query.Status != "" {
		switch query.Status {
		case AlertDeliveryUnknown:
			fmt.Fprintf(&sql, " AND (a.status=$%d OR (a.status='running' AND a.attempted_at <= statement_timestamp()-interval '2 minutes'))", add(query.Status))
		case AlertDeliveryRunning:
			fmt.Fprintf(&sql, " AND a.status=$%d AND a.attempted_at > statement_timestamp()-interval '2 minutes'", add(query.Status))
		default:
			fmt.Fprintf(&sql, " AND a.status=$%d", add(query.Status))
		}
	}
	if !query.Before.IsZero() {
		before := add(query.Before)
		beforeID := add(query.BeforeID)
		fmt.Fprintf(&sql, " AND (a.attempted_at<$%d OR (a.attempted_at=$%d AND a.id<$%d::uuid))", before, before, beforeID)
	}
	fmt.Fprintf(&sql, " ORDER BY a.attempted_at DESC,a.id DESC LIMIT $%d", add(ClampAlertDeliveryHistoryLimit(query.Limit)))

	rows, err := p.pool.Query(ctx, sql.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list alert delivery history: %w", err)
	}
	defer rows.Close()
	items := make([]AlertDeliveryHistoryItem, 0, ClampAlertDeliveryHistoryLimit(query.Limit))
	for rows.Next() {
		var item AlertDeliveryHistoryItem
		if err := rows.Scan(&item.ID, &item.FindingID, &item.Kind, &item.Status,
			&item.AttemptedAt, &item.CompletedAt, &item.RetryOfID, &item.RetryAvailable,
			&item.RetryPayloadUntil); err != nil {
			return nil, fmt.Errorf("storage: list alert delivery history: scan: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list alert delivery history: rows: %w", err)
	}
	if ValidateAlertDeliveryHistory(items, query.Limit) != nil {
		return nil, ErrInvalidAlertDeliveryHistory
	}
	return items, nil
}

var _ AlertDeliveryHistoryWriter = (*Postgres)(nil)
var _ AlertDeliveryHistoryReader = (*Postgres)(nil)
