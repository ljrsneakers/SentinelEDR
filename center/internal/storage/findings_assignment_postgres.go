package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// GetFindingAssignment 返回单条 Finding 的当前负责人。用户即使后来停用或软删除，
// 稳定 ID 与当前显示名仍保留；跨组织/缺失引用则作为坏成功值失败关闭。
func (p *Postgres) GetFindingAssignment(ctx context.Context, orgID, findingID string) (FindingAssignment, error) {
	if !validFindingUUID(orgID) || !validFindingUUID(findingID) {
		return FindingAssignment{}, ErrInvalidFindingAssignment
	}
	result, err := queryFindingAssignment(ctx, p.pool, orgID, findingID, false)
	if errors.Is(err, pgx.ErrNoRows) {
		return FindingAssignment{}, ErrNotFound
	}
	if err != nil {
		return FindingAssignment{}, fmt.Errorf("storage: get finding assignment: %w", err)
	}
	return result, nil
}

// ListAssignableFindingUsers 只列出同组织、active、未软删除账户。查询多取一行作为
// 超量探针；动态字段在 pgx 物化前经 CASE 限界。
func (p *Postgres) ListAssignableFindingUsers(ctx context.Context, orgID string) ([]AssignableFindingUser, error) {
	if !validFindingUUID(orgID) {
		return nil, ErrInvalidAssignableFindingUsers
	}
	rows, err := p.pool.Query(ctx, `SELECT id::text,
       CASE WHEN octet_length(username) BETWEEN 1 AND $2 THEN username ELSE '' END,
       role::text,
       octet_length(username) BETWEEN 1 AND $2 AS fields_ok
  FROM users
 WHERE org_id=$1::uuid AND is_active AND deleted_at IS NULL
 ORDER BY username COLLATE "C" ASC,id ASC
 LIMIT $3`, orgID, MaxLoginUsernameBytes, MaxAssignableFindingUsers+1)
	if err != nil {
		return nil, fmt.Errorf("storage: list assignable finding users: query: %w", err)
	}
	defer rows.Close()

	items := make([]AssignableFindingUser, 0, MaxAssignableFindingUsers)
	for rows.Next() {
		var item AssignableFindingUser
		var fieldsOK bool
		if err := rows.Scan(&item.ID, &item.Username, &item.Role, &fieldsOK); err != nil {
			return nil, fmt.Errorf("storage: list assignable finding users: scan: %w", err)
		}
		if !fieldsOK || len(items) >= MaxAssignableFindingUsers {
			return nil, ErrInvalidAssignableFindingUsers
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list assignable finding users: rows: %w", err)
	}
	if ValidateAssignableFindingUsers(items) != nil {
		return nil, ErrInvalidAssignableFindingUsers
	}
	return items, nil
}

// UpdateFindingAssignment 使用独立 assignment_version 串行负责人变更，并把变更
// 与 append-only audit_logs 在同一事务提交。状态 version/历史链不受影响。
func (p *Postgres) UpdateFindingAssignment(ctx context.Context, update FindingAssignmentUpdate) (FindingAssignment, error) {
	if !validFindingUUID(update.OrgID) || !validFindingUUID(update.ActorUserID) ||
		!validFindingUUID(update.FindingID) ||
		(update.AssigneeUserID != "" && !validFindingUUID(update.AssigneeUserID)) ||
		update.ExpectedAssignmentVersion < 1 || update.ExpectedAssignmentVersion >= MaxFindingVersion {
		return FindingAssignment{}, ErrInvalidFindingAssignment
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return FindingAssignment{}, fmt.Errorf("storage: update finding assignment: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
       SELECT 1 FROM users
        WHERE id=$1::uuid AND org_id=$2::uuid
          AND is_active AND deleted_at IS NULL
     )`, update.ActorUserID, update.OrgID).Scan(&actorOK); err != nil {
		return FindingAssignment{}, fmt.Errorf("storage: update finding assignment: authorize actor: %w", err)
	}
	if !actorOK {
		return FindingAssignment{}, ErrFindingAssignmentActorUnauthorized
	}

	current, err := queryFindingAssignment(ctx, tx, update.OrgID, update.FindingID, true)
	if errors.Is(err, pgx.ErrNoRows) {
		return FindingAssignment{}, ErrNotFound
	}
	if err != nil {
		return FindingAssignment{}, fmt.Errorf("storage: update finding assignment: lock finding: %w", err)
	}
	if current.AssigneeUserID == update.AssigneeUserID {
		// assignment_version 只增不减；目标已成立时 expected 大于当前值即伪造或越序的 CAS，
		// 按版本冲突拒绝且零写入（M4.506a / D-45）。expected≤当前值的幂等收敛不变。
		if update.ExpectedAssignmentVersion > current.AssignmentVersion {
			return FindingAssignment{}, ErrFindingAssignmentVersionConflict
		}
		if err := tx.Commit(ctx); err != nil {
			return FindingAssignment{}, fmt.Errorf("storage: update finding assignment: commit no-op: %w", err)
		}
		return current, nil
	}
	if current.AssignmentVersion != update.ExpectedAssignmentVersion {
		return FindingAssignment{}, ErrFindingAssignmentVersionConflict
	}

	var targetUsername string
	if update.AssigneeUserID != "" {
		var fieldsOK bool
		err := tx.QueryRow(ctx, `SELECT
       CASE WHEN octet_length(username) BETWEEN 1 AND $3 THEN username ELSE '' END,
       octet_length(username) BETWEEN 1 AND $3
  FROM users
 WHERE id=$1::uuid AND org_id=$2::uuid AND is_active AND deleted_at IS NULL`,
			update.AssigneeUserID, update.OrgID, MaxLoginUsernameBytes).Scan(&targetUsername, &fieldsOK)
		if errors.Is(err, pgx.ErrNoRows) {
			return FindingAssignment{}, ErrFindingAssigneeUnavailable
		}
		if err != nil {
			return FindingAssignment{}, fmt.Errorf("storage: update finding assignment: lookup assignee: %w", err)
		}
		if !fieldsOK || !ValidLoginUsername(targetUsername) {
			return FindingAssignment{}, ErrInvalidFindingAssignmentResult
		}
	}

	var result FindingAssignment
	var resultAssigneeID string
	err = tx.QueryRow(ctx, `UPDATE findings
   SET assignee_user_id=$4::uuid, assignee_version=assignee_version+1, updated_at=now()
 WHERE id=$1::uuid AND org_id=$2::uuid AND assignee_version=$3
   AND ($4::uuid IS NULL OR EXISTS (
       SELECT 1 FROM users
        WHERE id=$4::uuid AND org_id=$2::uuid AND is_active AND deleted_at IS NULL
   ))
 RETURNING id::text,COALESCE(assignee_user_id::text,''),assignee_version`,
		update.FindingID, update.OrgID, update.ExpectedAssignmentVersion, nullStr(update.AssigneeUserID),
	).Scan(&result.FindingID, &resultAssigneeID, &result.AssignmentVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		if update.AssigneeUserID != "" {
			var available bool
			if checkErr := tx.QueryRow(ctx, `SELECT EXISTS (
         SELECT 1 FROM users WHERE id=$1::uuid AND org_id=$2::uuid
          AND is_active AND deleted_at IS NULL
       )`, update.AssigneeUserID, update.OrgID).Scan(&available); checkErr != nil {
				return FindingAssignment{}, fmt.Errorf("storage: update finding assignment: recheck assignee: %w", checkErr)
			} else if !available {
				return FindingAssignment{}, ErrFindingAssigneeUnavailable
			}
		}
		return FindingAssignment{}, ErrFindingAssignmentVersionConflict
	}
	if err != nil {
		return FindingAssignment{}, fmt.Errorf("storage: update finding assignment: update: %w", err)
	}
	result.AssigneeUserID = resultAssigneeID
	result.AssigneeUsername = targetUsername
	result.AssigneeActive = update.AssigneeUserID != ""
	if ValidateFindingAssignment(result) != nil || result.AssignmentVersion != current.AssignmentVersion+1 {
		return FindingAssignment{}, ErrInvalidFindingAssignmentResult
	}

	if err := appendFindingAssignmentAudit(ctx, tx, update.OrgID, update.ActorUserID, current, result); err != nil {
		return FindingAssignment{}, fmt.Errorf("storage: update finding assignment: audit and notification: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return FindingAssignment{}, fmt.Errorf("storage: update finding assignment: commit: %w", err)
	}
	return result, nil
}

type findingAssignmentQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// findingAssignmentProjectionSQL 是读取与加锁两条路径共用的负责人投影（含 fields_ok
// 有界校验）；f 只能是一行 findings 当前事实，users 仅作展示关联，绝不参与加锁。
const findingAssignmentProjectionSQL = `SELECT f.id::text,COALESCE(f.assignee_user_id::text,''),
       CASE WHEN f.assignee_user_id IS NULL THEN ''
            WHEN u.id IS NOT NULL AND octet_length(u.username) BETWEEN 1 AND $3 THEN u.username
            ELSE '' END,
       CASE WHEN f.assignee_user_id IS NULL THEN false
            ELSE COALESCE(u.is_active AND u.deleted_at IS NULL,false) END,
       f.assignee_version,
       (f.assignee_user_id IS NULL OR
         (u.id IS NOT NULL AND u.org_id=f.org_id AND octet_length(u.username) BETWEEN 1 AND $3))`

// findingAssignmentReadSQL 供无锁读取，语句与 M4.248a 起的既有形态逐字一致。
const findingAssignmentReadSQL = findingAssignmentProjectionSQL + `
  FROM findings f
  LEFT JOIN users u ON u.id=f.assignee_user_id AND u.org_id=f.org_id
 WHERE f.id=$1::uuid AND f.org_id=$2::uuid`

// findingAssignmentLockSQL 先在 MATERIALIZED CTE 中只锁 findings 行，再在外层关联
// users（M4.500a / D-40）。旧写法 `LEFT JOIN users … FOR UPDATE OF f` 在等锁唤醒后，
// EvalPlanQual 只重取 findings 最新版本，users 侧沿用旧快照的已匹配行（或空行）；若并发
// 事务已改写 assignee_user_id，以新值重验连接条件必然失配，被空扩展后 fields_ok=false，
// 使并发失败方得到 ErrInvalidFindingAssignmentResult(500) 而非版本冲突(409)，同目标重放
// 也无法幂等。
// CTE 物化后外层以锁后返回的最新 findings 行重新执行连接。负责人 UUID 由服务端生成、
// 外键禁止物理删除，并发胜者能写入的目标行必在本语句开始前已提交，故对语句快照可见；
// 展示字段（用户名/启停）与无锁读取同为语句快照口径，锁序、CAS 与校验均不变。
const findingAssignmentLockSQL = `WITH locked AS MATERIALIZED (
       SELECT id,org_id,assignee_user_id,assignee_version
         FROM findings
        WHERE id=$1::uuid AND org_id=$2::uuid
        FOR UPDATE
     )
` + findingAssignmentProjectionSQL + `
  FROM locked f
  LEFT JOIN users u ON u.id=f.assignee_user_id AND u.org_id=f.org_id`

func queryFindingAssignment(ctx context.Context, queryer findingAssignmentQueryer, orgID, findingID string, lock bool) (FindingAssignment, error) {
	query := findingAssignmentReadSQL
	if lock {
		query = findingAssignmentLockSQL
	}
	var result FindingAssignment
	var fieldsOK bool
	err := queryer.QueryRow(ctx, query, findingID, orgID, MaxLoginUsernameBytes).Scan(
		&result.FindingID, &result.AssigneeUserID, &result.AssigneeUsername,
		&result.AssigneeActive, &result.AssignmentVersion, &fieldsOK,
	)
	if err == nil && (!fieldsOK || ValidateFindingAssignment(result) != nil) {
		return FindingAssignment{}, ErrInvalidFindingAssignmentResult
	}
	return result, err
}
