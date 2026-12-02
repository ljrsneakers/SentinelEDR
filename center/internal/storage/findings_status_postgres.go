package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// UpdateFindingStatus 以事务级行锁串行单条 Finding 的人工处置。状态写入与 append-only
// audit_logs 必须一起提交；审计失败会回滚状态，绝不 best-effort 留下无来源变更。
func (p *Postgres) UpdateFindingStatus(ctx context.Context, update FindingStatusUpdate) (FindingStatusResult, error) {
	if !validFindingUUID(update.OrgID) || !validFindingUUID(update.ActorUserID) ||
		!validFindingUUID(update.FindingID) || update.ExpectedVersion < 1 ||
		update.ExpectedVersion >= MaxFindingVersion {
		return FindingStatusResult{}, ErrInvalidFindingStatusUpdate
	}
	if _, ok := validFindingStatuses[update.Status]; !ok {
		return FindingStatusResult{}, ErrInvalidFindingStatusUpdate
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return FindingStatusResult{}, fmt.Errorf("storage: update finding status: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
       SELECT 1 FROM users
        WHERE id=$1::uuid AND org_id=$2::uuid
          AND is_active AND deleted_at IS NULL
     )`, update.ActorUserID, update.OrgID).Scan(&actorOK); err != nil {
		return FindingStatusResult{}, fmt.Errorf("storage: update finding status: authorize actor: %w", err)
	}
	if !actorOK {
		return FindingStatusResult{}, ErrFindingStatusActorUnauthorized
	}

	var current findingStatusCurrent
	if err := tx.QueryRow(ctx, `SELECT id::text,status::text,version,
              COALESCE(assignee_user_id::text,'')
       FROM findings
      WHERE id=$1::uuid AND org_id=$2::uuid
      FOR UPDATE`, update.FindingID, update.OrgID).Scan(
		&current.ID, &current.Status, &current.Version, &current.AssigneeUserID,
	); errors.Is(err, pgx.ErrNoRows) {
		return FindingStatusResult{}, ErrNotFound
	} else if err != nil {
		return FindingStatusResult{}, fmt.Errorf("storage: update finding status: lock finding: %w", err)
	}
	if validateFindingStatusCurrent(current) != nil {
		return FindingStatusResult{}, ErrInvalidFindingStatusResult
	}

	// Desired state already holds: converge retries and response-loss replays without a second
	// version bump or audit row. The current authoritative version is returned to the caller.
	if current.Status == update.Status {
		// 版本只增不减，客户端不可能观察到大于当前值的版本；expected 超过当前值即伪造或越序
		// 的 CAS，必须按版本冲突拒绝且零写入（M4.506a / D-45），否则 API 对成功值的
		// “版本不得小于 expected”复验会把它误报为 500。expected≤当前值的幂等收敛不变。
		if update.ExpectedVersion > current.Version {
			return FindingStatusResult{}, ErrFindingStatusVersionConflict
		}
		if err := tx.Commit(ctx); err != nil {
			return FindingStatusResult{}, fmt.Errorf("storage: update finding status: commit no-op: %w", err)
		}
		return current.FindingStatusResult, nil
	}
	if current.Version != update.ExpectedVersion {
		return FindingStatusResult{}, ErrFindingStatusVersionConflict
	}
	if current.AssigneeUserID != "" && current.AssigneeUserID != update.ActorUserID {
		if err := lockNotificationRecipient(ctx, tx, current.AssigneeUserID); err != nil {
			return FindingStatusResult{}, fmt.Errorf("storage: update finding status: lock recipient: %w", err)
		}
	}

	var result FindingStatusResult
	if err := tx.QueryRow(ctx, `UPDATE findings
       SET status=$4::finding_status, version=version+1, updated_at=now()
     WHERE id=$1::uuid AND org_id=$2::uuid AND version=$3
     RETURNING id::text, status::text, version`,
		update.FindingID, update.OrgID, update.ExpectedVersion, update.Status,
	).Scan(&result.ID, &result.Status, &result.Version); errors.Is(err, pgx.ErrNoRows) {
		return FindingStatusResult{}, ErrFindingStatusVersionConflict
	} else if err != nil {
		return FindingStatusResult{}, fmt.Errorf("storage: update finding status: update: %w", err)
	}
	if ValidateFindingStatusResult(result) != nil || result.Version != current.Version+1 {
		return FindingStatusResult{}, ErrInvalidFindingStatusResult
	}

	if err := appendFindingStatusAuditAndNotification(ctx, tx, update.OrgID, update.ActorUserID,
		current.AssigneeUserID, current.FindingStatusResult, result); err != nil {
		return FindingStatusResult{}, fmt.Errorf("storage: update finding status: audit and notification: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return FindingStatusResult{}, fmt.Errorf("storage: update finding status: commit: %w", err)
	}
	return result, nil
}

type findingStatusCurrent struct {
	FindingStatusResult
	AssigneeUserID string
}

func validateFindingStatusCurrent(current findingStatusCurrent) error {
	if ValidateFindingStatusResult(current.FindingStatusResult) != nil ||
		(current.AssigneeUserID != "" && !validFindingUUID(current.AssigneeUserID)) {
		return ErrInvalidFindingStatusResult
	}
	return nil
}
