package storage

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"
)

// BatchUpdateFindingStatus 以 Finding UUID 升序锁定目标，避免并发批次以不同请求
// 顺序形成死锁。所有状态写入和逐条审计共用一个事务，任一失败整批回滚。
func (p *Postgres) BatchUpdateFindingStatus(ctx context.Context, update FindingStatusBatchUpdate) (FindingStatusBatchResult, error) {
	if ValidateFindingStatusBatchUpdate(update) != nil {
		return FindingStatusBatchResult{}, ErrInvalidFindingStatusBatch
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return FindingStatusBatchResult{}, fmt.Errorf("storage: batch update finding status: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
       SELECT 1 FROM users
        WHERE id=$1::uuid AND org_id=$2::uuid
          AND is_active AND deleted_at IS NULL
     )`, update.ActorUserID, update.OrgID).Scan(&actorOK); err != nil {
		return FindingStatusBatchResult{}, fmt.Errorf("storage: batch update finding status: authorize actor: %w", err)
	}
	if !actorOK {
		return FindingStatusBatchResult{}, ErrFindingStatusActorUnauthorized
	}

	lockItems := append([]FindingStatusBatchItem(nil), update.Items...)
	sort.Slice(lockItems, func(i, j int) bool { return lockItems[i].FindingID < lockItems[j].FindingID })
	currentByID := make(map[string]findingStatusCurrent, len(lockItems))
	for _, item := range lockItems {
		var current findingStatusCurrent
		err := tx.QueryRow(ctx, `SELECT id::text,status::text,version,
              COALESCE(assignee_user_id::text,'')
       FROM findings
      WHERE id=$1::uuid AND org_id=$2::uuid
      FOR UPDATE`, item.FindingID, update.OrgID).Scan(&current.ID, &current.Status,
			&current.Version, &current.AssigneeUserID)
		if errors.Is(err, pgx.ErrNoRows) {
			return FindingStatusBatchResult{}, ErrNotFound
		}
		if err != nil {
			return FindingStatusBatchResult{}, fmt.Errorf("storage: batch update finding status: lock finding: %w", err)
		}
		if validateFindingStatusCurrent(current) != nil {
			return FindingStatusBatchResult{}, ErrInvalidFindingStatusResult
		}
		currentByID[item.FindingID] = current
	}

	recipients := make([]string, 0, len(update.Items))
	for _, item := range update.Items {
		current := currentByID[item.FindingID]
		if current.Status == update.Status {
			// 目标已成立的条目只允许 expected≤当前版本的幂等收敛；更大的 expected 不可能来自
			// 真实观察，整批按版本冲突回滚（M4.506a / D-45），此时尚未发生任何写入。
			if item.ExpectedVersion > current.Version {
				return FindingStatusBatchResult{}, ErrFindingStatusVersionConflict
			}
			continue
		}
		if current.Version != item.ExpectedVersion {
			return FindingStatusBatchResult{}, ErrFindingStatusVersionConflict
		}
		if current.AssigneeUserID != "" && current.AssigneeUserID != update.ActorUserID {
			recipients = append(recipients, current.AssigneeUserID)
		}
	}
	if err := lockNotificationRecipients(ctx, tx, recipients); err != nil {
		return FindingStatusBatchResult{}, fmt.Errorf("storage: batch update finding status: lock recipients: %w", err)
	}

	result := FindingStatusBatchResult{Items: make([]FindingStatusResult, 0, len(update.Items)), Count: len(update.Items)}
	for _, item := range update.Items {
		current := currentByID[item.FindingID]
		if current.Status == update.Status {
			result.Items = append(result.Items, current.FindingStatusResult)
			continue
		}

		var changed FindingStatusResult
		err := tx.QueryRow(ctx, `UPDATE findings
       SET status=$4::finding_status,version=version+1,updated_at=now()
     WHERE id=$1::uuid AND org_id=$2::uuid AND version=$3
     RETURNING id::text,status::text,version`, item.FindingID, update.OrgID,
			item.ExpectedVersion, update.Status).Scan(&changed.ID, &changed.Status, &changed.Version)
		if errors.Is(err, pgx.ErrNoRows) {
			return FindingStatusBatchResult{}, ErrFindingStatusVersionConflict
		}
		if err != nil {
			return FindingStatusBatchResult{}, fmt.Errorf("storage: batch update finding status: update: %w", err)
		}
		if ValidateFindingStatusResult(changed) != nil || changed.Version != current.Version+1 {
			return FindingStatusBatchResult{}, ErrInvalidFindingStatusResult
		}
		if err := appendFindingStatusAuditAndNotification(ctx, tx, update.OrgID, update.ActorUserID,
			current.AssigneeUserID, current.FindingStatusResult, changed); err != nil {
			return FindingStatusBatchResult{}, fmt.Errorf("storage: batch update finding status: audit and notification: %w", err)
		}
		result.Items = append(result.Items, changed)
	}
	if ValidateFindingStatusBatchResult(result, update.Items, update.Status) != nil {
		return FindingStatusBatchResult{}, ErrInvalidFindingStatusBatch
	}
	if err := tx.Commit(ctx); err != nil {
		return FindingStatusBatchResult{}, fmt.Errorf("storage: batch update finding status: commit: %w", err)
	}
	return result, nil
}
