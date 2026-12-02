package storage

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"
)

// BatchUpdateFindingAssignment 以 Finding UUID 升序锁定全部目标，并在同一事务中
// 完成独立assignment_version CAS与逐条append-only审计。请求顺序只影响返回值，
// 不影响锁序；任一目标、版本、负责人或审计失败都回滚整批。
func (p *Postgres) BatchUpdateFindingAssignment(ctx context.Context, update FindingAssignmentBatchUpdate) (FindingAssignmentBatchResult, error) {
	if ValidateFindingAssignmentBatchUpdate(update) != nil {
		return FindingAssignmentBatchResult{}, ErrInvalidFindingAssignmentBatch
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return FindingAssignmentBatchResult{}, fmt.Errorf("storage: batch update finding assignment: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
       SELECT 1 FROM users
        WHERE id=$1::uuid AND org_id=$2::uuid
          AND is_active AND deleted_at IS NULL
     )`, update.ActorUserID, update.OrgID).Scan(&actorOK); err != nil {
		return FindingAssignmentBatchResult{}, fmt.Errorf("storage: batch update finding assignment: authorize actor: %w", err)
	}
	if !actorOK {
		return FindingAssignmentBatchResult{}, ErrFindingAssignmentActorUnauthorized
	}

	lockItems := append([]FindingAssignmentBatchItem(nil), update.Items...)
	sort.Slice(lockItems, func(i, j int) bool { return lockItems[i].FindingID < lockItems[j].FindingID })
	currentByID := make(map[string]FindingAssignment, len(lockItems))
	for _, item := range lockItems {
		current, queryErr := queryFindingAssignment(ctx, tx, update.OrgID, item.FindingID, true)
		if errors.Is(queryErr, pgx.ErrNoRows) {
			return FindingAssignmentBatchResult{}, ErrNotFound
		}
		if queryErr != nil {
			return FindingAssignmentBatchResult{}, fmt.Errorf("storage: batch update finding assignment: lock finding: %w", queryErr)
		}
		currentByID[item.FindingID] = current
	}

	hasChanges := false
	for _, item := range update.Items {
		current := currentByID[item.FindingID]
		if current.AssigneeUserID == update.AssigneeUserID {
			// 目标已成立的条目只允许 expected≤当前版本的幂等收敛；更大的 expected 整批按
			// 版本冲突回滚（M4.506a / D-45），此时尚未发生任何写入。
			if item.ExpectedAssignmentVersion > current.AssignmentVersion {
				return FindingAssignmentBatchResult{}, ErrFindingAssignmentVersionConflict
			}
			continue
		}
		hasChanges = true
		if current.AssignmentVersion != item.ExpectedAssignmentVersion {
			return FindingAssignmentBatchResult{}, ErrFindingAssignmentVersionConflict
		}
	}

	var targetUsername string
	if hasChanges && update.AssigneeUserID != "" {
		var fieldsOK bool
		lookupErr := tx.QueryRow(ctx, `SELECT
       CASE WHEN octet_length(username) BETWEEN 1 AND $3 THEN username ELSE '' END,
       octet_length(username) BETWEEN 1 AND $3
  FROM users
 WHERE id=$1::uuid AND org_id=$2::uuid AND is_active AND deleted_at IS NULL`,
			update.AssigneeUserID, update.OrgID, MaxLoginUsernameBytes).Scan(&targetUsername, &fieldsOK)
		if errors.Is(lookupErr, pgx.ErrNoRows) {
			return FindingAssignmentBatchResult{}, ErrFindingAssigneeUnavailable
		}
		if lookupErr != nil {
			return FindingAssignmentBatchResult{}, fmt.Errorf("storage: batch update finding assignment: lookup assignee: %w", lookupErr)
		}
		if !fieldsOK || !ValidLoginUsername(targetUsername) {
			return FindingAssignmentBatchResult{}, ErrInvalidFindingAssignmentResult
		}
	}

	result := FindingAssignmentBatchResult{Items: make([]FindingAssignment, 0, len(update.Items)), Count: len(update.Items)}
	for _, item := range update.Items {
		current := currentByID[item.FindingID]
		if current.AssigneeUserID == update.AssigneeUserID {
			result.Items = append(result.Items, current)
			continue
		}

		var changed FindingAssignment
		var changedAssigneeID string
		updateErr := tx.QueryRow(ctx, `UPDATE findings
   SET assignee_user_id=$4::uuid,assignee_version=assignee_version+1,updated_at=now()
 WHERE id=$1::uuid AND org_id=$2::uuid AND assignee_version=$3
   AND ($4::uuid IS NULL OR EXISTS (
       SELECT 1 FROM users
        WHERE id=$4::uuid AND org_id=$2::uuid AND is_active AND deleted_at IS NULL
   ))
 RETURNING id::text,COALESCE(assignee_user_id::text,''),assignee_version`,
			item.FindingID, update.OrgID, item.ExpectedAssignmentVersion, nullStr(update.AssigneeUserID),
		).Scan(&changed.FindingID, &changedAssigneeID, &changed.AssignmentVersion)
		if errors.Is(updateErr, pgx.ErrNoRows) {
			if update.AssigneeUserID != "" {
				var available bool
				if checkErr := tx.QueryRow(ctx, `SELECT EXISTS (
         SELECT 1 FROM users WHERE id=$1::uuid AND org_id=$2::uuid
          AND is_active AND deleted_at IS NULL
       )`, update.AssigneeUserID, update.OrgID).Scan(&available); checkErr != nil {
					return FindingAssignmentBatchResult{}, fmt.Errorf("storage: batch update finding assignment: recheck assignee: %w", checkErr)
				} else if !available {
					return FindingAssignmentBatchResult{}, ErrFindingAssigneeUnavailable
				}
			}
			return FindingAssignmentBatchResult{}, ErrFindingAssignmentVersionConflict
		}
		if updateErr != nil {
			return FindingAssignmentBatchResult{}, fmt.Errorf("storage: batch update finding assignment: update: %w", updateErr)
		}
		changed.AssigneeUserID = changedAssigneeID
		changed.AssigneeUsername = targetUsername
		changed.AssigneeActive = update.AssigneeUserID != ""
		if ValidateFindingAssignment(changed) != nil || changed.AssignmentVersion != current.AssignmentVersion+1 {
			return FindingAssignmentBatchResult{}, ErrInvalidFindingAssignmentResult
		}
		if auditErr := appendFindingAssignmentAudit(ctx, tx, update.OrgID, update.ActorUserID, current, changed); auditErr != nil {
			return FindingAssignmentBatchResult{}, fmt.Errorf("storage: batch update finding assignment: audit and notification: %w", auditErr)
		}
		result.Items = append(result.Items, changed)
	}

	if ValidateFindingAssignmentBatchResult(result, update.Items, update.AssigneeUserID) != nil {
		return FindingAssignmentBatchResult{}, ErrInvalidFindingAssignmentBatch
	}
	if err := tx.Commit(ctx); err != nil {
		return FindingAssignmentBatchResult{}, fmt.Errorf("storage: batch update finding assignment: commit: %w", err)
	}
	return result, nil
}
