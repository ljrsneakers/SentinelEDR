package storage

import (
	"context"
	"fmt"
)

// GetFindingWorkload 在单条语句快照内计算当前用户未终结 Finding 与未分配未终结
// Finding 的精确数量。两种终态 resolved/false_positive 均不计入工作量。
func (p *Postgres) GetFindingWorkload(ctx context.Context, orgID, userID string) (FindingWorkload, error) {
	if !validFindingUUID(orgID) || !validFindingUUID(userID) {
		return FindingWorkload{}, ErrInvalidFindingWorkload
	}

	var value FindingWorkload
	err := p.pool.QueryRow(ctx, `
		SELECT
			COUNT(*) FILTER (
				WHERE f.status IN ('open','investigating','contained')
				  AND f.assignee_user_id=$2::uuid
			),
			COUNT(*) FILTER (
				WHERE f.status IN ('open','investigating','contained')
				  AND f.assignee_user_id IS NULL
			)
		FROM findings f
		WHERE f.org_id=$1::uuid`, orgID, userID).Scan(&value.MyActive, &value.UnassignedActive)
	if err != nil {
		return FindingWorkload{}, fmt.Errorf("storage: get finding workload: %w", err)
	}
	if err := ValidateFindingWorkload(value); err != nil {
		return FindingWorkload{}, ErrInvalidFindingWorkload
	}
	return value, nil
}
