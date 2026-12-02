package storage

import (
	"context"
	"fmt"
)

// ListFindingAssignmentHistory 只读取同组织 Finding 的负责人变更审计。原始 detail、
// 请求 IP 与账户其它字段不会进入结果；所有动态文本均在 pgx 物化前限界。
func (p *Postgres) ListFindingAssignmentHistory(
	ctx context.Context,
	q FindingAssignmentHistoryQuery,
) ([]FindingAssignmentHistoryEntry, error) {
	if !validFindingUUID(q.OrgID) || !validFindingUUID(q.FindingID) || q.BeforeAuditID < 0 {
		return nil, ErrInvalidFindingAssignmentHistory
	}
	limit := ClampFindingStatusHistoryLimit(q.Limit)
	queryLimit := limit + 1

	var exists bool
	if err := p.pool.QueryRow(ctx, `SELECT EXISTS (
       SELECT 1 FROM findings WHERE id=$1::uuid AND org_id=$2::uuid
     )`, q.FindingID, q.OrgID).Scan(&exists); err != nil {
		return nil, fmt.Errorf("storage: list finding assignment history: find target: %w", err)
	}
	if !exists {
		return nil, ErrNotFound
	}

	rows, err := p.pool.Query(ctx, `WITH raw AS (
       SELECT audit_id AS id,actor_user_id AS actor_id,actor_username,
              from_assignee_user_id AS from_id,to_assignee_user_id AS to_id,
              from_assignment_version::text AS from_version,
              to_assignment_version::text AS to_version,created_at,fields_ok
         FROM api_audit_activity
        WHERE org_id=$1::uuid AND target_type='finding'
          AND target_id=$2 AND action='finding.assignee_changed'
          AND ($4::bigint=0 OR audit_id<$4::bigint)
        ORDER BY audit_id DESC
        LIMIT $5
     )
     SELECT raw.id::text,raw.actor_id,
            CASE WHEN actor_username IS NULL OR octet_length(actor_username)<=$3
                 THEN COALESCE(actor_username,'') ELSE '' END,
            CASE WHEN from_id IS NULL OR octet_length(from_id)<=36 THEN COALESCE(from_id,'') ELSE '' END,
            CASE WHEN fu.username IS NULL OR octet_length(fu.username)<=$3
                 THEN COALESCE(fu.username,'') ELSE '' END,
            COALESCE(fu.is_active AND fu.deleted_at IS NULL,false),
            CASE WHEN to_id IS NULL OR octet_length(to_id)<=36 THEN COALESCE(to_id,'') ELSE '' END,
            CASE WHEN tu.username IS NULL OR octet_length(tu.username)<=$3
                 THEN COALESCE(tu.username,'') ELSE '' END,
            COALESCE(tu.is_active AND tu.deleted_at IS NULL,false),
            CASE WHEN from_version IS NOT NULL AND octet_length(from_version)<=16 THEN from_version ELSE '' END,
            CASE WHEN to_version IS NOT NULL AND octet_length(to_version)<=16 THEN to_version ELSE '' END,
            raw.created_at,
            (raw.fields_ok AND raw.actor_id<>''
             AND (from_id IS NULL OR octet_length(from_id)<=36)
             AND (to_id IS NULL OR octet_length(to_id)<=36)
             AND from_version IS NOT NULL AND octet_length(from_version)<=16
             AND to_version IS NOT NULL AND octet_length(to_version)<=16
             AND (actor_username IS NULL OR octet_length(actor_username)<=$3)
             AND (fu.username IS NULL OR octet_length(fu.username)<=$3)
             AND (tu.username IS NULL OR octet_length(tu.username)<=$3)) AS fields_ok
       FROM raw
       LEFT JOIN users fu ON fu.id::text=raw.from_id AND fu.org_id=$1::uuid
       LEFT JOIN users tu ON tu.id::text=raw.to_id AND tu.org_id=$1::uuid
      ORDER BY raw.id DESC`, q.OrgID, q.FindingID, MaxFindingHistoryUsernameBytes,
		q.BeforeAuditID, queryLimit)
	if err != nil {
		return nil, fmt.Errorf("storage: list finding assignment history: query: %w", err)
	}
	defer rows.Close()

	items := make([]FindingAssignmentHistoryEntry, 0, queryLimit)
	for rows.Next() {
		var item FindingAssignmentHistoryEntry
		var fromVersion, toVersion string
		var fieldsOK bool
		if err := rows.Scan(&item.AuditID, &item.ActorUserID, &item.ActorUsername,
			&item.FromAssigneeUserID, &item.FromAssigneeUsername, &item.FromAssigneeActive,
			&item.ToAssigneeUserID, &item.ToAssigneeUsername, &item.ToAssigneeActive,
			&fromVersion, &toVersion, &item.CreatedAt, &fieldsOK); err != nil {
			return nil, fmt.Errorf("storage: list finding assignment history: scan: %w", err)
		}
		if !fieldsOK {
			return nil, ErrInvalidFindingAssignmentHistory
		}
		item.FromVersion, err = parseCanonicalPositiveInt64(fromVersion)
		if err != nil {
			return nil, ErrInvalidFindingAssignmentHistory
		}
		item.ToVersion, err = parseCanonicalPositiveInt64(toVersion)
		if err != nil {
			return nil, ErrInvalidFindingAssignmentHistory
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list finding assignment history: rows: %w", err)
	}
	if err := validateFindingAssignmentHistory(items, queryLimit); err != nil {
		return nil, err
	}
	if len(items) > limit {
		items = items[:limit]
	}
	return items, nil
}
