package storage

import (
	"context"
	"fmt"
)

// ListFindingStatusHistory 只投影由状态事务写入的固定审计字段。detail 原始 JSON、IP
// 与其它 action 永远不会越过该边界；SQL 先用 CASE 限制动态文本再交给 pgx。
func (p *Postgres) ListFindingStatusHistory(
	ctx context.Context,
	q FindingStatusHistoryQuery,
) ([]FindingStatusHistoryEntry, error) {
	if !validFindingUUID(q.OrgID) || !validFindingUUID(q.FindingID) || q.BeforeAuditID < 0 {
		return nil, ErrInvalidFindingStatusHistory
	}
	limit := ClampFindingStatusHistoryLimit(q.Limit)
	queryLimit := limit + 1 // extra row proves continuity across the advertised page boundary

	var exists bool
	if err := p.pool.QueryRow(ctx, `SELECT EXISTS (
       SELECT 1 FROM findings WHERE id=$1::uuid AND org_id=$2::uuid
     )`, q.FindingID, q.OrgID).Scan(&exists); err != nil {
		return nil, fmt.Errorf("storage: list finding status history: find target: %w", err)
	}
	if !exists {
		return nil, ErrNotFound
	}

	rows, err := p.pool.Query(ctx, `WITH raw AS (
       SELECT audit_id AS id,actor_user_id AS user_id,actor_username AS username,
              from_status,to_status,from_version::text,to_version::text,created_at,fields_ok
         FROM api_audit_activity
        WHERE org_id=$1::uuid AND target_type='finding'
          AND target_id=$2 AND action='finding.status_changed'
          AND ($4::bigint=0 OR audit_id<$4::bigint)
        ORDER BY audit_id DESC
        LIMIT $5
     )
     SELECT id::text, user_id,
            CASE WHEN username IS NULL OR octet_length(username)<=$3
                 THEN COALESCE(username,'') ELSE '' END,
            CASE WHEN from_status IS NOT NULL AND octet_length(from_status)<=32
                 THEN from_status ELSE '' END,
            CASE WHEN to_status IS NOT NULL AND octet_length(to_status)<=32
                 THEN to_status ELSE '' END,
            CASE WHEN from_version IS NOT NULL AND octet_length(from_version)<=16
                 THEN from_version ELSE '' END,
            CASE WHEN to_version IS NOT NULL AND octet_length(to_version)<=16
                 THEN to_version ELSE '' END,
            created_at,
            (fields_ok AND user_id<>''
             AND from_status IS NOT NULL AND octet_length(from_status)<=32
             AND to_status IS NOT NULL AND octet_length(to_status)<=32
             AND from_version IS NOT NULL AND octet_length(from_version)<=16
             AND to_version IS NOT NULL AND octet_length(to_version)<=16
             AND (username IS NULL OR octet_length(username)<=$3)) AS fields_ok
       FROM raw
      ORDER BY raw.id DESC`, q.OrgID, q.FindingID, MaxFindingHistoryUsernameBytes,
		q.BeforeAuditID, queryLimit)
	if err != nil {
		return nil, fmt.Errorf("storage: list finding status history: query: %w", err)
	}
	defer rows.Close()

	items := make([]FindingStatusHistoryEntry, 0, queryLimit)
	for rows.Next() {
		var item FindingStatusHistoryEntry
		var fromVersion, toVersion string
		var fieldsOK bool
		if err := rows.Scan(&item.AuditID, &item.ActorUserID, &item.ActorUsername,
			&item.FromStatus, &item.ToStatus, &fromVersion, &toVersion,
			&item.CreatedAt, &fieldsOK); err != nil {
			return nil, fmt.Errorf("storage: list finding status history: scan: %w", err)
		}
		if !fieldsOK {
			return nil, ErrInvalidFindingStatusHistory
		}
		item.FromVersion, err = parseCanonicalPositiveInt64(fromVersion)
		if err != nil {
			return nil, ErrInvalidFindingStatusHistory
		}
		item.ToVersion, err = parseCanonicalPositiveInt64(toVersion)
		if err != nil {
			return nil, ErrInvalidFindingStatusHistory
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list finding status history: rows: %w", err)
	}
	if err := validateFindingStatusHistory(items, queryLimit); err != nil {
		return nil, err
	}
	if len(items) > limit {
		items = items[:limit]
	}
	return items, nil
}
