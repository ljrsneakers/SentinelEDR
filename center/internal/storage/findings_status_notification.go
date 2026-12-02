package storage

import (
	"context"
	"fmt"
)

// findingStatusAuditInsertSQL 先从 audit_logs 自身的 identity 序列预分配审计 id，再以
// OVERRIDING SYSTEM VALUE 写入同一值，并只在审计行确已插入时返回该 id，供通知
// source_audit_id 引用。M4.320a（0069）起 API capability 不具备 audit_logs 任何列的
// SELECT，而 RETURNING 引用的列需要 SELECT 权限；因此这里禁止 RETURNING id，也不得为此
// 重新授予审计读权限（M4.493a）。RETURNING 1 不引用任何列，只用于让结果行依赖插入完成。
// MATERIALIZED 保证 nextval 恰求值一次，审计行与返回值必为同一 identity。
const findingStatusAuditInsertSQL = `WITH allocated AS MATERIALIZED (
       SELECT nextval(pg_get_serial_sequence('public.audit_logs','id')) AS id
     ), audited AS (
       INSERT INTO audit_logs
         (id,org_id,user_id,action,target_type,target_id,detail)
       OVERRIDING SYSTEM VALUE
       SELECT allocated.id,$1::uuid,$2::uuid,'finding.status_changed','finding',$3::text,
         jsonb_build_object(
           'from_status',$4::text,'to_status',$5::text,
           'from_version',$6::bigint,'to_version',$7::bigint
         )
         FROM allocated
       RETURNING 1 AS committed
     )
     SELECT allocated.id FROM allocated CROSS JOIN audited`

// appendFindingStatusAuditAndNotification binds the fixed status audit and the
// current assignee notification to the same transaction. Callers must already
// hold the recipient advisory lock when assigneeUserID is non-empty and differs
// from actorUserID.
func appendFindingStatusAuditAndNotification(
	ctx context.Context,
	tx storeTx,
	orgID, actorUserID, assigneeUserID string,
	current, result FindingStatusResult,
) error {
	var auditID int64
	if err := tx.QueryRow(ctx, findingStatusAuditInsertSQL, orgID, actorUserID, result.ID,
		current.Status, result.Status, current.Version, result.Version).Scan(&auditID); err != nil {
		return fmt.Errorf("storage: append finding status audit: insert: %w", err)
	}
	if auditID < 1 {
		return ErrInvalidFindingStatusResult
	}
	if assigneeUserID == "" || assigneeUserID == actorUserID {
		return nil
	}
	enabled, err := notificationKindEnabled(ctx, tx, orgID, assigneeUserID, NotificationKindStatusChanged)
	if err != nil {
		return fmt.Errorf("storage: append finding status audit: read notification preference: %w", err)
	}
	if !enabled {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_notifications
       (org_id,recipient_user_id,finding_id,source_audit_id,kind)
     VALUES ($1::uuid,$2::uuid,$3::uuid,$4::bigint,'status_changed')`,
		orgID, assigneeUserID, result.ID, auditID); err != nil {
		return fmt.Errorf("storage: append finding status audit: notify: %w", err)
	}
	return nil
}
