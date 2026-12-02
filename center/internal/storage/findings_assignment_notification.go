package storage

import (
	"context"
	"fmt"
)

// findingAssignmentAuditInsertSQL 与 findingStatusAuditInsertSQL 同构：预分配审计 identity
// 后写入并返回该值，绝不 RETURNING 审计列（API capability 自 0069 起无 audit_logs 读权限）。
// detail 的四键形态与以 JSON null 表示“未分配”的写入格式保持不变，0105 的安全 View 正是
// 按这一既有格式校验，历史行无需改写。
const findingAssignmentAuditInsertSQL = `WITH allocated AS MATERIALIZED (
       SELECT nextval(pg_get_serial_sequence('public.audit_logs','id')) AS id
     ), audited AS (
       INSERT INTO audit_logs
         (id,org_id,user_id,action,target_type,target_id,detail)
       OVERRIDING SYSTEM VALUE
       SELECT allocated.id,$1::uuid,$2::uuid,'finding.assignee_changed','finding',$3::text,
         jsonb_build_object(
           'from_assignee_user_id',$4::text,'to_assignee_user_id',$5::text,
           'from_assignment_version',$6::bigint,'to_assignment_version',$7::bigint
         )
         FROM allocated
       RETURNING 1 AS committed
     )
     SELECT allocated.id FROM allocated CROSS JOIN audited`

// appendFindingAssignmentAudit 在同一事务内先冻结负责人审计 identity；只有新的
// 负责人非空时才以该 identity 追加一条 assigned 通知。source_audit_id 的唯一约束
// 让通知与审计一一对应，no-op 与解除分配都不会制造收件箱噪声。
func appendFindingAssignmentAudit(ctx context.Context, tx storeTx, orgID, actorUserID string, current, result FindingAssignment) error {
	var auditID int64
	if err := tx.QueryRow(ctx, findingAssignmentAuditInsertSQL, orgID, actorUserID, result.FindingID,
		nullStr(current.AssigneeUserID), nullStr(result.AssigneeUserID),
		current.AssignmentVersion, result.AssignmentVersion).Scan(&auditID); err != nil {
		return fmt.Errorf("storage: append finding assignment audit: insert: %w", err)
	}
	if auditID < 1 {
		return ErrInvalidFindingAssignmentResult
	}
	if result.AssigneeUserID == "" {
		return nil
	}
	// The recipient lock must precede notification identity allocation. It is
	// shared with read-through so an uncommitted lower sequence cannot later be
	// mistaken for a notification the browser already observed.
	if err := lockNotificationRecipient(ctx, tx, result.AssigneeUserID); err != nil {
		return fmt.Errorf("storage: append finding assignment audit: lock recipient: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_notifications
       (org_id,recipient_user_id,finding_id,source_audit_id,kind)
     VALUES ($1::uuid,$2::uuid,$3::uuid,$4::bigint,'assigned')`,
		orgID, result.AssigneeUserID, result.FindingID, auditID); err != nil {
		return fmt.Errorf("storage: append finding assignment audit: notify: %w", err)
	}
	return nil
}
