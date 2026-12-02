-- M4.247a: Finding 处置历史只开放审计读取所需的精确列。API 不能读取
-- request IP，也不能更新或删除任何审计事实。
CREATE INDEX ix_audit_finding_status_history
ON audit_logs(org_id,target_id,id DESC)
WHERE target_type='finding' AND action='finding.status_changed';

GRANT SELECT (id,org_id,user_id,action,target_type,target_id,detail,created_at)
ON audit_logs TO "sentineledr-api";
