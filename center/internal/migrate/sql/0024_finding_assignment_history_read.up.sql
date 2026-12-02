-- M4.252a: 负责人历史复用 M4.247 已授予 API 的精确 audit_logs 列，
-- 只补同 action 的有界倒序索引；不开放 ip、写入或删除权限。
CREATE INDEX ix_audit_finding_assignment_history
ON audit_logs(org_id,target_id,id DESC)
WHERE target_type='finding' AND action='finding.assignee_changed';
