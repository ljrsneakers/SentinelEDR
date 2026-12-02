-- M4.248a: Finding 负责人使用独立 CAS 版本，避免负责人变更破坏 M4.247
-- 状态审计链的连续 version 证明。外键保留稳定用户 identity；是否可指派仍由
-- Store 在同一组织、active、未软删除条件下实时证明。
ALTER TABLE findings
  ADD COLUMN IF NOT EXISTS assignee_user_id UUID REFERENCES users(id),
  ADD COLUMN IF NOT EXISTS assignee_version BIGINT NOT NULL DEFAULT 1
    CHECK (assignee_version BETWEEN 1 AND 9007199254740991);

CREATE INDEX IF NOT EXISTS ix_findings_assignee
ON findings(org_id,assignee_user_id,created_at DESC)
WHERE assignee_user_id IS NOT NULL;

GRANT UPDATE (assignee_user_id,assignee_version) ON findings TO "sentineledr-api";
