-- M4.260a: 负责人真实变更为新的非空用户时，API 在同一事务内追加一条
-- 只含稳定 identity 的站内通知。source_audit_id 唯一绑定既有负责人审计，
-- 响应丢失重试与同负责人 no-op 都不会重复通知。
CREATE TABLE IF NOT EXISTS user_notifications (
  id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id            UUID NOT NULL REFERENCES organizations(id),
  recipient_user_id UUID NOT NULL REFERENCES users(id),
  finding_id        UUID NOT NULL REFERENCES findings(id),
  source_audit_id   BIGINT NOT NULL UNIQUE REFERENCES audit_logs(id),
  kind              TEXT NOT NULL CHECK (kind = 'assigned'),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  read_at           TIMESTAMPTZ,
  CHECK (read_at IS NULL OR read_at >= created_at)
);

CREATE INDEX IF NOT EXISTS ix_user_notifications_inbox
ON user_notifications(org_id,recipient_user_id,id DESC);

-- API 只能追加固定通知、读取本人投影并首次标记已读；没有 DELETE，也不能改
-- recipient/finding/source/kind/created_at。行级本人约束继续由每条 Store SQL 固定。
GRANT SELECT (id,org_id,recipient_user_id,finding_id,kind,created_at,read_at)
  ON user_notifications TO "sentineledr-api";
GRANT INSERT (org_id,recipient_user_id,finding_id,source_audit_id,kind)
  ON user_notifications TO "sentineledr-api";
GRANT UPDATE (read_at) ON user_notifications TO "sentineledr-api";
GRANT USAGE, SELECT ON SEQUENCE user_notifications_id_seq TO "sentineledr-api";
