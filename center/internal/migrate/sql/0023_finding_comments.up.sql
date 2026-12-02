-- M4.249a: Finding 协作评论是独立的 append-only 证据，不借用通用 audit_logs
-- detail。request_id 由客户端生成并按组织唯一，使响应丢失重试可返回原记录而不
-- 重复追加；API 只获得 SELECT/INSERT 与 identity sequence，永远没有改删权限。
CREATE TABLE IF NOT EXISTS finding_comments (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  request_id  UUID NOT NULL,
  org_id      UUID NOT NULL REFERENCES organizations(id),
  finding_id  UUID NOT NULL REFERENCES findings(id),
  user_id     UUID NOT NULL REFERENCES users(id),
  body        TEXT NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 4096),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, request_id)
);

CREATE INDEX IF NOT EXISTS ix_finding_comments_timeline
ON finding_comments(org_id,finding_id,id DESC);

GRANT SELECT, INSERT ON finding_comments TO "sentineledr-api";
GRANT USAGE, SELECT ON SEQUENCE finding_comments_id_seq TO "sentineledr-api";
