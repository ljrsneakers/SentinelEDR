-- M4.246a: Finding 人工处置采用单调版本 CAS，并把状态变更与审计事实原子提交。
ALTER TABLE findings
  ADD COLUMN version BIGINT NOT NULL DEFAULT 1;

ALTER TABLE findings
  ADD CONSTRAINT ck_findings_version_safe CHECK (version BETWEEN 1 AND 9007199254740991);

-- API 只能修改 Finding 的处置状态、版本和更新时间；不得改写检测证据正文。
GRANT UPDATE (status, version, updated_at) ON findings TO "sentineledr-api";

-- 审计只允许追加。API 不获得 audit_logs SELECT/UPDATE/DELETE，避免把本轮扩大为
-- 通用审计查询面或历史修改能力。
GRANT INSERT ON audit_logs TO "sentineledr-api";
GRANT USAGE ON SEQUENCE audit_logs_id_seq TO "sentineledr-api";
