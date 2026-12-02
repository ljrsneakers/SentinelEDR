-- M4.3a 租户增量事件规则：event-v1 是控制台与 Worker 共同认可的唯一运行时 schema。
-- 同租户规则名不区分大小写唯一，既改善操作辨识，也关闭并发重复创建窗口。
CREATE UNIQUE INDEX ux_security_rules_tenant_event_name
    ON security_rules (org_id, lower(name))
 WHERE org_id IS NOT NULL AND conditions->>'schema' = 'event-v1';

-- Worker 按租户读取启用规则；把 schema 判别器放进部分索引，避免扫描历史 DSL 行。
CREATE INDEX ix_security_rules_tenant_event_enabled
    ON security_rules (org_id, category)
 WHERE enabled AND org_id IS NOT NULL AND conditions->>'schema' = 'event-v1';
