-- M4.301a: Sites 管理面只读取冻结字段。labels 仍属于 Worker 清册内部元数据，
-- API 不获得表级 SELECT，也不获得任何站点写权限。
CREATE INDEX IF NOT EXISTS ix_sites_org_created_id
    ON sites(org_id,created_at DESC,id DESC)
    WHERE deleted_at IS NULL;

GRANT SELECT (id,server_id,org_id,domain,doc_root,"system_user",cms,php_version,created_at,deleted_at)
    ON sites TO "sentineledr-api";
