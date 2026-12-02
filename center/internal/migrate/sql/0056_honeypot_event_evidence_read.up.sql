-- M4.307a: 蜜罐专项证据只开放stat元数据基线、可见性计数或固定诱饵触发联合。
-- 不投影配置目录、诱饵正文、message/evidence原文、通用entities/detail、trace_key、agent_seq，
-- 也不提供任何部署、读取、下载、恢复、隔离或删除入口。
CREATE VIEW api_event_honeypot_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       projected.kind,
       CASE WHEN projected.kind='baseline' THEN projected.decoy_count ELSE '' END AS decoy_count,
       CASE WHEN projected.kind='visibility_degraded' THEN projected.unreadable_directory_count ELSE '' END AS unreadable_directory_count,
       CASE WHEN projected.kind='visibility_degraded' THEN projected.carried_forward ELSE '' END AS carried_forward,
       CASE WHEN expected.rule IS NOT NULL THEN projected.rule ELSE '' END AS rule,
       CASE WHEN expected.rule IS NOT NULL THEN projected.attack_type ELSE '' END AS attack_type,
       CASE WHEN expected.rule IS NOT NULL THEN projected.decoy_kind ELSE '' END AS decoy_kind,
       CASE WHEN expected.rule IS NOT NULL THEN projected.file_path ELSE '' END AS file_path,
       CASE WHEN projected.kind='read' THEN projected.old_atime ELSE '' END AS old_atime_unix,
       CASE WHEN projected.kind='read' THEN projected.new_atime ELSE '' END AS new_atime_unix,
       CASE WHEN projected.kind='modified' THEN projected.old_size ELSE '' END AS old_size_bytes,
       CASE WHEN projected.kind IN ('modified','intruder') THEN projected.new_size ELSE '' END AS new_size_bytes,
       CASE WHEN projected.kind='modified' THEN projected.old_mtime ELSE '' END AS old_mtime_unix,
       CASE WHEN projected.kind IN ('modified','intruder') THEN projected.new_mtime ELSE '' END AS new_mtime_unix,
       CASE WHEN projected.kind='modified' THEN projected.old_ctime ELSE '' END AS old_ctime_unix,
       CASE WHEN projected.kind='modified' THEN projected.new_ctime ELSE '' END AS new_ctime_unix,
       CASE WHEN projected.kind='modified' THEN projected.old_mode ELSE '' END AS old_mode,
       CASE WHEN projected.kind='modified' THEN projected.new_mode ELSE '' END AS new_mode,
       CASE WHEN projected.kind='modified' THEN projected.inode_changed ELSE false END AS inode_changed,
       CASE WHEN projected.kind='deleted' THEN projected.last_size ELSE '' END AS last_size_bytes,
       CASE WHEN projected.kind='deleted' THEN projected.last_mtime ELSE '' END AS last_mtime_unix,
       (COALESCE(a.fields_ok,false) AND
        ((projected.kind='baseline'
          AND a.title='Honeypot baseline established' AND a.severity='info' AND a.score=0
          AND jsonb_typeof(e.data->'detail')='object'
          AND (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail'))=2
          AND jsonb_typeof(e.data->'detail'->'decoy_count')='number'
          AND CASE WHEN projected.decoy_count<>'' THEN
                projected.decoy_count::numeric BETWEEN 0 AND 256
                AND scale(projected.decoy_count::numeric)=0 ELSE false END
          AND dirs_check.baseline_dirs_ok
          AND NOT (e.data ? 'entities') AND e.trace_key IS NULL)
         OR
         (projected.kind='visibility_degraded'
          AND a.title='Honeypot directory unreadable' AND a.severity='medium' AND a.score=50
          AND jsonb_typeof(e.data->'detail')='object'
          AND (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail'))=5
          AND projected.rule='hp_root_unreadable'
          AND projected.category='operational'
          AND projected.attack_type='honeypot_tripwire'
          AND dirs_check.unreadable_dirs_ok
          AND CASE WHEN projected.carried_forward<>'' THEN
                projected.carried_forward::numeric BETWEEN 0 AND 256
                AND scale(projected.carried_forward::numeric)=0 ELSE false END
          AND NOT (e.data ? 'entities') AND e.trace_key IS NULL)
         OR
         (expected.rule IS NOT NULL
          AND a.title=expected.title AND a.severity=expected.severity AND a.score=expected.score
          AND projected.kind=expected.kind AND projected.rule=expected.rule
          AND projected.category=expected.category AND projected.attack_type=expected.attack_type
          AND projected.access_kind=expected.access_kind
          AND jsonb_typeof(e.data->'detail')='object'
          AND (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail'))=expected.detail_fields
          AND projected.decoy_kind IN ('credentials','backup','config','db_dump')
          AND jsonb_typeof(e.data->'detail'->'evidence')='string'
          AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 200
          AND jsonb_typeof(e.data->'entities')='object'
          AND (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities'))=1
          AND jsonb_typeof(e.data->'entities'->'file')='string'
          AND projected.file_path<>''
          AND COALESCE(e.trace_key='honeypot:'||projected.file_path,false)
          AND
          CASE projected.kind
          WHEN 'read' THEN
            jsonb_typeof(e.data->'detail'->'old_atime')='number'
            AND jsonb_typeof(e.data->'detail'->'new_atime')='number'
            AND numeric_check.old_atime_ok AND numeric_check.new_atime_ok
            AND projected.new_atime::numeric > projected.old_atime::numeric
          WHEN 'modified' THEN
            jsonb_typeof(e.data->'detail'->'old_size')='number'
            AND jsonb_typeof(e.data->'detail'->'new_size')='number'
            AND jsonb_typeof(e.data->'detail'->'old_mtime')='number'
            AND jsonb_typeof(e.data->'detail'->'new_mtime')='number'
            AND jsonb_typeof(e.data->'detail'->'old_ctime')='number'
            AND jsonb_typeof(e.data->'detail'->'new_ctime')='number'
            AND jsonb_typeof(e.data->'detail'->'old_mode')='number'
            AND jsonb_typeof(e.data->'detail'->'new_mode')='number'
            AND jsonb_typeof(e.data->'detail'->'inode_changed')='boolean'
            AND numeric_check.old_size_ok AND numeric_check.new_size_ok
            AND numeric_check.old_mtime_ok AND numeric_check.new_mtime_ok
            AND numeric_check.old_ctime_ok AND numeric_check.new_ctime_ok
            AND numeric_check.old_mode_ok AND numeric_check.new_mode_ok
            AND (projected.old_size<>projected.new_size OR projected.old_mtime<>projected.new_mtime
                 OR projected.old_ctime<>projected.new_ctime OR projected.old_mode<>projected.new_mode
                 OR projected.inode_changed)
          WHEN 'deleted' THEN
            jsonb_typeof(e.data->'detail'->'last_size')='number'
            AND jsonb_typeof(e.data->'detail'->'last_mtime')='number'
            AND numeric_check.last_size_ok AND numeric_check.last_mtime_ok
          WHEN 'intruder' THEN
            jsonb_typeof(e.data->'detail'->'new_size')='number'
            AND jsonb_typeof(e.data->'detail'->'new_mtime')='number'
            AND numeric_check.new_size_ok AND numeric_check.new_mtime_ok
          ELSE false END))) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE
                WHEN a.title='Honeypot baseline established' THEN 'baseline'
                WHEN a.title='Honeypot directory unreadable' THEN 'visibility_degraded'
                WHEN e.data->'detail'->>'rule'='hp_decoy_read' THEN 'read'
                WHEN e.data->'detail'->>'rule'='hp_decoy_modified' THEN 'modified'
                WHEN e.data->'detail'->>'rule'='hp_decoy_deleted' THEN 'deleted'
                WHEN e.data->'detail'->>'rule'='hp_dir_intruder' THEN 'intruder'
                ELSE '' END AS kind,
              CASE WHEN jsonb_typeof(e.data->'detail'->'decoy_count')='number'
                         AND octet_length(e.data->'detail'->>'decoy_count') BETWEEN 1 AND 3
                    THEN e.data->'detail'->>'decoy_count' ELSE '' END AS decoy_count,
              CASE WHEN jsonb_typeof(e.data->'detail'->'unreadable_dirs')='array'
                    THEN jsonb_array_length(e.data->'detail'->'unreadable_dirs')::text ELSE '' END AS unreadable_directory_count,
              CASE WHEN jsonb_typeof(e.data->'detail'->'carried_forward')='number'
                         AND octet_length(e.data->'detail'->>'carried_forward') BETWEEN 1 AND 3
                    THEN e.data->'detail'->>'carried_forward' ELSE '' END AS carried_forward,
              CASE WHEN jsonb_typeof(e.data->'detail'->'rule')='string'
                         AND octet_length(e.data->'detail'->>'rule') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'rule' ELSE '' END AS rule,
              CASE WHEN jsonb_typeof(e.data->'detail'->'category')='string'
                         AND octet_length(e.data->'detail'->>'category') BETWEEN 1 AND 32
                    THEN e.data->'detail'->>'category' ELSE '' END AS category,
              CASE WHEN jsonb_typeof(e.data->'detail'->'attack_type')='string'
                         AND octet_length(e.data->'detail'->>'attack_type') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'attack_type' ELSE '' END AS attack_type,
              CASE WHEN jsonb_typeof(e.data->'detail'->'decoy_kind')='string'
                         AND octet_length(e.data->'detail'->>'decoy_kind') BETWEEN 1 AND 32
                    THEN e.data->'detail'->>'decoy_kind' ELSE '' END AS decoy_kind,
              CASE WHEN jsonb_typeof(e.data->'detail'->'access_kind')='string'
                         AND octet_length(e.data->'detail'->>'access_kind') BETWEEN 1 AND 16
                    THEN e.data->'detail'->>'access_kind' ELSE '' END AS access_kind,
              CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS file_path,
              CASE WHEN jsonb_typeof(e.data->'detail'->'old_atime')='number' THEN e.data->'detail'->>'old_atime' ELSE '' END AS old_atime,
              CASE WHEN jsonb_typeof(e.data->'detail'->'new_atime')='number' THEN e.data->'detail'->>'new_atime' ELSE '' END AS new_atime,
              CASE WHEN jsonb_typeof(e.data->'detail'->'old_size')='number' THEN e.data->'detail'->>'old_size' ELSE '' END AS old_size,
              CASE WHEN jsonb_typeof(e.data->'detail'->'new_size')='number' THEN e.data->'detail'->>'new_size' ELSE '' END AS new_size,
              CASE WHEN jsonb_typeof(e.data->'detail'->'old_mtime')='number' THEN e.data->'detail'->>'old_mtime' ELSE '' END AS old_mtime,
              CASE WHEN jsonb_typeof(e.data->'detail'->'new_mtime')='number' THEN e.data->'detail'->>'new_mtime' ELSE '' END AS new_mtime,
              CASE WHEN jsonb_typeof(e.data->'detail'->'old_ctime')='number' THEN e.data->'detail'->>'old_ctime' ELSE '' END AS old_ctime,
              CASE WHEN jsonb_typeof(e.data->'detail'->'new_ctime')='number' THEN e.data->'detail'->>'new_ctime' ELSE '' END AS new_ctime,
              CASE WHEN jsonb_typeof(e.data->'detail'->'old_mode')='number' THEN e.data->'detail'->>'old_mode' ELSE '' END AS old_mode,
              CASE WHEN jsonb_typeof(e.data->'detail'->'new_mode')='number' THEN e.data->'detail'->>'new_mode' ELSE '' END AS new_mode,
              CASE WHEN jsonb_typeof(e.data->'detail'->'inode_changed')='boolean'
                    THEN (e.data->'detail'->>'inode_changed')::boolean ELSE false END AS inode_changed,
              CASE WHEN jsonb_typeof(e.data->'detail'->'last_size')='number' THEN e.data->'detail'->>'last_size' ELSE '' END AS last_size,
              CASE WHEN jsonb_typeof(e.data->'detail'->'last_mtime')='number' THEN e.data->'detail'->>'last_mtime' ELSE '' END AS last_mtime
       ) projected
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'dirs')='array'
                         AND jsonb_array_length(e.data->'detail'->'dirs') BETWEEN 1 AND 4096
                    THEN NOT EXISTS (
                      SELECT 1 FROM jsonb_array_elements(e.data->'detail'->'dirs') value
                       WHERE jsonb_typeof(value)<>'string' OR octet_length(value#>>'{}') NOT BETWEEN 1 AND 4096)
                    ELSE false END AS baseline_dirs_ok,
              CASE WHEN jsonb_typeof(e.data->'detail'->'unreadable_dirs')='array'
                         AND jsonb_array_length(e.data->'detail'->'unreadable_dirs') BETWEEN 1 AND 4096
                    THEN NOT EXISTS (
                      SELECT 1 FROM jsonb_array_elements(e.data->'detail'->'unreadable_dirs') value
                       WHERE jsonb_typeof(value)<>'string' OR octet_length(value#>>'{}') NOT BETWEEN 1 AND 4096)
                    ELSE false END AS unreadable_dirs_ok
       ) dirs_check
 CROSS JOIN LATERAL (
       SELECT CASE WHEN projected.old_atime ~ '^-?[0-9]{1,16}$' THEN
                      projected.old_atime::numeric BETWEEN -9007199254740991 AND 9007199254740991
                      AND scale(projected.old_atime::numeric)=0 ELSE false END AS old_atime_ok,
              CASE WHEN projected.new_atime ~ '^-?[0-9]{1,16}$' THEN
                      projected.new_atime::numeric BETWEEN -9007199254740991 AND 9007199254740991
                      AND scale(projected.new_atime::numeric)=0 ELSE false END AS new_atime_ok,
              CASE WHEN projected.old_size ~ '^[0-9]{1,16}$' THEN
                      projected.old_size::numeric BETWEEN 0 AND 9007199254740991
                      AND scale(projected.old_size::numeric)=0 ELSE false END AS old_size_ok,
              CASE WHEN projected.new_size ~ '^[0-9]{1,16}$' THEN
                      projected.new_size::numeric BETWEEN 0 AND 9007199254740991
                      AND scale(projected.new_size::numeric)=0 ELSE false END AS new_size_ok,
              CASE WHEN projected.old_mtime ~ '^-?[0-9]{1,16}$' THEN
                      projected.old_mtime::numeric BETWEEN -9007199254740991 AND 9007199254740991
                      AND scale(projected.old_mtime::numeric)=0 ELSE false END AS old_mtime_ok,
              CASE WHEN projected.new_mtime ~ '^-?[0-9]{1,16}$' THEN
                      projected.new_mtime::numeric BETWEEN -9007199254740991 AND 9007199254740991
                      AND scale(projected.new_mtime::numeric)=0 ELSE false END AS new_mtime_ok,
              CASE WHEN projected.old_ctime ~ '^-?[0-9]{1,16}$' THEN
                      projected.old_ctime::numeric BETWEEN -9007199254740991 AND 9007199254740991
                      AND scale(projected.old_ctime::numeric)=0 ELSE false END AS old_ctime_ok,
              CASE WHEN projected.new_ctime ~ '^-?[0-9]{1,16}$' THEN
                      projected.new_ctime::numeric BETWEEN -9007199254740991 AND 9007199254740991
                      AND scale(projected.new_ctime::numeric)=0 ELSE false END AS new_ctime_ok,
              CASE WHEN projected.old_mode ~ '^[0-9]{1,10}$' THEN
                      projected.old_mode::numeric BETWEEN 0 AND 4294967295
                      AND scale(projected.old_mode::numeric)=0 ELSE false END AS old_mode_ok,
              CASE WHEN projected.new_mode ~ '^[0-9]{1,10}$' THEN
                      projected.new_mode::numeric BETWEEN 0 AND 4294967295
                      AND scale(projected.new_mode::numeric)=0 ELSE false END AS new_mode_ok,
              CASE WHEN projected.last_size ~ '^[0-9]{1,16}$' THEN
                      projected.last_size::numeric BETWEEN 0 AND 9007199254740991
                      AND scale(projected.last_size::numeric)=0 ELSE false END AS last_size_ok,
              CASE WHEN projected.last_mtime ~ '^-?[0-9]{1,16}$' THEN
                      projected.last_mtime::numeric BETWEEN -9007199254740991 AND 9007199254740991
                      AND scale(projected.last_mtime::numeric)=0 ELSE false END AS last_mtime_ok
       ) numeric_check
  LEFT JOIN LATERAL (
       VALUES
         ('read','hp_decoy_read','read','honeypot_read','read','Honeypot decoy read','high',78,8),
         ('modified','hp_decoy_modified','write','honeypot_write','write','Honeypot decoy modified','critical',94,15),
         ('deleted','hp_decoy_deleted','delete','honeypot_delete','delete','Honeypot decoy deleted','critical',94,8),
         ('intruder','hp_dir_intruder','new','honeypot_new','new','Unexpected file in honeypot directory','high',78,8)
       ) expected(kind,rule,category,attack_type,access_kind,title,severity,score,detail_fields)
    ON expected.rule=projected.rule
 WHERE e.type='honeypot';

REVOKE ALL ON api_event_honeypot_evidence FROM PUBLIC;
GRANT SELECT ON api_event_honeypot_evidence TO "sentineledr-api";
