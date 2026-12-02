-- M4.306a: FIM专项证据只开放完整扫描产生的基线计数或文件变更元数据。
-- 不投影监控根paths、文件正文、message、通用entities/detail、trace_key、agent_seq、
-- inotify通知、webshell正文或任何文件操作入口。
CREATE VIEW api_event_fim_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       CASE WHEN a.title='FIM baseline established' THEN 'baseline' ELSE 'change' END AS kind,
       CASE WHEN a.title='FIM baseline established' THEN projected.file_count ELSE '' END AS file_count,
       CASE WHEN a.title='FIM baseline established' THEN '' ELSE projected.operation END AS operation,
       CASE WHEN a.title='FIM baseline established' THEN '' ELSE projected.file_path END AS file_path,
       CASE WHEN a.title='FIM baseline established' THEN '' ELSE projected.file_hash END AS file_hash,
       CASE WHEN a.title='FIM baseline established' THEN '' ELSE projected.previous_hash END AS previous_hash,
       CASE WHEN a.title='FIM baseline established' THEN false ELSE projected.hash_skipped END AS hash_skipped,
       CASE WHEN a.title='FIM baseline established' THEN false ELSE projected.sensitive END AS sensitive,
       CASE WHEN a.title='FIM baseline established' THEN '' ELSE projected.size_bytes END AS size_bytes,
       CASE WHEN a.title='FIM baseline established' THEN '' ELSE projected.file_mode END AS file_mode,
       CASE WHEN a.title='FIM baseline established' THEN '' ELSE projected.uid END AS uid,
       CASE WHEN a.title='FIM baseline established' THEN '' ELSE projected.gid END AS gid,
       CASE WHEN a.title='FIM baseline established' THEN '' ELSE projected.inode END AS inode,
       CASE WHEN a.title='FIM baseline established' THEN '' ELSE projected.mtime_unix END AS mtime_unix,
       (COALESCE(a.fields_ok,false) AND
        ((a.title='FIM baseline established'
          AND a.severity='info' AND a.score=0
          AND jsonb_typeof(e.data->'detail')='object'
          AND jsonb_typeof(e.data->'detail'->'file_count')='number'
          AND CASE WHEN projected.file_count<>'' THEN
                projected.file_count::numeric BETWEEN 0 AND 200000
                AND scale(projected.file_count::numeric)=0 ELSE false END
          AND jsonb_typeof(e.data->'detail'->'paths')='array'
          AND NOT (e.data ? 'entities')
          AND e.trace_key IS NULL)
         OR
         (expected.operation IS NOT NULL
          AND a.title=expected.title AND a.severity=expected.severity AND a.score=expected.score
          AND jsonb_typeof(e.data->'entities')='object'
          AND jsonb_typeof(e.data->'detail')='object'
          AND jsonb_typeof(e.data->'entities'->'file')='string'
          AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
          AND jsonb_typeof(e.data->'entities'->'uid')='string'
          AND e.data->'entities'->>'uid'=projected.uid
          AND jsonb_typeof(e.data->'entities'->'gid')='string'
          AND e.data->'entities'->>'gid'=projected.gid
          AND COALESCE(e.trace_key=projected.file_path,false)
          AND jsonb_typeof(e.data->'detail'->'op')='string'
          AND jsonb_typeof(e.data->'detail'->'hash')='string'
          AND octet_length(e.data->'detail'->>'hash') IN (0,64)
          AND (projected.file_hash='' OR projected.file_hash ~ '^[0-9a-f]{64}$')
          AND ((projected.operation='modified'
                AND jsonb_typeof(e.data->'detail'->'old_hash')='string'
                AND octet_length(e.data->'detail'->>'old_hash') IN (0,64)
                AND (projected.previous_hash='' OR projected.previous_hash ~ '^[0-9a-f]{64}$')
                AND (projected.file_hash='' OR projected.previous_hash='' OR projected.file_hash<>projected.previous_hash))
               OR
               (projected.operation IN ('added','deleted')
                AND NOT (e.data->'detail' ? 'old_hash')))
          AND (NOT (e.data->'detail' ? 'skipped_hash')
               OR (jsonb_typeof(e.data->'detail'->'skipped_hash')='boolean'
                   AND e.data->'detail'->>'skipped_hash'='true'))
          AND (NOT projected.hash_skipped OR projected.file_hash='')
          AND (NOT (e.data->'detail' ? 'sensitive')
               OR (jsonb_typeof(e.data->'detail'->'sensitive')='boolean'
                   AND e.data->'detail'->>'sensitive'='true'))
          AND jsonb_typeof(e.data->'detail'->'size')='number'
          AND CASE WHEN projected.size_bytes<>'' THEN
                projected.size_bytes::numeric BETWEEN 0 AND 9007199254740991
                AND scale(projected.size_bytes::numeric)=0 ELSE false END
          AND jsonb_typeof(e.data->'detail'->'mode')='number'
          AND CASE WHEN projected.file_mode<>'' THEN
                projected.file_mode::numeric BETWEEN 0 AND 4294967295
                AND scale(projected.file_mode::numeric)=0 ELSE false END
          AND jsonb_typeof(e.data->'detail'->'uid')='number'
          AND CASE WHEN projected.uid<>'' THEN
                projected.uid::numeric BETWEEN 0 AND 4294967295
                AND scale(projected.uid::numeric)=0 ELSE false END
          AND jsonb_typeof(e.data->'detail'->'gid')='number'
          AND CASE WHEN projected.gid<>'' THEN
                projected.gid::numeric BETWEEN 0 AND 4294967295
                AND scale(projected.gid::numeric)=0 ELSE false END
          AND jsonb_typeof(e.data->'detail'->'inode')='number'
          AND CASE WHEN projected.inode<>'' THEN
                projected.inode::numeric BETWEEN 0 AND 18446744073709551615
                AND scale(projected.inode::numeric)=0 ELSE false END
          AND jsonb_typeof(e.data->'detail'->'mtime')='number'
          AND CASE WHEN projected.mtime_unix<>'' THEN
                projected.mtime_unix::numeric BETWEEN -9007199254740991 AND 9007199254740991
                AND scale(projected.mtime_unix::numeric)=0 ELSE false END))) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'file_count')='number'
                         AND octet_length(e.data->'detail'->>'file_count') BETWEEN 1 AND 6
                    THEN e.data->'detail'->>'file_count' ELSE '' END AS file_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'op')='string'
                         AND e.data->'detail'->>'op' IN ('added','modified','deleted')
                    THEN e.data->'detail'->>'op' ELSE '' END AS operation,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                         AND jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS file_path,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'hash')='string'
                         AND octet_length(e.data->'detail'->>'hash') IN (0,64)
                    THEN e.data->'detail'->>'hash' ELSE '' END AS file_hash,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'old_hash')='string'
                         AND octet_length(e.data->'detail'->>'old_hash') IN (0,64)
                    THEN e.data->'detail'->>'old_hash' ELSE '' END AS previous_hash,
              CASE WHEN jsonb_typeof(e.data->'detail'->'skipped_hash')='boolean'
                    THEN (e.data->'detail'->>'skipped_hash')::boolean ELSE false END AS hash_skipped,
              CASE WHEN jsonb_typeof(e.data->'detail'->'sensitive')='boolean'
                    THEN (e.data->'detail'->>'sensitive')::boolean ELSE false END AS sensitive,
              CASE WHEN jsonb_typeof(e.data->'detail'->'size')='number'
                         AND octet_length(e.data->'detail'->>'size') BETWEEN 1 AND 16
                    THEN e.data->'detail'->>'size' ELSE '' END AS size_bytes,
              CASE WHEN jsonb_typeof(e.data->'detail'->'mode')='number'
                         AND octet_length(e.data->'detail'->>'mode') BETWEEN 1 AND 10
                    THEN e.data->'detail'->>'mode' ELSE '' END AS file_mode,
              CASE WHEN jsonb_typeof(e.data->'detail'->'uid')='number'
                         AND octet_length(e.data->'detail'->>'uid') BETWEEN 1 AND 10
                    THEN e.data->'detail'->>'uid' ELSE '' END AS uid,
              CASE WHEN jsonb_typeof(e.data->'detail'->'gid')='number'
                         AND octet_length(e.data->'detail'->>'gid') BETWEEN 1 AND 10
                    THEN e.data->'detail'->>'gid' ELSE '' END AS gid,
              CASE WHEN jsonb_typeof(e.data->'detail'->'inode')='number'
                         AND octet_length(e.data->'detail'->>'inode') BETWEEN 1 AND 20
                    THEN e.data->'detail'->>'inode' ELSE '' END AS inode,
              CASE WHEN jsonb_typeof(e.data->'detail'->'mtime')='number'
                         AND octet_length(e.data->'detail'->>'mtime') BETWEEN 1 AND 17
                    THEN e.data->'detail'->>'mtime' ELSE '' END AS mtime_unix
       ) projected
  LEFT JOIN LATERAL (
       VALUES
         ('added',false,'New file created','low',20),
         ('added',true,'New sensitive file created','high',80),
         ('modified',false,'File modified','low',15),
         ('modified',true,'Sensitive file modified','high',70),
         ('deleted',false,'File removed','low',10),
         ('deleted',true,'File removed','low',10)
       ) expected(operation,sensitive,title,severity,score)
    ON expected.operation=projected.operation AND expected.sensitive=projected.sensitive
 WHERE e.type='fim';

REVOKE ALL ON api_event_fim_evidence FROM PUBLIC;
GRANT SELECT ON api_event_fim_evidence TO "sentineledr-api";
