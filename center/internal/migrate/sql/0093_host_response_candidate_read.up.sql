-- M4.376a: read-only eligibility projection for future host response jobs.
-- It exposes no absolute file path, argv, shell, signal, free text or secret.
-- Historical/partial events without a complete response_identity_v1 produce no row.
CREATE VIEW api_host_response_candidates WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.server_id,
       ag.id AS agent_id,
       e.created_at,
       'process'::text AS target_kind,
       ''::text AS root_id,
       ''::text AS relative_path,
       ''::text AS file_device,
       ''::text AS file_inode,
       ''::text AS file_nlink,
       ''::text AS file_size,
       ''::text AS file_sha256,
       identity.boot_id,
       process.pid,
       identity.start_ticks,
       identity.exe_device,
       identity.exe_inode,
       identity.uid
  FROM events e
  JOIN api_event_process_evidence process
    ON process.event_id=e.id AND process.created_at=e.created_at AND process.org_id=e.org_id
  JOIN servers srv
    ON srv.id=e.server_id AND srv.org_id=e.org_id AND srv.deleted_at IS NULL
  JOIN agents ag
    ON ag.server_id=e.server_id AND ag.org_id=e.org_id
   AND ag.revoked_at IS NULL AND ag.status IN ('online','offline','degraded')
 CROSS JOIN LATERAL (
       SELECT e.data->'detail'->'response_identity_v1'->>'boot_id' AS boot_id,
              e.data->'detail'->'response_identity_v1'->>'start_ticks' AS start_ticks,
              e.data->'detail'->'response_identity_v1'->>'exe_device' AS exe_device,
              e.data->'detail'->'response_identity_v1'->>'exe_inode' AS exe_inode,
              e.data->'detail'->'response_identity_v1'->>'uid' AS uid,
              e.data->'detail'->'response_identity_v1' AS raw
       ) identity
 WHERE e.type='process'
   AND process.fields_ok
   AND jsonb_typeof(identity.raw)='object'
   AND (SELECT COUNT(*) FROM jsonb_object_keys(identity.raw))=5
   AND jsonb_typeof(identity.raw->'boot_id')='string'
   AND identity.boot_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
   AND jsonb_typeof(identity.raw->'start_ticks')='string'
   AND CASE WHEN identity.start_ticks ~ '^[1-9][0-9]{0,19}$'
            THEN identity.start_ticks::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'exe_device')='string'
   AND CASE WHEN identity.exe_device ~ '^[1-9][0-9]{0,19}$'
            THEN identity.exe_device::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'exe_inode')='string'
   AND CASE WHEN identity.exe_inode ~ '^[1-9][0-9]{0,19}$'
            THEN identity.exe_inode::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'uid')='string'
   AND CASE WHEN identity.uid ~ '^(0|[1-9][0-9]{0,9})$'
            THEN identity.uid::numeric BETWEEN 0 AND 4294967295 ELSE false END
   AND identity.uid=process.uid
   AND CASE WHEN process.pid ~ '^[1-9][0-9]{0,9}$'
            THEN process.pid::numeric BETWEEN 2 AND 2147483647 ELSE false END

UNION ALL

SELECT e.id AS event_id,
       e.org_id,
       e.server_id,
       ag.id AS agent_id,
       e.created_at,
       'file'::text AS target_kind,
       identity.root_id,
       identity.relative_path,
       identity.device AS file_device,
       identity.inode AS file_inode,
       identity.nlink AS file_nlink,
       identity.size AS file_size,
       identity.sha256 AS file_sha256,
       ''::text AS boot_id,
       ''::text AS pid,
       ''::text AS start_ticks,
       ''::text AS exe_device,
       ''::text AS exe_inode,
       ''::text AS uid
  FROM events e
  JOIN api_event_fim_evidence fim
    ON fim.event_id=e.id AND fim.created_at=e.created_at AND fim.org_id=e.org_id
  JOIN servers srv
    ON srv.id=e.server_id AND srv.org_id=e.org_id AND srv.deleted_at IS NULL
  JOIN agents ag
    ON ag.server_id=e.server_id AND ag.org_id=e.org_id
   AND ag.revoked_at IS NULL AND ag.status IN ('online','offline','degraded')
 CROSS JOIN LATERAL (
       SELECT e.data->'detail'->'response_identity_v1'->>'root_id' AS root_id,
              e.data->'detail'->'response_identity_v1'->>'relative_path' AS relative_path,
              e.data->'detail'->'response_identity_v1'->>'device' AS device,
              e.data->'detail'->'response_identity_v1'->>'inode' AS inode,
              e.data->'detail'->'response_identity_v1'->>'nlink' AS nlink,
              e.data->'detail'->'response_identity_v1'->>'size' AS size,
              e.data->'detail'->'response_identity_v1'->>'sha256' AS sha256,
              e.data->'detail'->'response_identity_v1' AS raw
       ) identity
 WHERE e.type='fim'
   AND fim.fields_ok AND fim.kind='change' AND fim.operation IN ('added','modified')
   AND NOT fim.hash_skipped AND fim.file_hash<>''
   AND jsonb_typeof(identity.raw)='object'
   AND (SELECT COUNT(*) FROM jsonb_object_keys(identity.raw))=7
   AND jsonb_typeof(identity.raw->'root_id')='string'
   AND identity.root_id ~ '^fim-[0-9a-f]{32}$'
   AND jsonb_typeof(identity.raw->'relative_path')='string'
   AND octet_length(identity.relative_path) BETWEEN 1 AND 4096
   AND left(identity.relative_path,1)<>'/' AND right(identity.relative_path,1)<>'/'
   AND strpos(identity.relative_path,'//')=0
   AND strpos(identity.relative_path,chr(92))=0
   AND identity.relative_path !~ '[[:cntrl:]]'
   AND identity.relative_path !~ '(^|/)\.\.?(/|$)'
   AND jsonb_typeof(identity.raw->'device')='string'
   AND CASE WHEN identity.device ~ '^[1-9][0-9]{0,19}$'
            THEN identity.device::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'inode')='string'
   AND CASE WHEN identity.inode ~ '^[1-9][0-9]{0,19}$'
            THEN identity.inode::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'nlink')='string' AND identity.nlink='1'
   AND jsonb_typeof(identity.raw->'size')='string'
   AND CASE WHEN identity.size ~ '^(0|[1-9][0-9]{0,8})$'
            THEN identity.size::numeric BETWEEN 0 AND 134217728 ELSE false END
   AND jsonb_typeof(identity.raw->'sha256')='string'
   AND identity.sha256 ~ '^[0-9a-f]{64}$'
   AND identity.sha256=fim.file_hash
   AND identity.inode=fim.inode
   AND identity.size=fim.size_bytes;

REVOKE ALL ON api_host_response_candidates FROM PUBLIC;
GRANT SELECT ON api_host_response_candidates TO "sentineledr-api";
