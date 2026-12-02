-- M4.308a: WebShell 专项证据只开放固定分类器元数据，不开放 PHP 正文、
-- message/evidence、通用 entities/detail、trace_key、agent_seq 或文件操作。
CREATE OR REPLACE VIEW api_event_webshell_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       projected.kind,
       projected.attack_type,
       projected.file_path,
       projected.rule_ids_json,
       projected.obfuscated,
       projected.layers AS decoded_layers,
       projected.scanned_bytes,
       projected.match_count,
       (COALESCE(a.fields_ok,false)
        AND projected.kind IN ('signature','obfuscation_only')
        AND projected.attack_type='php_webshell'
        AND ((a.score BETWEEN 40 AND 69 AND a.title='Suspicious PHP content' AND a.severity='medium')
          OR (a.score BETWEEN 70 AND 89 AND a.title='PHP webshell detected' AND a.severity='high')
          OR (a.score BETWEEN 90 AND 100 AND a.title='PHP webshell detected' AND a.severity='critical'))
        AND jsonb_typeof(e.data->'detail')='object'
        AND octet_length((e.data->'detail')::text) BETWEEN 2 AND 16384
        AND projected.file_path<>''
        AND jsonb_typeof(e.data->'entities')='object'
        AND projected.entity_field_count=1
        AND jsonb_typeof(e.data->'entities'->'file')='string'
        AND COALESCE(e.trace_key=projected.file_path,false)
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'rules')='array'
        AND projected.rule_count BETWEEN 0 AND 20
        AND rules_check.rules_ok
        AND jsonb_typeof(e.data->'detail'->'obfuscated')='boolean'
        AND jsonb_typeof(e.data->'detail'->'layers')='number'
        AND jsonb_typeof(e.data->'detail'->'scanned_bytes')='number'
        AND jsonb_typeof(e.data->'detail'->'match_count')='number'
        AND CASE WHEN projected.layers ~ '^[0-9]$' THEN
              projected.layers::numeric BETWEEN 0 AND 3
              AND scale(projected.layers::numeric)=0 ELSE false END
        AND CASE WHEN projected.scanned_bytes ~ '^[0-9]{1,16}$' THEN
              projected.scanned_bytes::numeric BETWEEN 1 AND 9007199254740991
              AND scale(projected.scanned_bytes::numeric)=0 ELSE false END
        AND CASE WHEN projected.match_count ~ '^(0|[1-9][0-9]?)$' THEN
              projected.match_count::numeric=projected.rule_count
              AND scale(projected.match_count::numeric)=0 ELSE false END
        AND CASE projected.kind
              WHEN 'signature' THEN
                projected.rule_count BETWEEN 1 AND 20
                AND projected.detail_field_count=CASE WHEN projected.has_response_identity THEN 8 ELSE 7 END
                AND jsonb_typeof(e.data->'detail'->'evidence')='string'
                AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024
              WHEN 'obfuscation_only' THEN
                projected.match_count='0' AND projected.obfuscated AND a.score=40
                AND projected.detail_field_count=CASE WHEN projected.has_response_identity THEN 7 ELSE 6 END
                AND NOT (e.data->'detail' ? 'evidence')
              ELSE false
            END) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'rules')='array' THEN
                       CASE WHEN jsonb_array_length(e.data->'detail'->'rules')>0
                            THEN 'signature' ELSE 'obfuscation_only' END
                    ELSE '' END AS kind,
              CASE WHEN jsonb_typeof(e.data->'detail'->'attack_type')='string'
                         AND octet_length(e.data->'detail'->>'attack_type') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'attack_type' ELSE '' END AS attack_type,
              CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS file_path,
              CASE WHEN jsonb_typeof(e.data->'detail'->'rules')='array'
                    THEN (e.data->'detail'->'rules')::text ELSE '[]' END AS rule_ids_json,
              CASE WHEN jsonb_typeof(e.data->'detail'->'rules')='array'
                    THEN jsonb_array_length(e.data->'detail'->'rules') ELSE -1 END AS rule_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail'->'response_identity_v1')='object'
                    THEN true ELSE false END AS has_response_identity,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail'->'obfuscated')='boolean'
                    THEN (e.data->'detail'->>'obfuscated')::boolean ELSE false END AS obfuscated,
              CASE WHEN jsonb_typeof(e.data->'detail'->'layers')='number'
                    THEN e.data->'detail'->>'layers' ELSE '' END AS layers,
              CASE WHEN jsonb_typeof(e.data->'detail'->'scanned_bytes')='number'
                    THEN e.data->'detail'->>'scanned_bytes' ELSE '' END AS scanned_bytes,
              CASE WHEN jsonb_typeof(e.data->'detail'->'match_count')='number'
                    THEN e.data->'detail'->>'match_count' ELSE '' END AS match_count
       ) projected
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'rules')='array' THEN
                NOT EXISTS (
                  SELECT 1 FROM jsonb_array_elements(e.data->'detail'->'rules') value
                   WHERE jsonb_typeof(value)<>'string'
                      OR value#>>'{}' NOT IN (
                        'eval_user_input','cmd_exec_user_input','china_chopper',
                        'dynamic_call_user_input','include_user_input','encoded_payload_exec',
                        'preg_replace_eval','known_shell_marker','packed_payload','eval_call',
                        'cmd_exec_call','backtick_exec','create_function','drop_php_file',
                        'char_obfuscated_call','varvar_call','variable_injection','raw_input_read',
                        'permissive_chmod','silenced_errors'))
                AND (SELECT COUNT(DISTINCT value#>>'{}')
                       FROM jsonb_array_elements(e.data->'detail'->'rules') value)
                    = jsonb_array_length(e.data->'detail'->'rules')
              ELSE false END AS rules_ok
       ) rules_check
 WHERE e.type='webshell';

REVOKE ALL ON api_event_webshell_evidence FROM PUBLIC;
GRANT SELECT ON api_event_webshell_evidence TO "sentineledr-api";


-- Keep the M4.376 core projection immutable, then layer exact WebShell candidates
-- without granting the API either the raw event body or the intermediate view.
ALTER VIEW api_host_response_candidates RENAME TO api_host_response_candidates_core;
REVOKE ALL ON api_host_response_candidates_core FROM PUBLIC;
REVOKE ALL ON api_host_response_candidates_core FROM "sentineledr-api";

CREATE VIEW api_host_response_candidates WITH (security_barrier=true) AS
SELECT event_id,org_id,server_id,agent_id,created_at,target_kind,
       root_id,relative_path,file_device,file_inode,file_nlink,file_size,file_sha256,
       boot_id,pid,start_ticks,exe_device,exe_inode,uid
  FROM api_host_response_candidates_core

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
  JOIN api_event_webshell_evidence webshell
    ON webshell.event_id=e.id AND webshell.created_at=e.created_at AND webshell.org_id=e.org_id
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
 WHERE e.type='webshell'
   AND webshell.fields_ok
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
   AND left(webshell.file_path,1)='/'
   AND octet_length(webshell.file_path)>octet_length(identity.relative_path)+1
   AND right(webshell.file_path,octet_length(identity.relative_path)+1)='/'||identity.relative_path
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
   AND identity.sha256 ~ '^[0-9a-f]{64}$';

REVOKE ALL ON api_host_response_candidates FROM PUBLIC;
GRANT SELECT ON api_host_response_candidates TO "sentineledr-api";
