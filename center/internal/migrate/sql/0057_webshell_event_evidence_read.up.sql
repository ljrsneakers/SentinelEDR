-- M4.308a: WebShell 专项证据只开放固定分类器元数据，不开放 PHP 正文、
-- message/evidence、通用 entities/detail、trace_key、agent_seq 或文件操作。
CREATE VIEW api_event_webshell_evidence WITH (security_barrier=true) AS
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
                AND projected.detail_field_count=7
                AND jsonb_typeof(e.data->'detail'->'evidence')='string'
                AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024
              WHEN 'obfuscation_only' THEN
                projected.match_count='0' AND projected.obfuscated AND a.score=40
                AND projected.detail_field_count=6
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
