-- M4.303a: SSH 专项证据只开放当前 collector 已持久化的严格白名单联合。
-- 不投影 message、通用 entities/detail、trace_key、agent_seq、username 或原始日志。
CREATE VIEW api_event_ssh_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       projected.kind,
       projected.source_ip,
       projected.auth_method,
       projected.source_port,
       projected.fail_count,
       projected.window_seconds,
       projected.invalid_user,
       projected.recommendation,
       (COALESCE(a.fields_ok,false)
        AND COALESCE(e.trace_key=projected.source_ip,false)
        AND ((projected.kind='accepted_login'
              AND projected.source_ip<>''
              AND projected.auth_method IN ('password','publickey')
              AND projected.source_port<>'')
             OR
             (projected.kind='brute_force'
              AND projected.source_ip<>''
              AND projected.fail_count<>''
              AND projected.window_seconds<>''
              AND projected.invalid_user IN ('true','false')
              AND projected.recommendation='block_ip'))) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE
                WHEN a.title='SSH login accepted' AND a.severity='info' AND a.score=10
                  THEN 'accepted_login'
                WHEN a.title='SSH brute-force detected' AND a.severity='high' AND a.score=85
                  THEN 'brute_force'
                ELSE ''
              END AS kind,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                         AND jsonb_typeof(e.data->'entities'->'ip')='string'
                         AND octet_length(e.data->'entities'->>'ip') BETWEEN 1 AND 45
                     THEN e.data->'entities'->>'ip' ELSE '' END AS source_ip,
              CASE WHEN a.title='SSH login accepted'
                         AND jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'method')='string'
                         AND octet_length(e.data->'detail'->>'method') BETWEEN 1 AND 16
                     THEN e.data->'detail'->>'method' ELSE '' END AS auth_method,
              CASE WHEN a.title='SSH login accepted'
                         AND jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'port')='number'
                         AND octet_length(e.data->'detail'->>'port') BETWEEN 1 AND 5
                     THEN e.data->'detail'->>'port' ELSE '' END AS source_port,
              CASE WHEN a.title='SSH brute-force detected'
                         AND jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'fail_count')='number'
                         AND octet_length(e.data->'detail'->>'fail_count') BETWEEN 1 AND 4
                     THEN e.data->'detail'->>'fail_count' ELSE '' END AS fail_count,
              CASE WHEN a.title='SSH brute-force detected'
                         AND jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'window_seconds')='number'
                         AND octet_length(e.data->'detail'->>'window_seconds') BETWEEN 1 AND 10
                     THEN e.data->'detail'->>'window_seconds' ELSE '' END AS window_seconds,
              CASE WHEN a.title='SSH brute-force detected'
                         AND jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'invalid_user')='boolean'
                     THEN e.data->'detail'->>'invalid_user' ELSE '' END AS invalid_user,
              CASE WHEN a.title='SSH brute-force detected'
                         AND jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'recommend')='string'
                         AND octet_length(e.data->'detail'->>'recommend') BETWEEN 1 AND 16
                     THEN e.data->'detail'->>'recommend' ELSE '' END AS recommendation
       ) projected
 WHERE e.type='ssh';

REVOKE ALL ON api_event_ssh_evidence FROM PUBLIC;
GRANT SELECT ON api_event_ssh_evidence TO "sentineledr-api";
