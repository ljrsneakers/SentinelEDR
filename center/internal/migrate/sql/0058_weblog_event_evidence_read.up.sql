-- M4.309a: WebLog 专项读面不投影 request target/query、referer、user-agent、
-- message、通用 entities/detail、trace_key、agent_seq 或任何响应动作。
CREATE VIEW api_event_weblog_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       projected.attack_type,
       projected.matched_json,
       projected.source_ip,
       projected.http_method,
       projected.http_status,
       projected.response_bytes,
       projected.log_time,
       (COALESCE(a.fields_ok,false)
        AND expected.attack_type IS NOT NULL
        AND a.title='Web attack: '||expected.attack_type
        AND a.severity=expected.severity AND a.score=expected.score
        AND projected.attack_type=expected.attack_type
        AND jsonb_typeof(e.data->'entities')='object'
        AND projected.entity_field_count=5
        AND jsonb_typeof(e.data->'entities'->'ip')='string'
        AND jsonb_typeof(e.data->'entities'->'url')='string'
        AND octet_length(e.data->'entities'->>'url') BETWEEN 1 AND 8192
        AND jsonb_typeof(e.data->'entities'->'method')='string'
        AND jsonb_typeof(e.data->'entities'->'status')='string'
        AND jsonb_typeof(e.data->'entities'->'user_agent')='string'
        AND octet_length(e.data->'entities'->>'user_agent') <= 8192
        AND COALESCE(e.trace_key=projected.source_ip,false)
        AND jsonb_typeof(e.data->'detail')='object'
        AND octet_length((e.data->'detail')::text) BETWEEN 2 AND 32768
        AND projected.detail_field_count IN (6,7)
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'matched')='array'
        AND projected.matched_count BETWEEN 1 AND 6
        AND matched_check.matched_ok
        AND jsonb_typeof(e.data->'detail'->'query')='string'
        AND octet_length(e.data->'detail'->>'query') <= 8192
        AND jsonb_typeof(e.data->'detail'->'referer')='string'
        AND octet_length(e.data->'detail'->>'referer') <= 8192
        AND jsonb_typeof(e.data->'detail'->'bytes')='number'
        AND jsonb_typeof(e.data->'detail'->'proto')='string'
        AND octet_length(e.data->'detail'->>'proto') <= 64
        AND projected.http_method ~ '^[A-Za-z]{1,16}$'
        AND projected.http_status ~ '^[0-9]{1,3}$'
        AND projected.http_status=e.data->'entities'->>'status'
        AND CASE WHEN projected.response_bytes ~ '^(0|[1-9][0-9]{0,15})$' THEN
              projected.response_bytes::numeric BETWEEN 0 AND 9007199254740991
              AND scale(projected.response_bytes::numeric)=0 ELSE false END
        AND ((projected.log_time=''
              AND projected.detail_field_count=6
              AND NOT (e.data->'detail' ? 'log_time'))
          OR (projected.log_time ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
              AND projected.detail_field_count=7))) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'attack_type')='string'
                         AND octet_length(e.data->'detail'->>'attack_type') BETWEEN 1 AND 16
                    THEN e.data->'detail'->>'attack_type' ELSE '' END AS attack_type,
              CASE WHEN jsonb_typeof(e.data->'detail'->'matched')='array'
                    THEN (e.data->'detail'->'matched')::text ELSE '[]' END AS matched_json,
              CASE WHEN jsonb_typeof(e.data->'detail'->'matched')='array'
                    THEN jsonb_array_length(e.data->'detail'->'matched') ELSE -1 END AS matched_count,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count,
              CASE WHEN jsonb_typeof(e.data->'entities'->'ip')='string'
                         AND octet_length(e.data->'entities'->>'ip') BETWEEN 2 AND 45
                    THEN e.data->'entities'->>'ip' ELSE '' END AS source_ip,
              CASE WHEN jsonb_typeof(e.data->'entities'->'method')='string'
                    THEN e.data->'entities'->>'method' ELSE '' END AS http_method,
              CASE WHEN jsonb_typeof(e.data->'entities'->'status')='string'
                    THEN e.data->'entities'->>'status' ELSE '' END AS http_status,
              CASE WHEN jsonb_typeof(e.data->'detail'->'bytes')='number'
                    THEN e.data->'detail'->>'bytes' ELSE '' END AS response_bytes,
              CASE WHEN jsonb_typeof(e.data->'detail'->'log_time')='string'
                         AND octet_length(e.data->'detail'->>'log_time')=20
                    THEN e.data->'detail'->>'log_time' ELSE '' END AS log_time
       ) projected
 LEFT JOIN LATERAL (VALUES
       ('rce','critical',95),('lfi','high',85),('sqli','high',88),
       ('upload','high',80),('xss','medium',60),('scan','low',35)
       ) expected(attack_type,severity,score) ON expected.attack_type=projected.attack_type
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'matched')='array' THEN
                NOT EXISTS (
                  SELECT 1 FROM jsonb_array_elements(e.data->'detail'->'matched') value
                   WHERE jsonb_typeof(value)<>'string'
                      OR value#>>'{}' NOT IN ('rce','lfi','sqli','upload','xss','scan'))
                AND (SELECT COUNT(DISTINCT value#>>'{}')
                       FROM jsonb_array_elements(e.data->'detail'->'matched') value)
                    = jsonb_array_length(e.data->'detail'->'matched')
                AND e.data->'detail'->'matched'->>0=projected.attack_type
                AND NOT EXISTS (
                  SELECT 1
                    FROM jsonb_array_elements(e.data->'detail'->'matched') WITH ORDINALITY lhs(value,lpos)
                    JOIN jsonb_array_elements(e.data->'detail'->'matched') WITH ORDINALITY rhs(value,rpos)
                      ON lhs.lpos<rhs.rpos
                   WHERE array_position(ARRAY['rce','lfi','sqli','upload','xss','scan'],lhs.value#>>'{}') >=
                         array_position(ARRAY['rce','lfi','sqli','upload','xss','scan'],rhs.value#>>'{}'))
              ELSE false END AS matched_ok
       ) matched_check
 WHERE e.type='weblog';

REVOKE ALL ON api_event_weblog_evidence FROM PUBLIC;
GRANT SELECT ON api_event_weblog_evidence TO "sentineledr-api";
