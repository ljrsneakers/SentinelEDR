-- M4.302a: 管理面只读取原始事件的身份、类型、时间与资产血缘。安全屏障视图
-- 不投影 data、trace_key、agent_seq；API capability 仍无 events 基础表 SELECT。
CREATE INDEX IF NOT EXISTS ix_events_org_created_id
    ON events(org_id,created_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS ix_events_org_site_created_id
    ON events(org_id,site_id,created_at DESC,id DESC)
    WHERE site_id IS NOT NULL;

CREATE VIEW api_event_assets WITH (security_barrier=true) AS
SELECT e.id,
       e.org_id,
       e.server_id,
       CASE WHEN srv.org_id=e.org_id
                  AND octet_length(srv.hostname) BETWEEN 1 AND 255
            THEN srv.hostname ELSE '' END AS hostname,
       e.site_id,
       CASE WHEN e.site_id IS NULL THEN ''
            WHEN st.id IS NOT NULL AND st.org_id=e.org_id AND st.server_id=e.server_id
                 AND octet_length(st.domain) BETWEEN 1 AND 4096
            THEN st.domain ELSE '' END AS site_domain,
       e.type,
	   projected.severity,
	   projected.score,
	   projected.title,
       e.created_at,
       (srv.org_id=e.org_id
        AND octet_length(srv.hostname) BETWEEN 1 AND 255
		AND projected.severity<>''
		AND projected.score BETWEEN 0 AND 100
		AND projected.title<>''
		AND (e.site_id IS NULL OR
             (st.id IS NOT NULL AND st.org_id=e.org_id AND st.server_id=e.server_id
              AND octet_length(st.domain) BETWEEN 1 AND 4096))) AS fields_ok
  FROM events e
  LEFT JOIN servers srv ON srv.id=e.server_id
  LEFT JOIN sites st ON st.id=e.site_id
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data)='object'
						 AND jsonb_typeof(e.data->'severity')='string'
						 AND e.data->>'severity' IN ('info','low','medium','high','critical')
					THEN e.data->>'severity' ELSE '' END AS severity,
			  CASE WHEN jsonb_typeof(e.data)='object'
						 AND jsonb_typeof(e.data->'score')='number'
					THEN CASE WHEN (e.data->>'score')::numeric BETWEEN 0 AND 100
								   AND scale((e.data->>'score')::numeric)=0
							  THEN (e.data->>'score')::integer ELSE -1 END
					ELSE -1 END AS score,
			  CASE WHEN jsonb_typeof(e.data)='object'
						 AND jsonb_typeof(e.data->'title')='string'
						 AND octet_length(e.data->>'title') BETWEEN 1 AND 4096
					THEN e.data->>'title' ELSE '' END AS title
       ) projected;

REVOKE ALL ON api_event_assets FROM PUBLIC;
GRANT SELECT ON api_event_assets TO "sentineledr-api";
