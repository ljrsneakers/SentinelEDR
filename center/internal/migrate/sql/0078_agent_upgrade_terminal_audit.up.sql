-- M4.328a: Agent upgrade ACKs are accepted only through one ingest-owned,
-- atomic state+audit boundary. The ingest capability loses direct UPDATE and
-- never receives generic audit INSERT authority.
CREATE OR REPLACE FUNCTION public.sentineledr_ack_agent_upgrade(
  p_agent_id UUID,
  p_job_id UUID,
  p_current_version TEXT,
  p_status TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.agent_upgrade_jobs%ROWTYPE;
BEGIN
  IF NOT (
    session_user='sentineledr-ingest'
    OR pg_has_role(session_user,'sentineledr-ingest','MEMBER')
  ) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='upgrade acknowledgement unauthorized';
  END IF;
  IF p_agent_id IS NULL OR p_job_id IS NULL
     OR p_status NOT IN ('staged','succeeded','failed','rolled_back')
     OR p_current_version IS NULL
     OR octet_length(p_current_version) NOT BETWEEN 1 AND 128
     OR p_current_version ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid upgrade acknowledgement';
  END IF;

  SELECT j.* INTO v_job
    FROM public.agent_upgrade_jobs j
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
   WHERE j.id=p_job_id AND j.agent_id=p_agent_id
   FOR UPDATE OF j;
  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;
  IF v_job.status::text=p_status THEN
    RETURN TRUE;
  END IF;
  IF NOT (
    (p_status='staged' AND v_job.status IN ('pending','delivered'))
    OR (p_status='succeeded' AND v_job.status IN ('delivered','staged')
        AND p_current_version=v_job.target_version)
    OR (p_status IN ('failed','rolled_back') AND v_job.status IN ('pending','delivered','staged'))
  ) THEN
    RETURN FALSE;
  END IF;

  UPDATE public.agent_upgrade_jobs SET
    status=p_status::public.agent_upgrade_status,
    staged_at=CASE WHEN p_status='staged' THEN COALESCE(staged_at,now()) ELSE staged_at END,
    completed_at=CASE WHEN p_status IN ('succeeded','failed','rolled_back')
                      THEN COALESCE(completed_at,now()) ELSE NULL END
   WHERE id=v_job.id;

  IF p_status IN ('succeeded','failed','rolled_back') THEN
    INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
    VALUES(v_job.org_id,NULL,'agent_upgrade.'||p_status,'agent_upgrade',v_job.id::text,
      jsonb_build_object('version',1,'agent_id',v_job.agent_id::text,
        'release_id',v_job.release_id,'from_version',v_job.from_version,
        'target_version',v_job.target_version));
  END IF;
  RETURN TRUE;
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_ack_agent_upgrade(UUID,UUID,TEXT,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_ack_agent_upgrade(UUID,UUID,TEXT,TEXT)
  TO "sentineledr-ingest";
REVOKE UPDATE (status,delivered_at,staged_at,completed_at)
  ON agent_upgrade_jobs FROM "sentineledr-ingest";

ALTER VIEW api_audit_activity RENAME TO api_audit_activity_v6;
REVOKE ALL ON api_audit_activity_v6 FROM PUBLIC;
REVOKE ALL ON api_audit_activity_v6 FROM "sentineledr-api";

CREATE VIEW api_audit_activity WITH (security_barrier=true) AS
SELECT org_id,audit_id,actor_kind,actor_user_id,actor_username,action,target_type,
       target_id,target_label,from_status,to_status,from_role,to_role,from_active,to_active,
       from_assignee_user_id,to_assignee_user_id,method,server_id,auth_version,lifecycle_version,
       from_version,to_version,from_assignment_version,to_assignment_version,created_at,fields_ok,
       command_action,agent_id,rule_enabled,rule_severity,rule_score,
       from_rule_version,result_rule_version,alert_channel_kind,from_alert_enabled,
       result_alert_enabled,from_alert_min_severity,result_alert_min_severity,
       from_alert_version,result_alert_version,from_ai_enabled,result_ai_enabled,
       from_ai_provider,result_ai_provider,from_ai_has_api_key,result_ai_has_api_key,
       from_ai_version,result_ai_version,''::text AS upgrade_status,
       ''::text AS from_agent_version,''::text AS target_agent_version,''::text AS release_id
  FROM api_audit_activity_v6
UNION ALL
SELECT al.org_id,al.id AS audit_id,
       CASE WHEN al.user_id IS NULL THEN 'system' ELSE 'user' END::text AS actor_kind,
       COALESCE(al.user_id::text,'') AS actor_user_id,
       CASE WHEN actor.username IS NOT NULL AND octet_length(actor.username)<=4096
            THEN actor.username ELSE '' END AS actor_username,
       al.action,al.target_type,al.target_id,
       CASE WHEN octet_length(target_server.hostname)<=4096 THEN target_server.hostname ELSE '' END,
       ''::text,''::text,''::text,''::text,NULL::boolean,NULL::boolean,''::text,''::text,
       ''::text,''::text,0::bigint,0::bigint,0::bigint,0::bigint,0::bigint,0::bigint,
       al.created_at,
       (al.id>0
        AND al.action=ANY(ARRAY['agent_upgrade.requested','agent_upgrade.succeeded',
                                'agent_upgrade.failed','agent_upgrade.rolled_back']::text[])
        AND al.target_type='agent_upgrade'
        AND al.target_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        AND target_job.id IS NOT NULL AND target_job.org_id=al.org_id
        AND target_agent.id=target_job.agent_id AND target_server.id IS NOT NULL
        AND octet_length(target_server.hostname) BETWEEN 1 AND 255
        AND jsonb_typeof(al.detail)='object' AND octet_length(al.detail::text)<=1024
        AND (SELECT count(*) FROM jsonb_object_keys(
              CASE WHEN jsonb_typeof(al.detail)='object' THEN al.detail ELSE '{}'::jsonb END))=5
        AND jsonb_typeof(al.detail->'version')='number' AND al.detail->>'version'='1'
        AND jsonb_typeof(al.detail->'agent_id')='string'
        AND al.detail->>'agent_id'=target_job.agent_id::text
        AND jsonb_typeof(al.detail->'release_id')='string'
        AND al.detail->>'release_id'=target_job.release_id
        AND jsonb_typeof(al.detail->'from_version')='string'
        AND al.detail->>'from_version'=target_job.from_version
        AND jsonb_typeof(al.detail->'target_version')='string'
        AND al.detail->>'target_version'=target_job.target_version
        AND ((al.action='agent_upgrade.requested' AND al.user_id=target_job.requested_by
              AND actor.id IS NOT NULL AND octet_length(actor.username) BETWEEN 1 AND 4096)
          OR (al.action='agent_upgrade.succeeded' AND al.user_id IS NULL
              AND target_job.status='succeeded')
          OR (al.action='agent_upgrade.failed' AND al.user_id IS NULL
              AND target_job.status='failed')
          OR (al.action='agent_upgrade.rolled_back' AND al.user_id IS NULL
              AND target_job.status='rolled_back'))
       ) AS fields_ok,
       ''::text,target_job.agent_id::text,NULL::boolean,''::text,NULL::integer,0::bigint,0::bigint,
       ''::text,NULL::boolean,NULL::boolean,''::text,''::text,0::bigint,0::bigint,
       NULL::boolean,NULL::boolean,''::text,''::text,NULL::boolean,NULL::boolean,0::bigint,0::bigint,
       CASE al.action WHEN 'agent_upgrade.requested' THEN 'requested'
         WHEN 'agent_upgrade.succeeded' THEN 'succeeded'
         WHEN 'agent_upgrade.failed' THEN 'failed'
         ELSE 'rolled_back' END,
       target_job.from_version,target_job.target_version,target_job.release_id
  FROM audit_logs al
  LEFT JOIN users actor ON actor.id=al.user_id AND actor.org_id=al.org_id
  LEFT JOIN agent_upgrade_jobs target_job
    ON al.target_type='agent_upgrade' AND al.target_id=target_job.id::text
  LEFT JOIN agents target_agent
    ON target_agent.id=target_job.agent_id AND target_agent.org_id=target_job.org_id
  LEFT JOIN servers target_server
    ON target_server.id=target_agent.server_id AND target_server.org_id=target_job.org_id
 WHERE al.action=ANY(ARRAY['agent_upgrade.requested','agent_upgrade.succeeded',
                           'agent_upgrade.failed','agent_upgrade.rolled_back']::text[]);

REVOKE ALL ON api_audit_activity FROM PUBLIC;
GRANT SELECT ON api_audit_activity TO "sentineledr-api";
