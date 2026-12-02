-- M4.329a: one signed, monotonic managed-configuration transaction per Agent.
-- The artifact is digest-addressed and never carries a URL/path/body on the
-- heartbeat wire. Binary upgrades and configuration jobs are serialized by
-- an application transaction advisory lock before either insert.
CREATE TYPE agent_config_status AS ENUM
  ('pending','delivered','staged','succeeded','failed','rolled_back');

CREATE TABLE agent_config_bundles (
  id          TEXT PRIMARY KEY,
  revision    BIGINT NOT NULL UNIQUE CHECK (revision BETWEEN 1 AND 9007199254740991),
  sha256      TEXT NOT NULL UNIQUE CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  size_bytes  BIGINT NOT NULL CHECK (size_bytes BETWEEN 1 AND 262144),
  signature   TEXT NOT NULL CHECK (signature ~ '^[A-Za-z0-9+/]{86}$'),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (id,revision),
  CHECK (octet_length(id) BETWEEN 1 AND 64 AND id !~ '[[:cntrl:]]')
);

CREATE TABLE agent_config_jobs (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          UUID NOT NULL REFERENCES organizations(id),
  agent_id        UUID NOT NULL,
  config_id       TEXT NOT NULL REFERENCES agent_config_bundles(id),
  from_revision   BIGINT NOT NULL CHECK (from_revision BETWEEN 0 AND 9007199254740990),
  target_revision BIGINT NOT NULL CHECK (target_revision BETWEEN 1 AND 9007199254740991
                                         AND target_revision>from_revision),
  status          agent_config_status NOT NULL DEFAULT 'pending',
  requested_by    UUID NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  delivered_at    TIMESTAMPTZ,
  staged_at       TIMESTAMPTZ,
  completed_at    TIMESTAMPTZ,
  CONSTRAINT fk_agent_config_agent_org FOREIGN KEY (agent_id,org_id)
    REFERENCES agents(id,org_id),
  CONSTRAINT fk_agent_config_actor_org FOREIGN KEY (requested_by,org_id)
    REFERENCES users(id,org_id),
  CONSTRAINT fk_agent_config_target FOREIGN KEY (config_id,target_revision)
    REFERENCES agent_config_bundles(id,revision)
);

CREATE UNIQUE INDEX ux_agent_config_active ON agent_config_jobs(agent_id)
  WHERE status IN ('pending','delivered','staged');
CREATE INDEX ix_agent_config_org_created ON agent_config_jobs(org_id,created_at DESC,id DESC);

GRANT SELECT,INSERT ON agent_config_bundles,agent_config_jobs TO "sentineledr-api";
GRANT SELECT ON agent_config_bundles,agent_config_jobs TO "sentineledr-ingest";

CREATE FUNCTION public.sentineledr_ack_agent_config(
  p_agent_id UUID,
  p_job_id UUID,
  p_status TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.agent_config_jobs%ROWTYPE;
BEGIN
  IF NOT (session_user='sentineledr-ingest'
          OR pg_has_role(session_user,'sentineledr-ingest','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='config acknowledgement unauthorized';
  END IF;
  IF p_agent_id IS NULL OR p_job_id IS NULL
     OR p_status NOT IN ('staged','succeeded','failed','rolled_back') THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid config acknowledgement';
  END IF;

  SELECT j.* INTO v_job
    FROM public.agent_config_jobs j
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
   WHERE j.id=p_job_id AND j.agent_id=p_agent_id
   FOR UPDATE OF j;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  IF v_job.status::text=p_status THEN RETURN TRUE; END IF;
  IF NOT (
    (p_status='staged' AND v_job.status IN ('pending','delivered'))
    OR (p_status='succeeded' AND v_job.status IN ('delivered','staged'))
    OR (p_status IN ('failed','rolled_back') AND v_job.status IN ('pending','delivered','staged'))
  ) THEN RETURN FALSE; END IF;

  UPDATE public.agent_config_jobs SET
    status=p_status::public.agent_config_status,
    staged_at=CASE WHEN p_status='staged' THEN COALESCE(staged_at,now()) ELSE staged_at END,
    completed_at=CASE WHEN p_status IN ('succeeded','failed','rolled_back')
                      THEN COALESCE(completed_at,now()) ELSE NULL END
   WHERE id=v_job.id;

  IF p_status IN ('succeeded','failed','rolled_back') THEN
    INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
    VALUES(v_job.org_id,NULL,'agent_config.'||p_status,'agent_config',v_job.id::text,
      jsonb_build_object('version',1,'agent_id',v_job.agent_id::text,'config_id',v_job.config_id,
        'from_revision',v_job.from_revision,'target_revision',v_job.target_revision));
  END IF;
  RETURN TRUE;
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_ack_agent_config(UUID,UUID,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_ack_agent_config(UUID,UUID,TEXT) TO "sentineledr-ingest";

ALTER VIEW api_audit_activity RENAME TO api_audit_activity_v7;
REVOKE ALL ON api_audit_activity_v7 FROM PUBLIC;
REVOKE ALL ON api_audit_activity_v7 FROM "sentineledr-api";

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
       from_ai_version,result_ai_version,upgrade_status,from_agent_version,target_agent_version,release_id,
       ''::text AS config_status,0::bigint AS from_config_revision,
       0::bigint AS target_config_revision,''::text AS config_id
  FROM api_audit_activity_v7
UNION ALL
SELECT al.org_id,al.id,
       CASE WHEN al.user_id IS NULL THEN 'system' ELSE 'user' END::text,
       COALESCE(al.user_id::text,''),
       CASE WHEN actor.username IS NOT NULL AND octet_length(actor.username)<=4096 THEN actor.username ELSE '' END,
       al.action,al.target_type,al.target_id,
       CASE WHEN octet_length(target_server.hostname)<=4096 THEN target_server.hostname ELSE '' END,
       ''::text,''::text,''::text,''::text,NULL::boolean,NULL::boolean,''::text,''::text,
       ''::text,''::text,0::bigint,0::bigint,0::bigint,0::bigint,0::bigint,0::bigint,
       al.created_at,
       (al.id>0
        AND al.action=ANY(ARRAY['agent_config.requested','agent_config.succeeded',
                                'agent_config.failed','agent_config.rolled_back']::text[])
        AND al.target_type='agent_config'
        AND al.target_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        AND target_job.id IS NOT NULL AND target_job.org_id=al.org_id
        AND target_agent.id=target_job.agent_id AND target_server.id IS NOT NULL
        AND octet_length(target_server.hostname) BETWEEN 1 AND 255
        AND jsonb_typeof(al.detail)='object' AND octet_length(al.detail::text)<=1024
        AND (SELECT count(*) FROM jsonb_object_keys(
              CASE WHEN jsonb_typeof(al.detail)='object' THEN al.detail ELSE '{}'::jsonb END))=5
        AND jsonb_typeof(al.detail->'version')='number' AND al.detail->>'version'='1'
        AND jsonb_typeof(al.detail->'agent_id')='string' AND al.detail->>'agent_id'=target_job.agent_id::text
        AND jsonb_typeof(al.detail->'config_id')='string' AND al.detail->>'config_id'=target_job.config_id
        AND jsonb_typeof(al.detail->'from_revision')='number'
        AND al.detail->'from_revision'=to_jsonb(target_job.from_revision)
        AND jsonb_typeof(al.detail->'target_revision')='number'
        AND al.detail->'target_revision'=to_jsonb(target_job.target_revision)
        AND ((al.action='agent_config.requested' AND al.user_id=target_job.requested_by
              AND actor.id IS NOT NULL AND octet_length(actor.username) BETWEEN 1 AND 4096)
          OR (al.action='agent_config.succeeded' AND al.user_id IS NULL AND target_job.status='succeeded')
          OR (al.action='agent_config.failed' AND al.user_id IS NULL AND target_job.status='failed')
          OR (al.action='agent_config.rolled_back' AND al.user_id IS NULL AND target_job.status='rolled_back'))
       ),
       ''::text,target_job.agent_id::text,NULL::boolean,''::text,NULL::integer,0::bigint,0::bigint,
       ''::text,NULL::boolean,NULL::boolean,''::text,''::text,0::bigint,0::bigint,
       NULL::boolean,NULL::boolean,''::text,''::text,NULL::boolean,NULL::boolean,0::bigint,0::bigint,
       ''::text,''::text,''::text,''::text,
       CASE al.action WHEN 'agent_config.requested' THEN 'requested'
         WHEN 'agent_config.succeeded' THEN 'succeeded'
         WHEN 'agent_config.failed' THEN 'failed' ELSE 'rolled_back' END,
       target_job.from_revision,target_job.target_revision,target_job.config_id
  FROM audit_logs al
  LEFT JOIN users actor ON actor.id=al.user_id AND actor.org_id=al.org_id
  LEFT JOIN agent_config_jobs target_job
    ON al.target_type='agent_config' AND al.target_id=target_job.id::text
  LEFT JOIN agents target_agent
    ON target_agent.id=target_job.agent_id AND target_agent.org_id=target_job.org_id
  LEFT JOIN servers target_server
    ON target_server.id=target_agent.server_id AND target_server.org_id=target_job.org_id
 WHERE al.action=ANY(ARRAY['agent_config.requested','agent_config.succeeded',
                           'agent_config.failed','agent_config.rolled_back']::text[]);

REVOKE ALL ON api_audit_activity FROM PUBLIC;
GRANT SELECT ON api_audit_activity TO "sentineledr-api";
