-- M4.413b phase 1: epoch-bound claim/ACK, active reconciliation fencing,
-- immutable observations and evidence-driven finalization.

DROP INDEX ux_agent_upgrade_active;
CREATE UNIQUE INDEX ux_agent_upgrade_active
  ON agent_upgrade_jobs(agent_id)
  WHERE status IN ('pending','delivered','staged','reconcile_required','execution_unknown');

CREATE OR REPLACE FUNCTION public.sentineledr_guard_agent_control_job_insert()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.agent_id::text,329));
  IF TG_TABLE_NAME<>'agent_upgrade_jobs' AND EXISTS (
       SELECT 1 FROM public.agent_upgrade_jobs j WHERE j.agent_id=NEW.agent_id
       AND j.status IN ('pending','delivered','staged','reconcile_required','execution_unknown')) THEN
    RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='agent control job conflict';
  END IF;
  IF TG_TABLE_NAME<>'agent_config_jobs' AND EXISTS (
       SELECT 1 FROM public.agent_config_jobs j WHERE j.agent_id=NEW.agent_id
       AND j.status IN ('pending','delivered','staged')) THEN
    RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='agent control job conflict';
  END IF;
  IF TG_TABLE_NAME<>'agent_maintenance_upgrade_jobs' AND EXISTS (
       SELECT 1 FROM public.agent_maintenance_upgrade_jobs j WHERE j.agent_id=NEW.agent_id
       AND j.status IN ('pending','delivered','staged','activated','execution_unknown')) THEN
    RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='agent control job conflict';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.sentineledr_guard_agent_control_job_insert() FROM PUBLIC;

DROP FUNCTION public.sentineledr_claim_agent_upgrade(UUID);
CREATE FUNCTION public.sentineledr_claim_agent_upgrade(p_agent_id UUID)
RETURNS TABLE(
  job_id UUID, agent_id UUID, release_id TEXT, target_version TEXT,
  architecture TEXT, sha256 TEXT, size_bytes BIGINT, signature TEXT,
  release_created_at TIMESTAMPTZ, from_version TEXT, status TEXT,
  claim_epoch BIGINT, job_created_at TIMESTAMPTZ, delivered_at TIMESTAMPTZ,
  staged_at TIMESTAMPTZ, completed_at TIMESTAMPTZ
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT (session_user='sentineledr-ingest'
          OR pg_has_role(session_user,'sentineledr-ingest','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='upgrade claim unauthorized';
  END IF;
  IF p_agent_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid upgrade claim';
  END IF;
  RETURN QUERY
  WITH selected AS MATERIALIZED (
    SELECT j.id FROM public.agent_upgrade_jobs j
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
    WHERE j.agent_id=p_agent_id AND j.status IN ('pending','delivered','staged')
    ORDER BY j.created_at,j.id LIMIT 1 FOR UPDATE OF j
  ), delivered AS (
    UPDATE public.agent_upgrade_jobs j
    SET status=CASE WHEN j.status='pending'
                    THEN 'delivered'::public.agent_upgrade_status ELSE j.status END,
        claim_epoch=CASE WHEN j.status='pending' THEN j.claim_epoch+1 ELSE j.claim_epoch END,
        delivered_at=COALESCE(j.delivered_at,now())
    FROM selected s WHERE j.id=s.id RETURNING j.*
  )
  SELECT j.id,j.agent_id,r.id,r.version,r.architecture,r.sha256,r.size_bytes,
         r.signature,r.created_at,j.from_version,j.status::text,j.claim_epoch,j.created_at,
         j.delivered_at,j.staged_at,j.completed_at
  FROM delivered j JOIN public.agent_releases r ON r.id=j.release_id;
END;
$$;
REVOKE ALL ON FUNCTION public.sentineledr_claim_agent_upgrade(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_claim_agent_upgrade(UUID) TO "sentineledr-ingest";

DROP FUNCTION public.sentineledr_claim_agent_config(UUID);
CREATE FUNCTION public.sentineledr_claim_agent_config(p_agent_id UUID)
RETURNS TABLE(
  job_id UUID, agent_id UUID, config_id TEXT, target_revision BIGINT,
  sha256 TEXT, size_bytes BIGINT, signature TEXT,
  config_created_at TIMESTAMPTZ, from_revision BIGINT, status TEXT,
  claim_epoch BIGINT, job_created_at TIMESTAMPTZ, delivered_at TIMESTAMPTZ,
  staged_at TIMESTAMPTZ, completed_at TIMESTAMPTZ
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT (session_user='sentineledr-ingest'
          OR pg_has_role(session_user,'sentineledr-ingest','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='config claim unauthorized';
  END IF;
  IF p_agent_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid config claim';
  END IF;
  RETURN QUERY
  WITH selected AS MATERIALIZED (
    SELECT j.id FROM public.agent_config_jobs j
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
    WHERE j.agent_id=p_agent_id AND j.status IN ('pending','delivered','staged')
      AND NOT EXISTS (SELECT 1 FROM public.agent_upgrade_jobs x
        WHERE x.agent_id=j.agent_id
          AND x.status IN ('pending','delivered','staged','reconcile_required','execution_unknown'))
    ORDER BY j.created_at,j.id LIMIT 1 FOR UPDATE OF j
  ), delivered AS (
    UPDATE public.agent_config_jobs j
    SET status=CASE WHEN j.status='pending'
                    THEN 'delivered'::public.agent_config_status ELSE j.status END,
        claim_epoch=CASE WHEN j.status='pending' THEN j.claim_epoch+1 ELSE j.claim_epoch END,
        delivered_at=COALESCE(j.delivered_at,now())
    FROM selected s WHERE j.id=s.id RETURNING j.*
  )
  SELECT j.id,j.agent_id,c.id,c.revision,c.sha256,c.size_bytes,c.signature,
         c.created_at,j.from_revision,j.status::text,j.claim_epoch,j.created_at,
         j.delivered_at,j.staged_at,j.completed_at
  FROM delivered j JOIN public.agent_config_bundles c ON c.id=j.config_id;
END;
$$;
REVOKE ALL ON FUNCTION public.sentineledr_claim_agent_config(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_claim_agent_config(UUID) TO "sentineledr-ingest";

DROP FUNCTION public.sentineledr_ack_agent_upgrade(UUID,UUID,TEXT,TEXT);
CREATE FUNCTION public.sentineledr_ack_agent_upgrade(
  p_agent_id UUID, p_job_id UUID, p_claim_epoch BIGINT,
  p_release_sha256 TEXT, p_current_version TEXT, p_status TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.agent_upgrade_jobs%ROWTYPE;
BEGIN
  IF NOT (session_user='sentineledr-ingest'
          OR pg_has_role(session_user,'sentineledr-ingest','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='upgrade acknowledgement unauthorized';
  END IF;
  IF p_agent_id IS NULL OR p_job_id IS NULL OR p_claim_epoch<=0
     OR p_release_sha256 !~ '^[0-9a-f]{64}$'
     OR p_status NOT IN ('staged','succeeded','failed','rolled_back')
     OR p_current_version IS NULL
     OR octet_length(p_current_version) NOT BETWEEN 1 AND 128
     OR p_current_version ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid upgrade acknowledgement';
  END IF;

  SELECT j.* INTO v_job
    FROM public.agent_upgrade_jobs j
    JOIN public.agent_releases r ON r.id=j.release_id AND r.sha256=p_release_sha256
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
   WHERE j.id=p_job_id AND j.agent_id=p_agent_id
   FOR UPDATE OF j;
  IF NOT FOUND OR v_job.claim_epoch<>p_claim_epoch THEN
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
REVOKE ALL ON FUNCTION public.sentineledr_ack_agent_upgrade(UUID,UUID,BIGINT,TEXT,TEXT,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_ack_agent_upgrade(UUID,UUID,BIGINT,TEXT,TEXT,TEXT)
  TO "sentineledr-ingest";

DROP FUNCTION public.sentineledr_ack_agent_config(UUID,UUID,TEXT);
CREATE FUNCTION public.sentineledr_ack_agent_config(
  p_agent_id UUID, p_job_id UUID, p_claim_epoch BIGINT,
  p_config_sha256 TEXT, p_status TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.agent_config_jobs%ROWTYPE;
BEGIN
  IF NOT (session_user='sentineledr-ingest'
          OR pg_has_role(session_user,'sentineledr-ingest','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='config acknowledgement unauthorized';
  END IF;
  IF p_agent_id IS NULL OR p_job_id IS NULL OR p_claim_epoch<=0
     OR p_config_sha256 !~ '^[0-9a-f]{64}$'
     OR p_status NOT IN ('staged','succeeded','failed','rolled_back') THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid config acknowledgement';
  END IF;
  SELECT j.* INTO v_job
    FROM public.agent_config_jobs j
    JOIN public.agent_config_bundles c ON c.id=j.config_id AND c.sha256=p_config_sha256
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
   WHERE j.id=p_job_id AND j.agent_id=p_agent_id
   FOR UPDATE OF j;
  IF NOT FOUND OR v_job.claim_epoch<>p_claim_epoch THEN
    RETURN FALSE;
  END IF;
  IF v_job.status::text=p_status THEN
    RETURN TRUE;
  END IF;
  IF NOT (
    (p_status='staged' AND v_job.status IN ('pending','delivered'))
    OR (p_status='succeeded' AND v_job.status IN ('delivered','staged'))
    OR (p_status IN ('failed','rolled_back') AND v_job.status IN ('pending','delivered','staged'))
  ) THEN
    RETURN FALSE;
  END IF;
  UPDATE public.agent_config_jobs SET
    status=p_status::public.agent_config_status,
    staged_at=CASE WHEN p_status='staged' THEN COALESCE(staged_at,now()) ELSE staged_at END,
    completed_at=CASE WHEN p_status IN ('succeeded','failed','rolled_back')
                      THEN COALESCE(completed_at,now()) ELSE NULL END
   WHERE id=v_job.id;
  IF p_status IN ('succeeded','failed','rolled_back') THEN
    INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
    VALUES(v_job.org_id,NULL,'agent_config.'||p_status,'agent_config',v_job.id::text,
      jsonb_build_object('version',1,'agent_id',v_job.agent_id::text,
        'config_id',v_job.config_id,'from_revision',v_job.from_revision,
        'target_revision',v_job.target_revision));
  END IF;
  RETURN TRUE;
END;
$$;
REVOKE ALL ON FUNCTION public.sentineledr_ack_agent_config(UUID,UUID,BIGINT,TEXT,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_ack_agent_config(UUID,UUID,BIGINT,TEXT,TEXT)
  TO "sentineledr-ingest";

CREATE FUNCTION public.sentineledr_upgrade_file_fact_valid(p_fact JSONB, p_allow_missing BOOLEAN)
RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT CASE
    WHEN jsonb_typeof(p_fact)<>'object' OR octet_length(p_fact::text)>512 THEN FALSE
    WHEN p_fact='{"present":false}'::jsonb THEN p_allow_missing
    ELSE (SELECT count(*)=7 FROM jsonb_object_keys(p_fact))
      AND jsonb_typeof(p_fact->'present')='boolean' AND p_fact->>'present'='true'
      AND jsonb_typeof(p_fact->'regular')='boolean' AND p_fact->>'regular'='true'
      AND jsonb_typeof(p_fact->'sha256')='string'
      AND p_fact->>'sha256' ~ '^[0-9a-f]{64}$'
      AND jsonb_typeof(p_fact->'size')='number'
      AND p_fact->>'size' ~ '^[0-9]+$'
      AND (p_fact->>'size')::bigint BETWEEN 1 AND 134217728
      AND jsonb_typeof(p_fact->'uid')='number' AND p_fact->>'uid' ~ '^[0-9]+$'
      AND (p_fact->>'uid')::bigint=0
      AND jsonb_typeof(p_fact->'mode')='number' AND p_fact->>'mode' ~ '^[0-9]+$'
      AND (p_fact->>'mode')::integer BETWEEN 0 AND 511
      AND jsonb_typeof(p_fact->'nlink')='number' AND p_fact->>'nlink' ~ '^[0-9]+$'
      AND (p_fact->>'nlink')::bigint=1
  END
$$;
REVOKE ALL ON FUNCTION public.sentineledr_upgrade_file_fact_valid(JSONB,BOOLEAN) FROM PUBLIC;

CREATE FUNCTION public.sentineledr_mark_agent_upgrade_reconcile_required(
  p_org_id UUID, p_job_id UUID, p_agent_id UUID, p_actor_id UUID,
  p_expected_delivered_at TIMESTAMPTZ, p_release_id TEXT,
  p_release_sha256 TEXT, p_from_version TEXT, p_target_version TEXT
)
RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.agent_upgrade_jobs%ROWTYPE;
BEGIN
  IF NOT (session_user='sentineledr-api'
          OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='upgrade reconciliation unauthorized';
  END IF;
  IF p_org_id IS NULL OR p_job_id IS NULL OR p_agent_id IS NULL OR p_actor_id IS NULL
     OR p_expected_delivered_at IS NULL OR p_release_id IS NULL
     OR octet_length(p_release_id) NOT BETWEEN 1 AND 64
     OR p_release_sha256 !~ '^[0-9a-f]{64}$'
     OR p_from_version IS NULL OR octet_length(p_from_version) NOT BETWEEN 1 AND 128
     OR p_target_version IS NULL OR octet_length(p_target_version) NOT BETWEEN 1 AND 64 THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid upgrade reconciliation fence';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_agent_id::text,329));
  SELECT j.* INTO v_job
    FROM public.agent_upgrade_jobs j
    JOIN public.agent_releases r ON r.id=j.release_id AND r.sha256=p_release_sha256
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
    JOIN public.users u ON u.id=p_actor_id AND u.org_id=j.org_id
      AND u.role='owner' AND u.is_active=true AND u.deleted_at IS NULL
   WHERE j.id=p_job_id AND j.org_id=p_org_id AND j.agent_id=p_agent_id
     AND j.status IN ('delivered','reconcile_required')
     AND j.delivered_at=p_expected_delivered_at
     AND j.release_id=p_release_id AND j.from_version=p_from_version
     AND j.target_version=p_target_version
   FOR UPDATE OF j;
  IF NOT FOUND THEN
    RETURN 0;
  END IF;
  IF v_job.status='reconcile_required' THEN
    RETURN v_job.claim_epoch;
  END IF;
  UPDATE public.agent_upgrade_jobs
     SET status='reconcile_required',claim_epoch=claim_epoch+1,
         reconcile_required_at=COALESCE(reconcile_required_at,now())
   WHERE id=v_job.id RETURNING claim_epoch INTO v_job.claim_epoch;
  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES(v_job.org_id,p_actor_id,'agent_upgrade.reconcile_required','agent_upgrade',v_job.id::text,
    jsonb_build_object('version',1,'agent_id',v_job.agent_id::text,
      'release_id',v_job.release_id,'from_version',v_job.from_version,
      'target_version',v_job.target_version,'claim_epoch',v_job.claim_epoch));
  RETURN v_job.claim_epoch;
END;
$$;

CREATE FUNCTION public.sentineledr_record_agent_upgrade_observation(
  p_org_id UUID, p_job_id UUID, p_agent_id UUID, p_actor_id UUID,
  p_claim_epoch BIGINT, p_outcome TEXT, p_state_schema TEXT, p_state_status TEXT,
  p_state_job_id UUID, p_state_claim_epoch BIGINT, p_state_release_sha256 TEXT,
  p_state_from_version TEXT, p_release_sha256 TEXT, p_known_good_sha256 TEXT,
  p_current_fact JSONB, p_staged_fact JSONB, p_previous_fact JSONB,
  p_updater_fact JSONB, p_unit_fact JSONB, p_public_key_fact JSONB,
  p_evidence_sha256 TEXT, p_captured_at TIMESTAMPTZ
)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_observation_id UUID;
  v_conflict_id UUID;
  v_job public.agent_upgrade_jobs%ROWTYPE;
BEGIN
  IF NOT (session_user='sentineledr-api'
          OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='upgrade observation unauthorized';
  END IF;
  IF p_claim_epoch<=0 OR p_outcome NOT IN
       ('no_durable_state','pending','switching','booting','cancelled_before_switch',
        'succeeded','rolled_back','invalid')
     OR p_state_schema NOT IN
       ('none','sentineledr-agent-release-v1','sentineledr-agent-release-state-v2')
     OR p_state_status NOT IN
       ('none','pending','switching','booting','cancelled_before_switch',
        'succeeded','rolled_back','invalid')
     OR p_release_sha256 !~ '^[0-9a-f]{64}$'
     OR p_known_good_sha256 !~ '^[0-9a-f]{64}$'
     OR (p_state_from_version IS NOT NULL AND
       (octet_length(p_state_from_version) NOT BETWEEN 1 AND 128
        OR p_state_from_version ~ '[[:cntrl:]]'))
     OR p_evidence_sha256 !~ '^[0-9a-f]{64}$' OR p_captured_at IS NULL
     OR NOT public.sentineledr_upgrade_file_fact_valid(p_current_fact,false)
     OR NOT public.sentineledr_upgrade_file_fact_valid(p_staged_fact,true)
     OR NOT public.sentineledr_upgrade_file_fact_valid(p_previous_fact,true)
     OR NOT public.sentineledr_upgrade_file_fact_valid(p_updater_fact,false)
     OR NOT public.sentineledr_upgrade_file_fact_valid(p_unit_fact,false)
     OR NOT public.sentineledr_upgrade_file_fact_valid(p_public_key_fact,false) THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid upgrade observation';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_agent_id::text,329));
  SELECT j.* INTO v_job FROM public.agent_upgrade_jobs j
    JOIN public.agent_releases r ON r.id=j.release_id AND r.sha256=p_release_sha256
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
    JOIN public.users u ON u.id=p_actor_id AND u.org_id=j.org_id
      AND u.role='owner' AND u.is_active=true AND u.deleted_at IS NULL
    WHERE j.id=p_job_id AND j.org_id=p_org_id AND j.agent_id=p_agent_id
      AND j.claim_epoch=p_claim_epoch AND j.status IN ('reconcile_required','execution_unknown')
      AND EXISTS (SELECT 1 FROM public.agent_upgrade_jobs known
        JOIN public.agent_releases kr ON kr.id=known.release_id
        WHERE known.agent_id=j.agent_id AND known.status='succeeded'
          AND known.target_version=j.from_version AND kr.sha256=p_known_good_sha256)
    FOR UPDATE OF j;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  IF NOT (
    (p_state_schema='none' AND p_state_status='none' AND p_outcome='no_durable_state'
      AND p_state_job_id IS NULL AND p_state_claim_epoch IS NULL
      AND p_state_release_sha256 IS NULL AND p_state_from_version IS NULL)
    OR (p_state_schema='none' AND p_state_status='invalid' AND p_outcome='invalid'
      AND p_state_job_id IS NULL AND p_state_claim_epoch IS NULL
      AND p_state_release_sha256 IS NULL AND p_state_from_version IS NULL)
    OR (p_state_schema='sentineledr-agent-release-v1'
      AND p_state_status=p_outcome AND p_state_job_id=p_job_id
      AND COALESCE(p_state_claim_epoch,0)=0
      AND p_state_release_sha256=p_release_sha256
      AND p_state_from_version=v_job.from_version)
    OR (p_state_schema='sentineledr-agent-release-state-v2'
      AND p_state_status=p_outcome AND p_state_job_id=p_job_id
      AND p_state_claim_epoch=p_claim_epoch
      AND p_state_release_sha256=p_release_sha256
      AND p_state_from_version=v_job.from_version)
  ) THEN
    RETURN NULL;
  END IF;
  SELECT o.id INTO v_observation_id
    FROM public.agent_upgrade_reconciliation_observations o
   WHERE o.job_id=p_job_id AND o.claim_epoch=p_claim_epoch
     AND o.evidence_sha256=p_evidence_sha256
     AND o.org_id=p_org_id AND o.agent_id=p_agent_id AND o.outcome=p_outcome
     AND o.state_schema=p_state_schema AND o.state_status=p_state_status
     AND o.state_job_id IS NOT DISTINCT FROM p_state_job_id
     AND o.state_claim_epoch IS NOT DISTINCT FROM p_state_claim_epoch
     AND o.state_release_sha256 IS NOT DISTINCT FROM p_state_release_sha256
     AND o.state_from_version IS NOT DISTINCT FROM p_state_from_version
     AND o.release_sha256=p_release_sha256 AND o.known_good_sha256=p_known_good_sha256
     AND o.current_fact=p_current_fact AND o.staged_fact=p_staged_fact
     AND o.previous_fact=p_previous_fact AND o.updater_fact=p_updater_fact
     AND o.unit_fact=p_unit_fact AND o.public_key_fact=p_public_key_fact
     AND o.captured_at=p_captured_at AND o.recorded_by=p_actor_id;
  IF FOUND THEN
    RETURN v_observation_id;
  END IF;
  SELECT o.id INTO v_conflict_id
    FROM public.agent_upgrade_reconciliation_observations o
   WHERE o.job_id=p_job_id AND o.claim_epoch=p_claim_epoch
     AND o.evidence_sha256=p_evidence_sha256;
  IF FOUND THEN
    RETURN NULL;
  END IF;
  INSERT INTO public.agent_upgrade_reconciliation_observations(
    org_id,agent_id,job_id,claim_epoch,outcome,state_schema,state_status,
    state_job_id,state_claim_epoch,state_release_sha256,state_from_version,
    release_sha256,known_good_sha256,
    current_fact,staged_fact,previous_fact,updater_fact,unit_fact,public_key_fact,
    evidence_sha256,captured_at,recorded_by)
  VALUES(p_org_id,p_agent_id,p_job_id,p_claim_epoch,p_outcome,p_state_schema,p_state_status,
    p_state_job_id,p_state_claim_epoch,p_state_release_sha256,p_state_from_version,
    p_release_sha256,p_known_good_sha256,
    p_current_fact,p_staged_fact,p_previous_fact,p_updater_fact,p_unit_fact,p_public_key_fact,
    p_evidence_sha256,p_captured_at,p_actor_id)
  RETURNING id INTO v_observation_id;
  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES(p_org_id,p_actor_id,'agent_upgrade.observation_recorded','agent_upgrade',p_job_id::text,
    jsonb_build_object('version',1,'agent_id',p_agent_id::text,
      'claim_epoch',p_claim_epoch,'observation_id',v_observation_id::text,'outcome',p_outcome));
  RETURN v_observation_id;
END;
$$;

CREATE FUNCTION public.sentineledr_finalize_agent_upgrade_reconciliation(
  p_org_id UUID, p_job_id UUID, p_agent_id UUID, p_actor_id UUID,
  p_claim_epoch BIGINT, p_observation_id UUID, p_status TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.agent_upgrade_jobs%ROWTYPE;
  v_observation public.agent_upgrade_reconciliation_observations%ROWTYPE;
  v_current_sha256 TEXT;
BEGIN
  IF NOT (session_user='sentineledr-api'
          OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='upgrade reconciliation unauthorized';
  END IF;
  IF p_claim_epoch<=0 OR p_status NOT IN
       ('cancelled_before_switch','succeeded','rolled_back','execution_unknown') THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid upgrade reconciliation result';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_agent_id::text,329));
  SELECT j.* INTO v_job FROM public.agent_upgrade_jobs j
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
    JOIN public.users u ON u.id=p_actor_id AND u.org_id=j.org_id
      AND u.role='owner' AND u.is_active=true AND u.deleted_at IS NULL
    WHERE j.id=p_job_id AND j.org_id=p_org_id AND j.agent_id=p_agent_id
      AND j.claim_epoch=p_claim_epoch
      AND j.status IN ('reconcile_required','execution_unknown','cancelled_before_switch','succeeded','rolled_back')
    FOR UPDATE OF j;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  SELECT o.* INTO v_observation FROM public.agent_upgrade_reconciliation_observations o
    WHERE o.id=p_observation_id AND o.job_id=v_job.id AND o.org_id=v_job.org_id
      AND o.agent_id=v_job.agent_id AND o.claim_epoch=v_job.claim_epoch;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  IF v_job.status::text=p_status THEN
    RETURN EXISTS (
      SELECT 1 FROM public.audit_logs al
       WHERE al.org_id=v_job.org_id AND al.user_id=p_actor_id
         AND al.action='agent_upgrade.'||p_status
         AND al.target_type='agent_upgrade' AND al.target_id=v_job.id::text
         AND al.detail=jsonb_build_object('version',1,'agent_id',v_job.agent_id::text,
           'release_id',v_job.release_id,'from_version',v_job.from_version,
           'target_version',v_job.target_version,'claim_epoch',v_job.claim_epoch,
           'observation_id',v_observation.id::text));
  END IF;
  IF v_job.status NOT IN ('reconcile_required','execution_unknown') THEN
    RETURN FALSE;
  END IF;
  v_current_sha256:=v_observation.current_fact->>'sha256';
  IF NOT (
    (p_status='cancelled_before_switch'
      AND ((v_observation.outcome='no_durable_state'
            AND v_observation.state_schema='none' AND v_observation.state_status='none'
            AND v_observation.staged_fact='{"present":false}'::jsonb
            AND v_observation.previous_fact='{"present":false}'::jsonb)
        OR (v_observation.outcome='cancelled_before_switch'
            AND v_observation.state_status='cancelled_before_switch'))
      AND v_current_sha256=v_observation.known_good_sha256)
    OR (p_status='succeeded' AND v_observation.outcome='succeeded'
      AND v_observation.state_schema='sentineledr-agent-release-state-v2'
      AND v_observation.state_status='succeeded'
      AND v_current_sha256=v_observation.release_sha256)
    OR (p_status='rolled_back' AND v_observation.outcome='rolled_back'
      AND v_observation.state_schema='sentineledr-agent-release-state-v2'
      AND v_observation.state_status='rolled_back'
      AND v_current_sha256=v_observation.known_good_sha256)
    OR p_status='execution_unknown'
  ) THEN
    RETURN FALSE;
  END IF;
  UPDATE public.agent_upgrade_jobs SET
    status=p_status::public.agent_upgrade_status,
    completed_at=CASE WHEN p_status='execution_unknown' THEN NULL
                      ELSE COALESCE(completed_at,now()) END
    WHERE id=v_job.id;
  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES(v_job.org_id,p_actor_id,'agent_upgrade.'||p_status,'agent_upgrade',v_job.id::text,
    jsonb_build_object('version',1,'agent_id',v_job.agent_id::text,
      'release_id',v_job.release_id,'from_version',v_job.from_version,
      'target_version',v_job.target_version,'claim_epoch',v_job.claim_epoch,
      'observation_id',v_observation.id::text));
  RETURN TRUE;
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_mark_agent_upgrade_reconcile_required(
  UUID,UUID,UUID,UUID,TIMESTAMPTZ,TEXT,TEXT,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_record_agent_upgrade_observation(
  UUID,UUID,UUID,UUID,BIGINT,TEXT,TEXT,TEXT,UUID,BIGINT,TEXT,TEXT,TEXT,TEXT,
  JSONB,JSONB,JSONB,JSONB,JSONB,JSONB,TEXT,TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_finalize_agent_upgrade_reconciliation(
  UUID,UUID,UUID,UUID,BIGINT,UUID,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_mark_agent_upgrade_reconcile_required(
  UUID,UUID,UUID,UUID,TIMESTAMPTZ,TEXT,TEXT,TEXT,TEXT) TO "sentineledr-api";
GRANT EXECUTE ON FUNCTION public.sentineledr_record_agent_upgrade_observation(
  UUID,UUID,UUID,UUID,BIGINT,TEXT,TEXT,TEXT,UUID,BIGINT,TEXT,TEXT,TEXT,TEXT,
  JSONB,JSONB,JSONB,JSONB,JSONB,JSONB,TEXT,TIMESTAMPTZ) TO "sentineledr-api";
GRANT EXECUTE ON FUNCTION public.sentineledr_finalize_agent_upgrade_reconciliation(
  UUID,UUID,UUID,UUID,BIGINT,UUID,TEXT) TO "sentineledr-api";
