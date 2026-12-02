-- M4.404a: a separate, fixed-target maintenance CLI release and single-Agent
-- delivery ledger. It deliberately does not reuse the daemon READY-based
-- agent_upgrade state machine.

CREATE TYPE agent_maintenance_upgrade_status AS ENUM
  ('pending','delivered','staged','activated','succeeded','failed','rolled_back','execution_unknown');

CREATE TABLE agent_maintenance_releases (
  id            TEXT PRIMARY KEY,
  version       TEXT NOT NULL,
  tool          TEXT NOT NULL CHECK (tool='quarantinekeyctl'),
  architecture  TEXT NOT NULL CHECK (architecture IN ('amd64','arm64')),
  sha256        TEXT NOT NULL UNIQUE CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  size_bytes    BIGINT NOT NULL CHECK (size_bytes BETWEEN 1 AND 134217728),
  signature     TEXT NOT NULL CHECK (signature ~ '^[A-Za-z0-9+/]{86}$'),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (octet_length(id) BETWEEN 1 AND 64 AND id !~ '[[:cntrl:]]'),
  CHECK (version ~ '^[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}$')
);

CREATE TABLE agent_maintenance_upgrade_jobs (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id         UUID NOT NULL REFERENCES organizations(id),
  agent_id       UUID NOT NULL,
  release_id     TEXT NOT NULL REFERENCES agent_maintenance_releases(id),
  from_version   TEXT NOT NULL,
  target_version TEXT NOT NULL,
  status         agent_maintenance_upgrade_status NOT NULL DEFAULT 'pending',
  requested_by   UUID NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  delivered_at   TIMESTAMPTZ,
  staged_at      TIMESTAMPTZ,
  activated_at   TIMESTAMPTZ,
  completed_at   TIMESTAMPTZ,
  CONSTRAINT fk_agent_maintenance_agent_org FOREIGN KEY (agent_id,org_id)
    REFERENCES agents(id,org_id),
  CONSTRAINT fk_agent_maintenance_actor_org FOREIGN KEY (requested_by,org_id)
    REFERENCES users(id,org_id),
  CHECK (octet_length(from_version) BETWEEN 1 AND 128 AND from_version !~ '[[:cntrl:]]'),
  CHECK (target_version ~ '^[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}$')
);

CREATE UNIQUE INDEX ux_agent_maintenance_upgrade_active
  ON agent_maintenance_upgrade_jobs(agent_id)
  WHERE status IN ('pending','delivered','staged','activated','execution_unknown');
CREATE INDEX ix_agent_maintenance_upgrade_org_created
  ON agent_maintenance_upgrade_jobs(org_id,created_at DESC,id DESC);

-- Cross-table control-job exclusion must remain true during rolling upgrades,
-- including while an older API binary is still capable of inserting into the
-- pre-existing daemon/config tables. The shared advisory key matches the
-- application enqueue boundary and serializes competing inserts per Agent.
CREATE FUNCTION public.sentineledr_guard_agent_control_job_insert()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.agent_id::text,329));
  IF TG_TABLE_NAME<>'agent_upgrade_jobs' AND EXISTS (
       SELECT 1 FROM public.agent_upgrade_jobs j WHERE j.agent_id=NEW.agent_id
       AND j.status IN ('pending','delivered','staged')) THEN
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

CREATE TRIGGER tr_agent_upgrade_control_job_guard
BEFORE INSERT ON agent_upgrade_jobs FOR EACH ROW
EXECUTE FUNCTION public.sentineledr_guard_agent_control_job_insert();
CREATE TRIGGER tr_agent_config_control_job_guard
BEFORE INSERT ON agent_config_jobs FOR EACH ROW
EXECUTE FUNCTION public.sentineledr_guard_agent_control_job_insert();
CREATE TRIGGER tr_agent_maintenance_control_job_guard
BEFORE INSERT ON agent_maintenance_upgrade_jobs FOR EACH ROW
EXECUTE FUNCTION public.sentineledr_guard_agent_control_job_insert();
REVOKE ALL ON FUNCTION public.sentineledr_guard_agent_control_job_insert() FROM PUBLIC;

CREATE FUNCTION public.sentineledr_claim_agent_maintenance_upgrade(p_agent_id UUID)
RETURNS TABLE(
  job_id UUID, agent_id UUID, release_id TEXT, target_version TEXT, tool TEXT,
  architecture TEXT, sha256 TEXT, size_bytes BIGINT, signature TEXT,
  release_created_at TIMESTAMPTZ, from_version TEXT, status TEXT,
  job_created_at TIMESTAMPTZ, delivered_at TIMESTAMPTZ,
  staged_at TIMESTAMPTZ, activated_at TIMESTAMPTZ, completed_at TIMESTAMPTZ
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT (session_user='sentineledr-ingest'
          OR pg_has_role(session_user,'sentineledr-ingest','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='maintenance upgrade claim unauthorized';
  END IF;
  IF p_agent_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid maintenance upgrade claim';
  END IF;
  RETURN QUERY
  WITH selected AS MATERIALIZED (
    SELECT j.id FROM public.agent_maintenance_upgrade_jobs j
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
    WHERE j.agent_id=p_agent_id
      AND j.status IN ('pending','delivered','staged','activated')
      AND NOT EXISTS (SELECT 1 FROM public.agent_upgrade_jobs x
        WHERE x.agent_id=j.agent_id AND x.status IN ('pending','delivered','staged'))
      AND NOT EXISTS (SELECT 1 FROM public.agent_config_jobs x
        WHERE x.agent_id=j.agent_id AND x.status IN ('pending','delivered','staged'))
    ORDER BY j.created_at,j.id LIMIT 1 FOR UPDATE OF j
  ), delivered AS (
    UPDATE public.agent_maintenance_upgrade_jobs j
    SET status=CASE WHEN j.status='pending'
                    THEN 'delivered'::public.agent_maintenance_upgrade_status ELSE j.status END,
        delivered_at=COALESCE(j.delivered_at,now())
    FROM selected s WHERE j.id=s.id RETURNING j.*
  )
  SELECT j.id,j.agent_id,r.id,r.version,r.tool,r.architecture,r.sha256,r.size_bytes,
         r.signature,r.created_at,j.from_version,j.status::text,j.created_at,
         j.delivered_at,j.staged_at,j.activated_at,j.completed_at
  FROM delivered j JOIN public.agent_maintenance_releases r ON r.id=j.release_id;
END;
$$;
REVOKE ALL ON FUNCTION public.sentineledr_claim_agent_maintenance_upgrade(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_claim_agent_maintenance_upgrade(UUID)
  TO "sentineledr-ingest";

CREATE FUNCTION public.sentineledr_ack_agent_maintenance_upgrade(
  p_agent_id UUID,
  p_job_id UUID,
  p_status TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.agent_maintenance_upgrade_jobs%ROWTYPE;
BEGIN
  IF NOT (session_user='sentineledr-ingest'
          OR pg_has_role(session_user,'sentineledr-ingest','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='maintenance upgrade acknowledgement unauthorized';
  END IF;
  IF p_agent_id IS NULL OR p_job_id IS NULL
     OR p_status NOT IN ('staged','activated','succeeded','failed','rolled_back','execution_unknown') THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid maintenance upgrade acknowledgement';
  END IF;

  SELECT j.* INTO v_job
    FROM public.agent_maintenance_upgrade_jobs j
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
    (p_status='staged' AND v_job.status='delivered')
    OR (p_status='activated' AND v_job.status='staged')
    OR (p_status='succeeded' AND v_job.status='activated')
    OR (p_status='failed' AND v_job.status='delivered')
    OR (p_status='rolled_back' AND v_job.status IN ('staged','activated'))
    OR (p_status='execution_unknown'
        AND v_job.status IN ('delivered','staged','activated'))
  ) THEN
    RETURN FALSE;
  END IF;

  UPDATE public.agent_maintenance_upgrade_jobs SET
    status=p_status::public.agent_maintenance_upgrade_status,
    staged_at=CASE WHEN p_status='staged' THEN COALESCE(staged_at,now()) ELSE staged_at END,
    activated_at=CASE WHEN p_status='activated' THEN COALESCE(activated_at,now()) ELSE activated_at END,
    completed_at=CASE WHEN p_status IN ('succeeded','failed','rolled_back','execution_unknown')
                      THEN COALESCE(completed_at,now()) ELSE NULL END
   WHERE id=v_job.id;

  IF p_status IN ('succeeded','failed','rolled_back','execution_unknown') THEN
    INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
    VALUES(v_job.org_id,NULL,'agent_maintenance_upgrade.'||p_status,
      'agent_maintenance_upgrade',v_job.id::text,
      jsonb_build_object('version',1,'agent_id',v_job.agent_id::text,
        'release_id',v_job.release_id,'from_version',v_job.from_version,
        'target_version',v_job.target_version));
  END IF;
  RETURN TRUE;
END;
$$;
REVOKE ALL ON FUNCTION public.sentineledr_ack_agent_maintenance_upgrade(UUID,UUID,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_ack_agent_maintenance_upgrade(UUID,UUID,TEXT)
  TO "sentineledr-ingest";

GRANT SELECT,INSERT ON agent_maintenance_releases,agent_maintenance_upgrade_jobs
  TO "sentineledr-api";
GRANT SELECT ON agent_maintenance_releases,agent_maintenance_upgrade_jobs
  TO "sentineledr-ingest";
