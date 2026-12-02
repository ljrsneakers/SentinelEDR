-- Atomically claim pending control jobs without granting ingest generic UPDATE
-- authority over either ledger.

CREATE FUNCTION public.sentineledr_claim_agent_upgrade(p_agent_id UUID)
RETURNS TABLE(
  job_id UUID, agent_id UUID, release_id TEXT, target_version TEXT,
  architecture TEXT, sha256 TEXT, size_bytes BIGINT, signature TEXT,
  release_created_at TIMESTAMPTZ, from_version TEXT, status TEXT,
  job_created_at TIMESTAMPTZ, delivered_at TIMESTAMPTZ,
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
        delivered_at=COALESCE(j.delivered_at,now())
    FROM selected s WHERE j.id=s.id RETURNING j.*
  )
  SELECT j.id,j.agent_id,r.id,r.version,r.architecture,r.sha256,r.size_bytes,
         r.signature,r.created_at,j.from_version,j.status::text,j.created_at,
         j.delivered_at,j.staged_at,j.completed_at
  FROM delivered j JOIN public.agent_releases r ON r.id=j.release_id;
END;
$$;
REVOKE ALL ON FUNCTION public.sentineledr_claim_agent_upgrade(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_claim_agent_upgrade(UUID) TO "sentineledr-ingest";

CREATE FUNCTION public.sentineledr_claim_agent_config(p_agent_id UUID)
RETURNS TABLE(
  job_id UUID, agent_id UUID, config_id TEXT, target_revision BIGINT,
  sha256 TEXT, size_bytes BIGINT, signature TEXT,
  config_created_at TIMESTAMPTZ, from_revision BIGINT, status TEXT,
  job_created_at TIMESTAMPTZ, delivered_at TIMESTAMPTZ,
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
    ORDER BY j.created_at,j.id LIMIT 1 FOR UPDATE OF j
  ), delivered AS (
    UPDATE public.agent_config_jobs j
    SET status=CASE WHEN j.status='pending'
                    THEN 'delivered'::public.agent_config_status ELSE j.status END,
        delivered_at=COALESCE(j.delivered_at,now())
    FROM selected s WHERE j.id=s.id RETURNING j.*
  )
  SELECT j.id,j.agent_id,c.id,c.revision,c.sha256,c.size_bytes,c.signature,
         c.created_at,j.from_revision,j.status::text,j.created_at,
         j.delivered_at,j.staged_at,j.completed_at
  FROM delivered j JOIN public.agent_config_bundles c ON c.id=j.config_id;
END;
$$;
REVOKE ALL ON FUNCTION public.sentineledr_claim_agent_config(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_claim_agent_config(UUID) TO "sentineledr-ingest";
