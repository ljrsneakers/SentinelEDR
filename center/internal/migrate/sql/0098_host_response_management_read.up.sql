-- M4.379a: expose only the bounded management projection needed for the
-- authenticated two-step host-response UI.  The API role must not retain
-- direct SELECT access to the eligibility view because that view contains the
-- frozen relative path, PID and identity hashes used only by the SQL state
-- machine and the Agent wire boundary.

REVOKE ALL ON public.api_host_response_candidates FROM "sentineledr-api";

CREATE FUNCTION public.sentineledr_get_host_response_candidate(
  p_org_id UUID,
  p_event_id BIGINT
)
RETURNS TABLE (
  event_id BIGINT,
  server_id UUID,
  agent_id UUID,
  hostname TEXT,
  observed_at TIMESTAMPTZ,
  target_kind TEXT,
  action TEXT
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT (session_user='sentineledr-api'
          OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='host response candidate read unauthorized';
  END IF;
  IF p_org_id IS NULL OR p_event_id IS NULL OR p_event_id<=0 THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid host response candidate read';
  END IF;

  RETURN QUERY
  SELECT c.event_id,c.server_id,c.agent_id,s.hostname,c.created_at,c.target_kind,
         CASE c.target_kind
           WHEN 'file' THEN 'quarantine_file'
           WHEN 'process' THEN 'terminate_process'
         END
    FROM public.api_host_response_candidates c
    JOIN public.servers s ON s.id=c.server_id AND s.org_id=c.org_id
      AND s.deleted_at IS NULL AND s.status<>'revoked'
   WHERE c.org_id=p_org_id AND c.event_id=p_event_id
     AND octet_length(s.hostname) BETWEEN 1 AND 255
     AND s.hostname !~ '[[:cntrl:]]';
END;
$$;

CREATE FUNCTION public.sentineledr_get_host_response(
  p_org_id UUID,
  p_request_id UUID
)
RETURNS TABLE (
  id UUID,
  source_event_id BIGINT,
  server_id UUID,
  agent_id UUID,
  hostname TEXT,
  action TEXT,
  escalate BOOLEAN,
  status TEXT,
  created_at TIMESTAMPTZ,
  approval_expires_at TIMESTAMPTZ,
  approved_at TIMESTAMPTZ,
  delivered_at TIMESTAMPTZ,
  executing_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT (session_user='sentineledr-api'
          OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='host response read unauthorized';
  END IF;
  IF p_org_id IS NULL OR p_request_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid host response read';
  END IF;

  RETURN QUERY
  SELECT j.id,j.source_event_id,j.server_id,j.agent_id,s.hostname,j.action::text,
         j.escalate,j.status::text,j.created_at,j.approval_expires_at,
         j.approved_at,j.delivered_at,j.executing_at,j.completed_at
    FROM public.host_response_jobs j
    JOIN public.servers s ON s.id=j.server_id AND s.org_id=j.org_id
   WHERE j.org_id=p_org_id AND j.id=p_request_id
     AND octet_length(s.hostname) BETWEEN 1 AND 255
     AND s.hostname !~ '[[:cntrl:]]';
END;
$$;

-- Approval must prove the operator's exact hostname confirmation in the same
-- transaction that freezes the approved state.  The old three-argument entry
-- point is removed so the API role cannot bypass this proof.
REVOKE ALL ON FUNCTION public.sentineledr_approve_host_response(UUID,UUID,UUID) FROM "sentineledr-api";
DROP FUNCTION public.sentineledr_approve_host_response(UUID,UUID,UUID);

CREATE FUNCTION public.sentineledr_approve_host_response(
  p_org_id UUID,
  p_request_id UUID,
  p_actor_id UUID,
  p_confirm_hostname TEXT
)
RETURNS public.host_response_jobs
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.host_response_jobs%ROWTYPE;
  v_hostname TEXT;
BEGIN
  IF NOT (session_user='sentineledr-api'
          OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='host response approval unauthorized';
  END IF;
  IF p_org_id IS NULL OR p_request_id IS NULL OR p_actor_id IS NULL
     OR p_confirm_hostname IS NULL
     OR octet_length(p_confirm_hostname) NOT BETWEEN 1 AND 255
     OR p_confirm_hostname ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid host response approval';
  END IF;

  SELECT j.* INTO v_job
    FROM public.host_response_jobs j
    JOIN public.users actor ON actor.id=p_actor_id AND actor.org_id=j.org_id
      AND actor.role IN ('owner','admin') AND actor.is_active=true AND actor.deleted_at IS NULL
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
   WHERE j.id=p_request_id AND j.org_id=p_org_id
   FOR UPDATE OF j,s;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002', MESSAGE='host response request not found';
  END IF;
  SELECT s.hostname INTO STRICT v_hostname
    FROM public.servers s
   WHERE s.id=v_job.server_id AND s.org_id=v_job.org_id;
  IF v_hostname<>p_confirm_hostname THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='host response hostname confirmation mismatch';
  END IF;
  IF v_job.status='approved' AND v_job.approved_by=p_actor_id THEN RETURN v_job; END IF;
  IF v_job.status<>'prepared' THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='host response request is not preparable';
  END IF;
  IF v_job.approval_expires_at<=now() THEN
    UPDATE public.host_response_jobs SET status='expired',completed_at=now() WHERE id=v_job.id
      RETURNING * INTO v_job;
    RETURN v_job;
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(v_job.agent_id::text,378));
  IF EXISTS (SELECT 1 FROM public.host_response_jobs active
             WHERE active.agent_id=v_job.agent_id AND active.id<>v_job.id
               AND active.status IN ('approved','delivered','executing')) THEN
    RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='host response already active';
  END IF;
  UPDATE public.host_response_jobs
     SET status='approved',approved_by=p_actor_id,approved_at=now()
   WHERE id=v_job.id RETURNING * INTO v_job;
  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES(v_job.org_id,p_actor_id,'host_response.approved','host_response',v_job.id::text,
    jsonb_build_object('version',1,'host_action',v_job.action::text,
      'agent_id',v_job.agent_id::text));
  RETURN v_job;
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_get_host_response_candidate(UUID,BIGINT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_get_host_response(UUID,UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_approve_host_response(UUID,UUID,UUID,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_get_host_response_candidate(UUID,BIGINT)
  TO "sentineledr-api";
GRANT EXECUTE ON FUNCTION public.sentineledr_get_host_response(UUID,UUID)
  TO "sentineledr-api";
GRANT EXECUTE ON FUNCTION public.sentineledr_approve_host_response(UUID,UUID,UUID,TEXT)
  TO "sentineledr-api";
