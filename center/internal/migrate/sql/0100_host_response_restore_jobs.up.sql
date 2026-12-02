-- M4.383a phase 2: a restore request may only descend from one succeeded
-- quarantine request. The management capability accepts UUIDs and a TTL only;
-- paths, hashes and local quarantine metadata stay inside the Agent ledger.

ALTER TABLE public.host_response_jobs
  ADD COLUMN quarantine_request_id UUID,
  ADD CONSTRAINT ux_host_response_id_org UNIQUE (id,org_id),
  ADD CONSTRAINT fk_host_response_quarantine_org
    FOREIGN KEY (quarantine_request_id,org_id)
    REFERENCES public.host_response_jobs(id,org_id);

ALTER TABLE public.host_response_jobs
  DROP CONSTRAINT host_response_file_identity_ck,
  ADD CONSTRAINT host_response_file_identity_ck CHECK (
    (target_kind='file' AND action='quarantine_file'
      AND quarantine_request_id IS NULL
      AND root_id ~ '^fim-[0-9a-f]{32}$'
      AND octet_length(relative_path) BETWEEN 1 AND 4096
      AND file_device ~ '^[1-9][0-9]{0,19}$'
      AND file_inode ~ '^[1-9][0-9]{0,19}$'
      AND file_nlink='1'
      AND file_size ~ '^(0|[1-9][0-9]{0,8})$'
      AND file_sha256 ~ '^[0-9a-f]{64}$'
      AND boot_id='' AND pid='' AND start_ticks=''
      AND exe_device='' AND exe_inode='' AND uid='' AND NOT escalate)
    OR
    (target_kind='file' AND action='restore_file'
      AND quarantine_request_id IS NOT NULL AND quarantine_request_id<>id
      AND root_id ~ '^fim-[0-9a-f]{32}$'
      AND relative_path='' AND file_device='' AND file_inode=''
      AND file_nlink='' AND file_size='' AND file_sha256=''
      AND boot_id='' AND pid='' AND start_ticks=''
      AND exe_device='' AND exe_inode='' AND uid='' AND NOT escalate)
    OR
    (target_kind='process' AND action='terminate_process'
      AND quarantine_request_id IS NULL
      AND root_id='' AND relative_path='' AND file_device='' AND file_inode=''
      AND file_nlink='' AND file_size='' AND file_sha256=''
      AND boot_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      AND pid ~ '^[1-9][0-9]{0,9}$'
      AND start_ticks ~ '^[1-9][0-9]{0,19}$'
      AND exe_device ~ '^[1-9][0-9]{0,19}$'
      AND exe_inode ~ '^[1-9][0-9]{0,19}$'
      AND uid ~ '^(0|[1-9][0-9]{0,9})$')
  );

CREATE UNIQUE INDEX ux_host_response_restore_source
  ON public.host_response_jobs(quarantine_request_id)
  WHERE action='restore_file';

CREATE FUNCTION public.sentineledr_prepare_host_restore(
  p_request_id UUID,
  p_org_id UUID,
  p_quarantine_request_id UUID,
  p_actor_id UUID,
  p_approval_ttl_seconds INTEGER
)
RETURNS public.host_response_jobs
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.host_response_jobs%ROWTYPE;
  v_source public.host_response_jobs%ROWTYPE;
BEGIN
  IF NOT (session_user='sentineledr-api'
          OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='host restore preparation unauthorized';
  END IF;
  IF p_request_id IS NULL OR p_org_id IS NULL OR p_quarantine_request_id IS NULL
     OR p_request_id=p_quarantine_request_id OR p_actor_id IS NULL
     OR p_approval_ttl_seconds NOT BETWEEN 1 AND 600 THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid host restore preparation';
  END IF;

  SELECT j.* INTO v_job FROM public.host_response_jobs j WHERE j.id=p_request_id;
  IF FOUND THEN
    IF v_job.org_id=p_org_id AND v_job.quarantine_request_id=p_quarantine_request_id
       AND v_job.prepared_by=p_actor_id AND v_job.action='restore_file' THEN
      RETURN v_job;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='host restore request collision';
  END IF;

  SELECT q.* INTO v_source
    FROM public.host_response_jobs q
    JOIN public.users actor ON actor.id=p_actor_id AND actor.org_id=q.org_id
      AND actor.role IN ('owner','admin') AND actor.is_active=true AND actor.deleted_at IS NULL
    JOIN public.agents a ON a.id=q.agent_id AND a.org_id=q.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
   WHERE q.id=p_quarantine_request_id AND q.org_id=p_org_id
     AND q.action='quarantine_file' AND q.status='succeeded'
     AND q.target_kind='file' AND q.quarantine_request_id IS NULL
   FOR UPDATE OF q,a,s;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002', MESSAGE='succeeded quarantine request not found';
  END IF;

  INSERT INTO public.host_response_jobs(
    id,org_id,server_id,agent_id,source_event_id,source_event_created_at,
    action,target_kind,root_id,quarantine_request_id,escalate,prepared_by,
    approval_expires_at
  ) VALUES (
    p_request_id,v_source.org_id,v_source.server_id,v_source.agent_id,
    v_source.source_event_id,v_source.source_event_created_at,
    'restore_file','file',v_source.root_id,v_source.id,false,p_actor_id,
    now()+make_interval(secs=>p_approval_ttl_seconds)
  ) RETURNING * INTO v_job;

  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES(v_job.org_id,p_actor_id,'host_response.prepared','host_response',v_job.id::text,
    jsonb_build_object('version',1,'host_action','restore_file',
      'agent_id',v_job.agent_id::text,'source_request_id',v_source.id::text));
  RETURN v_job;
END;
$$;

-- Replace the narrow status projection to expose only request linkage. The
-- browser still receives no frozen path, hash, process identity or local
-- quarantine ledger fields.
DROP FUNCTION public.sentineledr_get_host_response(UUID,UUID);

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
  completed_at TIMESTAMPTZ,
  source_request_id UUID,
  restore_request_id UUID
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
         j.approved_at,j.delivered_at,j.executing_at,j.completed_at,
         j.quarantine_request_id,restored.id
    FROM public.host_response_jobs j
    JOIN public.servers s ON s.id=j.server_id AND s.org_id=j.org_id
    LEFT JOIN public.host_response_jobs restored
      ON restored.quarantine_request_id=j.id AND restored.org_id=j.org_id
     AND restored.action='restore_file'
   WHERE j.org_id=p_org_id AND j.id=p_request_id
     AND octet_length(s.hostname) BETWEEN 1 AND 255
     AND s.hostname !~ '[[:cntrl:]]';
END;
$$;

REVOKE ALL ON TABLE public.host_response_jobs FROM PUBLIC;
REVOKE ALL ON TABLE public.host_response_jobs
  FROM "sentineledr-api","sentineledr-ingest","sentineledr-worker";
REVOKE ALL ON FUNCTION public.sentineledr_prepare_host_restore(UUID,UUID,UUID,UUID,INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_get_host_response(UUID,UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_prepare_host_restore(UUID,UUID,UUID,UUID,INTEGER)
  TO "sentineledr-api";
GRANT EXECUTE ON FUNCTION public.sentineledr_get_host_response(UUID,UUID)
  TO "sentineledr-api";
