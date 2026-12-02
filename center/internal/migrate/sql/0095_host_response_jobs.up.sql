-- M4.378a 第一子阶段：文件隔离与进程终止使用独立、不可借用 agent_commands 的
-- 状态机。表本身不授予任何业务角色；API 只能准备/批准，ingest 只能领取/确认。

CREATE TYPE public.host_response_status AS ENUM (
  'prepared','approved','delivered','executing',
  'succeeded','failed','stale','expired','execution_unknown'
);

CREATE TYPE public.host_response_action AS ENUM (
  'quarantine_file','terminate_process'
);

CREATE TABLE public.host_response_jobs (
  id                       UUID PRIMARY KEY,
  org_id                   UUID NOT NULL REFERENCES public.organizations(id),
  server_id                UUID NOT NULL,
  agent_id                 UUID NOT NULL,
  source_event_id          BIGINT NOT NULL CHECK (source_event_id > 0),
  source_event_created_at  TIMESTAMPTZ NOT NULL,
  action                   public.host_response_action NOT NULL,
  target_kind              TEXT NOT NULL CHECK (target_kind IN ('file','process')),
  root_id                  TEXT NOT NULL DEFAULT '',
  relative_path            TEXT NOT NULL DEFAULT '',
  file_device              TEXT NOT NULL DEFAULT '',
  file_inode               TEXT NOT NULL DEFAULT '',
  file_nlink               TEXT NOT NULL DEFAULT '',
  file_size                TEXT NOT NULL DEFAULT '',
  file_sha256              TEXT NOT NULL DEFAULT '',
  boot_id                  TEXT NOT NULL DEFAULT '',
  pid                      TEXT NOT NULL DEFAULT '',
  start_ticks              TEXT NOT NULL DEFAULT '',
  exe_device               TEXT NOT NULL DEFAULT '',
  exe_inode                TEXT NOT NULL DEFAULT '',
  uid                      TEXT NOT NULL DEFAULT '',
  escalate                 BOOLEAN NOT NULL DEFAULT false,
  status                   public.host_response_status NOT NULL DEFAULT 'prepared',
  prepared_by              UUID NOT NULL,
  approved_by              UUID,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  approval_expires_at      TIMESTAMPTZ NOT NULL,
  approved_at              TIMESTAMPTZ,
  delivered_at             TIMESTAMPTZ,
  executing_at             TIMESTAMPTZ,
  completed_at             TIMESTAMPTZ,
  CONSTRAINT fk_host_response_server_org FOREIGN KEY (server_id,org_id)
    REFERENCES public.servers(id,org_id),
  CONSTRAINT fk_host_response_agent_org FOREIGN KEY (agent_id,org_id)
    REFERENCES public.agents(id,org_id),
  CONSTRAINT fk_host_response_preparer_org FOREIGN KEY (prepared_by,org_id)
    REFERENCES public.users(id,org_id),
  CONSTRAINT fk_host_response_approver_org FOREIGN KEY (approved_by,org_id)
    REFERENCES public.users(id,org_id),
  CONSTRAINT host_response_approval_window_ck CHECK (
    approval_expires_at > created_at
    AND approval_expires_at <= created_at + interval '10 minutes'
  ),
  CONSTRAINT host_response_file_identity_ck CHECK (
    (target_kind='file' AND action='quarantine_file'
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
    (target_kind='process' AND action='terminate_process'
      AND root_id='' AND relative_path='' AND file_device='' AND file_inode=''
      AND file_nlink='' AND file_size='' AND file_sha256=''
      AND boot_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      AND pid ~ '^[1-9][0-9]{0,9}$'
      AND start_ticks ~ '^[1-9][0-9]{0,19}$'
      AND exe_device ~ '^[1-9][0-9]{0,19}$'
      AND exe_inode ~ '^[1-9][0-9]{0,19}$'
      AND uid ~ '^(0|[1-9][0-9]{0,9})$')
  ),
  CONSTRAINT host_response_state_time_ck CHECK (
    (status='prepared' AND approved_by IS NULL AND approved_at IS NULL
      AND delivered_at IS NULL AND executing_at IS NULL AND completed_at IS NULL)
    OR
    (status='approved' AND approved_by IS NOT NULL AND approved_at IS NOT NULL
      AND delivered_at IS NULL AND executing_at IS NULL AND completed_at IS NULL)
    OR
    (status='delivered' AND approved_by IS NOT NULL AND approved_at IS NOT NULL
      AND delivered_at IS NOT NULL AND executing_at IS NULL AND completed_at IS NULL)
    OR
    (status='executing' AND approved_by IS NOT NULL AND approved_at IS NOT NULL
      AND delivered_at IS NOT NULL AND executing_at IS NOT NULL AND completed_at IS NULL)
    OR
    (status IN ('succeeded','failed','stale','execution_unknown')
      AND approved_by IS NOT NULL AND approved_at IS NOT NULL
      AND delivered_at IS NOT NULL AND executing_at IS NOT NULL AND completed_at IS NOT NULL)
    OR
    (status='expired' AND delivered_at IS NULL AND executing_at IS NULL
      AND completed_at IS NOT NULL)
  )
);

CREATE UNIQUE INDEX ux_host_response_agent_active
  ON public.host_response_jobs(agent_id)
  WHERE status IN ('approved','delivered','executing');
CREATE INDEX ix_host_response_org_created
  ON public.host_response_jobs(org_id,created_at DESC,id DESC);
CREATE UNIQUE INDEX ux_host_response_source_active
  ON public.host_response_jobs(org_id,source_event_id,action)
  WHERE status IN ('prepared','approved','delivered','executing');

CREATE FUNCTION public.sentineledr_prepare_host_response(
  p_request_id UUID,
  p_org_id UUID,
  p_event_id BIGINT,
  p_actor_id UUID,
  p_action TEXT,
  p_escalate BOOLEAN,
  p_approval_ttl_seconds INTEGER
)
RETURNS public.host_response_jobs
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.host_response_jobs%ROWTYPE;
BEGIN
  IF NOT (session_user='sentineledr-api'
          OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='host response preparation unauthorized';
  END IF;
  IF p_request_id IS NULL OR p_org_id IS NULL OR p_event_id IS NULL OR p_event_id<=0
     OR p_actor_id IS NULL OR p_action NOT IN ('quarantine_file','terminate_process')
     OR p_escalate IS NULL OR p_approval_ttl_seconds NOT BETWEEN 1 AND 600 THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid host response preparation';
  END IF;

  SELECT j.* INTO v_job FROM public.host_response_jobs j WHERE j.id=p_request_id;
  IF FOUND THEN
    IF v_job.org_id=p_org_id AND v_job.source_event_id=p_event_id
       AND v_job.prepared_by=p_actor_id AND v_job.action::text=p_action
       AND v_job.escalate=p_escalate THEN
      RETURN v_job;
    END IF;
    RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='host response request collision';
  END IF;

  INSERT INTO public.host_response_jobs(
    id,org_id,server_id,agent_id,source_event_id,source_event_created_at,
    action,target_kind,root_id,relative_path,file_device,file_inode,file_nlink,
    file_size,file_sha256,boot_id,pid,start_ticks,exe_device,exe_inode,uid,
    escalate,prepared_by,approval_expires_at
  )
  SELECT p_request_id,c.org_id,c.server_id,c.agent_id,c.event_id,c.created_at,
         p_action::public.host_response_action,c.target_kind,
         c.root_id,c.relative_path,c.file_device,c.file_inode,c.file_nlink,
         c.file_size,c.file_sha256,c.boot_id,c.pid,c.start_ticks,c.exe_device,
         c.exe_inode,c.uid,p_escalate,p_actor_id,
         now()+make_interval(secs=>p_approval_ttl_seconds)
    FROM public.api_host_response_candidates c
    JOIN public.users actor ON actor.id=p_actor_id AND actor.org_id=c.org_id
      AND actor.role IN ('owner','admin') AND actor.is_active=true AND actor.deleted_at IS NULL
   WHERE c.org_id=p_org_id AND c.event_id=p_event_id
     AND ((p_action='quarantine_file' AND c.target_kind='file' AND NOT p_escalate)
       OR (p_action='terminate_process' AND c.target_kind='process'))
   RETURNING * INTO v_job;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002', MESSAGE='host response candidate not found';
  END IF;

  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES(v_job.org_id,p_actor_id,'host_response.prepared','host_response',v_job.id::text,
    jsonb_build_object('version',1,'host_action',v_job.action::text,
      'agent_id',v_job.agent_id::text));
  RETURN v_job;
END;
$$;

CREATE FUNCTION public.sentineledr_approve_host_response(
  p_org_id UUID,
  p_request_id UUID,
  p_actor_id UUID
)
RETURNS public.host_response_jobs
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.host_response_jobs%ROWTYPE;
BEGIN
  IF NOT (session_user='sentineledr-api'
          OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='host response approval unauthorized';
  END IF;
  IF p_org_id IS NULL OR p_request_id IS NULL OR p_actor_id IS NULL THEN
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
   FOR UPDATE OF j;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P0002', MESSAGE='host response request not found';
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

CREATE FUNCTION public.sentineledr_claim_host_response(p_agent_id UUID)
RETURNS SETOF public.host_response_jobs
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.host_response_jobs%ROWTYPE;
BEGIN
  IF NOT (session_user='sentineledr-ingest'
          OR pg_has_role(session_user,'sentineledr-ingest','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='host response claim unauthorized';
  END IF;
  IF p_agent_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid host response claim';
  END IF;

  UPDATE public.host_response_jobs j SET status='expired',completed_at=now()
   WHERE j.agent_id=p_agent_id AND j.status='approved'
     AND j.approval_expires_at<=now();

  SELECT j.* INTO v_job
    FROM public.host_response_jobs j
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
   WHERE j.agent_id=p_agent_id AND j.status IN ('approved','delivered','executing')
   ORDER BY j.approved_at,j.id LIMIT 1
   FOR UPDATE OF j;
  IF NOT FOUND THEN RETURN; END IF;
  IF v_job.status='approved' THEN
    UPDATE public.host_response_jobs
       SET status='delivered',delivered_at=now()
     WHERE id=v_job.id RETURNING * INTO v_job;
  END IF;
  RETURN NEXT v_job;
  RETURN;
END;
$$;

CREATE FUNCTION public.sentineledr_ack_host_response(
  p_agent_id UUID,
  p_request_id UUID,
  p_status TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_job public.host_response_jobs%ROWTYPE;
  v_terminal BOOLEAN;
BEGIN
  IF NOT (session_user='sentineledr-ingest'
          OR pg_has_role(session_user,'sentineledr-ingest','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='host response acknowledgement unauthorized';
  END IF;
  IF p_agent_id IS NULL OR p_request_id IS NULL
     OR p_status NOT IN ('executing','succeeded','failed','stale','execution_unknown') THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid host response acknowledgement';
  END IF;

  SELECT j.* INTO v_job
    FROM public.host_response_jobs j
    JOIN public.agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
    JOIN public.servers s ON s.id=a.server_id AND s.org_id=a.org_id
      AND s.status<>'revoked' AND s.deleted_at IS NULL
   WHERE j.id=p_request_id AND j.agent_id=p_agent_id
   FOR UPDATE OF j;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  IF v_job.status::text=p_status THEN RETURN TRUE; END IF;
  IF p_status='executing' AND v_job.status<>'delivered' THEN RETURN FALSE; END IF;
  v_terminal := p_status IN ('succeeded','failed','stale','execution_unknown');
  IF v_terminal AND v_job.status NOT IN ('delivered','executing') THEN RETURN FALSE; END IF;

  UPDATE public.host_response_jobs SET
    status=p_status::public.host_response_status,
    executing_at=COALESCE(executing_at,now()),
    completed_at=CASE WHEN v_terminal THEN now() ELSE NULL END
   WHERE id=v_job.id RETURNING * INTO v_job;
  IF v_terminal THEN
    INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
    VALUES(v_job.org_id,NULL,'host_response.'||p_status,'host_response',v_job.id::text,
      jsonb_build_object('version',1,'host_action',v_job.action::text,
        'agent_id',v_job.agent_id::text));
  END IF;
  RETURN TRUE;
END;
$$;

REVOKE ALL ON TABLE public.host_response_jobs FROM PUBLIC;
REVOKE ALL ON TABLE public.host_response_jobs FROM "sentineledr-api","sentineledr-ingest","sentineledr-worker";
REVOKE ALL ON FUNCTION public.sentineledr_prepare_host_response(UUID,UUID,BIGINT,UUID,TEXT,BOOLEAN,INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_approve_host_response(UUID,UUID,UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_claim_host_response(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_ack_host_response(UUID,UUID,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_prepare_host_response(UUID,UUID,BIGINT,UUID,TEXT,BOOLEAN,INTEGER)
  TO "sentineledr-api";
GRANT EXECUTE ON FUNCTION public.sentineledr_approve_host_response(UUID,UUID,UUID)
  TO "sentineledr-api";
GRANT EXECUTE ON FUNCTION public.sentineledr_claim_host_response(UUID)
  TO "sentineledr-ingest";
GRANT EXECUTE ON FUNCTION public.sentineledr_ack_host_response(UUID,UUID,TEXT)
  TO "sentineledr-ingest";
