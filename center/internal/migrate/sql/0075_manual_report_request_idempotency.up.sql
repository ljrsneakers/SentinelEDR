-- M4.326a: make manual report generation response-loss safe. A request UUID is
-- unique per organization and binds to one actor plus one canonical parameter
-- fingerprint. Scheduled reports deliberately remain outside this client keyspace.
ALTER TABLE public.reports
  ADD COLUMN request_id UUID,
  ADD COLUMN request_fingerprint TEXT;

ALTER TABLE public.reports
  ADD CONSTRAINT reports_request_identity_ck CHECK (
    (request_id IS NULL AND request_fingerprint IS NULL)
    OR
    (request_id IS NOT NULL AND request_fingerprint IS NOT NULL
      AND octet_length(request_fingerprint)=64
      AND request_fingerprint ~ '^[0-9a-f]{64}$')
  );

CREATE UNIQUE INDEX reports_org_request_uidx
  ON public.reports(org_id,request_id)
  WHERE request_id IS NOT NULL;

CREATE OR REPLACE FUNCTION public.sentineledr_save_report_with_audit(
  p_org_id UUID,
  p_actor_user_id UUID,
  p_generation_source TEXT,
  p_request_id UUID,
  p_request_fingerprint TEXT,
  p_server_id UUID,
  p_period_from TIMESTAMPTZ,
  p_period_to TIMESTAMPTZ,
  p_kind TEXT,
  p_format TEXT,
  p_content TEXT
)
RETURNS TABLE(
  report_id UUID,
  server_id UUID,
  period_from TIMESTAMPTZ,
  period_to TIMESTAMPTZ,
  kind TEXT,
  format TEXT,
  content TEXT,
  created_at TIMESTAMPTZ,
  inserted BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_report_id UUID;
  v_server_id UUID;
  v_period_from TIMESTAMPTZ;
  v_period_to TIMESTAMPTZ;
  v_kind TEXT;
  v_format TEXT;
  v_content TEXT;
  v_created_at TIMESTAMPTZ;
  v_existing_fingerprint TEXT;
BEGIN
  IF p_org_id IS NULL
     OR p_generation_source NOT IN ('manual','scheduled')
     OR p_kind <> 'security_summary'
     OR p_format NOT IN ('html','markdown')
     OR p_period_from IS NULL OR p_period_to IS NULL OR p_period_from >= p_period_to
     OR p_content IS NULL OR octet_length(p_content) > 1048576
     OR (p_generation_source='manual' AND
         (p_request_id IS NULL OR p_request_fingerprint IS NULL
          OR octet_length(p_request_fingerprint)<>64
          OR p_request_fingerprint !~ '^[0-9a-f]{64}$'))
     OR (p_generation_source='scheduled' AND
         (p_request_id IS NOT NULL OR p_request_fingerprint IS NOT NULL)) THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid report metadata';
  END IF;

  IF p_generation_source='manual' THEN
    IF p_actor_user_id IS NULL OR NOT (
      session_user='sentineledr-api'
      OR pg_has_role(session_user,'sentineledr-api','MEMBER')
    ) THEN
      RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='report actor unauthorized';
    END IF;
  ELSE
    IF p_actor_user_id IS NOT NULL OR NOT (
      session_user='sentineledr-worker'
      OR pg_has_role(session_user,'sentineledr-worker','MEMBER')
    ) THEN
      RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='report actor unauthorized';
    END IF;
  END IF;

  -- Keep M4.325a's organization serialization. It also makes the replay check
  -- and insert a single winner election across every API replica.
  PERFORM pg_advisory_xact_lock(hashtextextended(p_org_id::text,263));
  IF NOT EXISTS (SELECT 1 FROM public.organizations o WHERE o.id=p_org_id) THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid report metadata';
  END IF;
  IF p_server_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.servers s WHERE s.id=p_server_id AND s.org_id=p_org_id
  ) THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid report metadata';
  END IF;
  -- Report content is more sensitive than a comment. Replays therefore prove
  -- the current actor before any existing report can be returned.
  IF p_generation_source='manual' AND NOT EXISTS (
    SELECT 1 FROM public.users u
     WHERE u.id=p_actor_user_id AND u.org_id=p_org_id
       AND u.is_active AND u.deleted_at IS NULL
       AND u.role IN ('owner'::public.user_role_t,'admin'::public.user_role_t,'analyst'::public.user_role_t)
  ) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='report actor unauthorized';
  END IF;

  IF p_generation_source='manual' THEN
    SELECT r.id,r.server_id,r.period_from,r.period_to,r.kind,r.format,r.content,
           r.created_at,r.request_fingerprint
      INTO v_report_id,v_server_id,v_period_from,v_period_to,v_kind,v_format,
           v_content,v_created_at,v_existing_fingerprint
      FROM public.reports r
     WHERE r.org_id=p_org_id AND r.request_id=p_request_id;
    IF FOUND THEN
      IF v_existing_fingerprint IS DISTINCT FROM p_request_fingerprint THEN
        RAISE EXCEPTION USING ERRCODE='P4201', MESSAGE='report request conflict';
      END IF;
      RETURN QUERY SELECT v_report_id,v_server_id,v_period_from,v_period_to,v_kind,
                          v_format,v_content,v_created_at,FALSE;
      RETURN;
    END IF;
  END IF;

  INSERT INTO public.reports(
    org_id,request_id,request_fingerprint,server_id,period_from,period_to,kind,format,content)
  VALUES(
    p_org_id,p_request_id,p_request_fingerprint,p_server_id,p_period_from,p_period_to,p_kind,p_format,p_content)
  RETURNING reports.id,reports.server_id,reports.period_from,reports.period_to,reports.kind,
            reports.format,reports.content,reports.created_at
       INTO v_report_id,v_server_id,v_period_from,v_period_to,v_kind,v_format,v_content,v_created_at;

  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES(p_org_id,p_actor_user_id,'report.generated','report',v_report_id::text,
    jsonb_build_object('version',1,'generation_source',p_generation_source,
      'kind',p_kind,'format',p_format,'server_id',COALESCE(p_server_id::text,'')));

  RETURN QUERY SELECT v_report_id,v_server_id,v_period_from,v_period_to,v_kind,
                      v_format,v_content,v_created_at,TRUE;
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_save_report_with_audit(
  UUID,UUID,TEXT,UUID,TEXT,UUID,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_save_report_with_audit(
  UUID,UUID,TEXT,UUID,TEXT,UUID,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT,TEXT)
  TO "sentineledr-api","sentineledr-worker";

REVOKE ALL ON FUNCTION public.sentineledr_save_report_with_audit(
  UUID,UUID,TEXT,UUID,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT,TEXT)
  FROM PUBLIC,"sentineledr-api","sentineledr-worker";
DROP FUNCTION public.sentineledr_save_report_with_audit(
  UUID,UUID,TEXT,UUID,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT,TEXT);

