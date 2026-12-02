-- Web-issued first-install packages retain only the enrollment digest and a
-- bounded progress ledger. The credential-bearing .run is never stored.
CREATE TABLE public.agent_installers (
  id UUID PRIMARY KEY,
  org_id UUID NOT NULL REFERENCES public.organizations(id),
  requested_by UUID NOT NULL REFERENCES public.users(id),
  target_server_id UUID NOT NULL,
  token_id UUID NOT NULL REFERENCES public.api_tokens(id),
  expected_hostname TEXT NOT NULL,
  architecture TEXT NOT NULL,
  issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  CONSTRAINT fk_agent_installers_server_org FOREIGN KEY(target_server_id,org_id)
    REFERENCES public.servers(id,org_id),
  CONSTRAINT agent_installers_architecture_ck CHECK (architecture IN ('amd64','arm64')),
  CONSTRAINT agent_installers_hostname_ck CHECK (
    octet_length(expected_hostname) BETWEEN 1 AND 253
    AND expected_hostname=lower(expected_hostname)
    AND expected_hostname ~ '^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$'
    AND position('..' in expected_hostname)=0),
  CONSTRAINT agent_installers_expiry_ck CHECK (expires_at>issued_at),
  UNIQUE(target_server_id),
  UNIQUE(token_id),
  UNIQUE(org_id,expected_hostname)
);

CREATE INDEX ix_agent_installers_org_issued
  ON public.agent_installers(org_id,issued_at DESC,id DESC);

CREATE VIEW public.agent_installer_progress_v WITH (security_barrier=true) AS
SELECT i.id,i.org_id,i.target_server_id,t.redeemed_agent_id AS agent_id,
       i.expected_hostname,i.architecture,i.issued_at,i.expires_at,
       CASE
         WHEN t.redeemed_agent_id IS NULL AND i.expires_at<=now() THEN 'expired'
         WHEN t.redeemed_agent_id IS NULL THEN 'waiting_for_install'
         WHEN a.status='revoked' OR s.status='revoked' OR s.deleted_at IS NOT NULL THEN 'revoked'
         WHEN a.status='online' THEN 'online'
         ELSE 'enrolled'
       END AS status,
       a.last_heartbeat,a.enrolled_at
  FROM public.agent_installers i
  JOIN public.api_tokens t ON t.id=i.token_id AND t.org_id=i.org_id
  JOIN public.servers s ON s.id=i.target_server_id AND s.org_id=i.org_id
  LEFT JOIN public.agents a ON a.id=t.redeemed_agent_id AND a.org_id=i.org_id
    AND a.server_id=i.target_server_id;

CREATE FUNCTION public.sentineledr_issue_agent_installer(
  p_id UUID,p_org_id UUID,p_actor_id UUID,p_hostname TEXT,p_architecture TEXT,
  p_token_hash TEXT,p_expires_at TIMESTAMPTZ
)
RETURNS TABLE(installer_id UUID,server_id UUID,hostname TEXT,architecture TEXT,
              issued_at TIMESTAMPTZ,expires_at TIMESTAMPTZ,status TEXT)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_server_id UUID;
  v_token_id UUID;
BEGIN
  IF NOT (session_user='sentineledr-api'
          OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='installer issuance unauthorized';
  END IF;
  IF p_id IS NULL OR p_org_id IS NULL OR p_actor_id IS NULL OR p_hostname IS NULL
     OR p_hostname<>lower(p_hostname) OR octet_length(p_hostname) NOT BETWEEN 1 AND 253
     OR p_hostname !~ '^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$'
     OR position('..' in p_hostname)>0 OR p_architecture NOT IN ('amd64','arm64')
     OR p_token_hash !~ '^[0-9a-f]{64}$' OR p_expires_at<=now()
     OR p_expires_at>now()+interval '7 days' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid installer issuance';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_org_id::text||':'||p_hostname,374));
  IF NOT EXISTS (
    SELECT 1 FROM public.users u WHERE u.id=p_actor_id AND u.org_id=p_org_id
      AND u.role='owner' AND u.is_active AND u.deleted_at IS NULL
  ) THEN
    RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM public.agent_installers i
              WHERE i.org_id=p_org_id AND i.expected_hostname=p_hostname) THEN
    RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='installer target conflict';
  END IF;
  INSERT INTO public.servers(org_id,hostname,status)
    VALUES(p_org_id,p_hostname,'enrolling') RETURNING id INTO v_server_id;
  INSERT INTO public.api_tokens(org_id,name,token_hash,scopes,expires_at,
      expected_hostname,target_server_id,target_architecture)
    VALUES(p_org_id,'web-install-'||substr(p_token_hash,1,12),p_token_hash,
      ARRAY['enroll']::text[],p_expires_at,p_hostname,v_server_id,p_architecture)
    RETURNING id INTO v_token_id;
  INSERT INTO public.agent_installers(id,org_id,requested_by,target_server_id,token_id,
      expected_hostname,architecture,expires_at)
    VALUES(p_id,p_org_id,p_actor_id,v_server_id,v_token_id,p_hostname,p_architecture,p_expires_at);
  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
    VALUES(p_org_id,p_actor_id,'agent_installer.issued','agent_installer',p_id::text,
      jsonb_build_object('version',1,'server_id',v_server_id::text,
        'hostname',p_hostname,'architecture',p_architecture,
        'expires_at',to_char(p_expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')));
  RETURN QUERY
    SELECT i.id,i.target_server_id,i.expected_hostname,i.architecture,i.issued_at,
           i.expires_at,'waiting_for_install'::text
      FROM public.agent_installers i WHERE i.id=p_id;
END;
$$;

REVOKE ALL ON public.agent_installers FROM PUBLIC;
REVOKE ALL ON public.agent_installer_progress_v FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_issue_agent_installer(UUID,UUID,UUID,TEXT,TEXT,TEXT,TIMESTAMPTZ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_issue_agent_installer(UUID,UUID,UUID,TEXT,TEXT,TEXT,TIMESTAMPTZ)
  TO "sentineledr-api";
GRANT SELECT ON public.agent_installer_progress_v TO "sentineledr-api";
