-- M4.297a: repair the adminctl MFA disaster-recovery replay branch without
-- changing its authorization or mutation semantics. PostgreSQL exposes OUT
-- parameters as PL/pgSQL variables, so the old target_id local conflicted with
-- both the returned column and audit_logs.target_id on a completed replay.

CREATE OR REPLACE FUNCTION public.sentineledr_admin_reset_user_mfa(
  p_org_id UUID,
  p_username TEXT,
  p_approved BOOLEAN
)
RETURNS TABLE(user_id UUID, auth_version BIGINT, changed BOOLEAN)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_target_id UUID;
  v_target_version BIGINT;
  v_target_mfa_enabled BOOLEAN;
  v_replay_ok BOOLEAN;
BEGIN
  IF p_org_id IS NULL OR p_username IS NULL OR p_approved IS DISTINCT FROM TRUE
     OR octet_length(p_username) NOT BETWEEN 1 AND 4096 THEN
    RAISE EXCEPTION 'invalid MFA disaster recovery request' USING ERRCODE='22023';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(p_org_id::text,263));
  SELECT u.id,u.auth_version,u.mfa_enabled
    INTO v_target_id,v_target_version,v_target_mfa_enabled
    FROM public.users AS u
   WHERE u.org_id=p_org_id AND lower(u.username)=lower(p_username)
     AND u.role='owner'::public.user_role_t AND u.is_active AND u.deleted_at IS NULL
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'MFA disaster recovery target unavailable' USING ERRCODE='P0002';
  END IF;

  IF NOT v_target_mfa_enabled THEN
    SELECT EXISTS (
      SELECT 1
        FROM public.audit_logs AS a
       WHERE a.org_id=p_org_id AND a.user_id IS NULL AND a.action='user.mfa_reset'
         AND a.target_type='user' AND a.target_id=v_target_id::text
         AND a.detail->>'auth_version'=v_target_version::text
         AND a.detail->>'method'='adminctl_disaster_recovery'
    ) INTO v_replay_ok;
    IF NOT v_replay_ok THEN
      RAISE EXCEPTION 'MFA is not enabled for disaster recovery' USING ERRCODE='P0001';
    END IF;
    RETURN QUERY SELECT v_target_id,v_target_version,FALSE;
    RETURN;
  END IF;

  UPDATE public.users AS u SET
    mfa_enabled=FALSE,mfa_enabled_at=NULL,mfa_secret_ciphertext=NULL,mfa_secret_nonce=NULL,
    mfa_secret_key_identity=NULL,mfa_pending_expires_at=NULL,mfa_last_totp_counter=-1,
    mfa_recovery_hashes='{}'::bytea[],mfa_recovery_key_identity=NULL
   WHERE u.id=v_target_id AND u.org_id=p_org_id AND u.auth_version=v_target_version
     AND u.mfa_enabled AND u.role='owner'::public.user_role_t
     AND u.is_active AND u.deleted_at IS NULL
  RETURNING u.auth_version INTO v_target_version;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'MFA disaster recovery target changed' USING ERRCODE='40001';
  END IF;

  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES(p_org_id,NULL,'user.mfa_reset','user',v_target_id::text,
    jsonb_build_object('auth_version',v_target_version,'method','adminctl_disaster_recovery'));
  RETURN QUERY SELECT v_target_id,v_target_version,TRUE;
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_admin_reset_user_mfa(UUID, TEXT, BOOLEAN) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_admin_reset_user_mfa(UUID, TEXT, BOOLEAN)
  TO "sentineledr-admin";
