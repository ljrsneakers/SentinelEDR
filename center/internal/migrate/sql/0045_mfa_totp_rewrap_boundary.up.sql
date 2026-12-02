-- M4.293a: only an API replica holding the exact active+previous pair may
-- rewrap one TOTP ciphertext. Both the phase proof and row CAS share the 285
-- advisory transaction lock with 0044 activation/finalization.

CREATE INDEX IF NOT EXISTS ix_users_mfa_secret_key_identity
  ON public.users(mfa_secret_key_identity,id)
  WHERE mfa_secret_key_identity IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_users_mfa_recovery_key_identity
  ON public.users(mfa_recovery_key_identity,org_id)
  WHERE mfa_recovery_key_identity IS NOT NULL AND cardinality(mfa_recovery_hashes)>0;

CREATE OR REPLACE FUNCTION public.sentineledr_mfa_rewrap_progress(
  p_org_id UUID,
  p_target_identity BYTEA,
  p_source_identity BYTEA
)
RETURNS TABLE(phase SMALLINT,previous_totp BIGINT,previous_recovery_sets BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  stored_active BYTEA;
  stored_previous BYTEA;
  stored_next BYTEA;
BEGIN
  IF p_target_identity IS NULL OR octet_length(p_target_identity)<>32
     OR p_source_identity IS NULL OR octet_length(p_source_identity)<>32
     OR p_target_identity=p_source_identity THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  SELECT k.key_identity,k.previous_key_identity,k.next_key_identity
    INTO stored_active,stored_previous,stored_next
    FROM public.mfa_key_identity AS k WHERE k.singleton;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  IF stored_active=p_target_identity AND stored_previous IS NULL
     AND stored_next=p_source_identity THEN
    RETURN QUERY SELECT 1::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  IF stored_active IS DISTINCT FROM p_target_identity
     OR stored_previous IS DISTINCT FROM p_source_identity
     OR stored_next IS NOT NULL THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  RETURN QUERY SELECT 2::SMALLINT,
    (SELECT count(*) FROM public.users AS u
      WHERE u.mfa_secret_key_identity=p_source_identity
        AND (p_org_id IS NULL OR u.org_id=p_org_id)),
    (SELECT count(*) FROM public.users AS u
      WHERE u.mfa_recovery_key_identity=p_source_identity
        AND cardinality(u.mfa_recovery_hashes)>0
        AND (p_org_id IS NULL OR u.org_id=p_org_id));
END;
$$;

CREATE OR REPLACE FUNCTION public.sentineledr_rewrap_mfa_totp(
  p_org_id UUID,
  p_user_id UUID,
  p_old_ciphertext BYTEA,
  p_old_nonce BYTEA,
  p_source_identity BYTEA,
  p_new_ciphertext BYTEA,
  p_new_nonce BYTEA,
  p_target_identity BYTEA
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE changed BIGINT;
BEGIN
  IF p_org_id IS NULL OR p_user_id IS NULL
     OR p_old_ciphertext IS NULL OR octet_length(p_old_ciphertext)<>36
     OR p_old_nonce IS NULL OR octet_length(p_old_nonce)<>12
     OR p_source_identity IS NULL OR octet_length(p_source_identity)<>32
     OR p_new_ciphertext IS NULL OR octet_length(p_new_ciphertext)<>36
     OR p_new_nonce IS NULL OR octet_length(p_new_nonce)<>12
     OR p_target_identity IS NULL OR octet_length(p_target_identity)<>32
     OR p_source_identity=p_target_identity THEN
    RETURN FALSE;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  IF NOT EXISTS (SELECT 1 FROM public.mfa_key_identity AS k
    WHERE k.singleton AND k.key_identity=p_target_identity
      AND k.previous_key_identity=p_source_identity AND k.next_key_identity IS NULL) THEN
    RETURN FALSE;
  END IF;
  UPDATE public.users AS u
     SET mfa_secret_ciphertext=p_new_ciphertext,
         mfa_secret_nonce=p_new_nonce,
         mfa_secret_key_identity=p_target_identity
   WHERE u.org_id=p_org_id AND u.id=p_user_id
     AND u.mfa_secret_ciphertext=p_old_ciphertext
     AND u.mfa_secret_nonce=p_old_nonce
     AND u.mfa_secret_key_identity=p_source_identity;
  GET DIAGNOSTICS changed = ROW_COUNT;
  RETURN changed=1;
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_mfa_rewrap_progress(UUID,BYTEA,BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_mfa_rewrap_progress(UUID,BYTEA,BYTEA)
  TO "sentineledr-api";
REVOKE ALL ON FUNCTION public.sentineledr_rewrap_mfa_totp(
  UUID,UUID,BYTEA,BYTEA,BYTEA,BYTEA,BYTEA,BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_rewrap_mfa_totp(
  UUID,UUID,BYTEA,BYTEA,BYTEA,BYTEA,BYTEA,BYTEA) TO "sentineledr-api";
