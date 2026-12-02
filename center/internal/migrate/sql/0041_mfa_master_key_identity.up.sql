-- M4.285a: bind the configured MFA master key's domain-separated, non-secret
-- identity before an API process starts serving. This prevents a replica with a
-- different but syntactically valid key from joining the pool.

CREATE TABLE IF NOT EXISTS public.mfa_key_identity (
  singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
  key_identity BYTEA NOT NULL CHECK (octet_length(key_identity)=32),
  bound_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp()
);

REVOKE ALL ON TABLE public.mfa_key_identity FROM PUBLIC;
REVOKE ALL ON TABLE public.mfa_key_identity FROM
  "sentineledr-ingest", "sentineledr-api", "sentineledr-worker",
  "sentineledr-admin", "sentineledr-replay", "sentineledr-retire";

CREATE OR REPLACE FUNCTION public.sentineledr_check_or_bind_mfa_key_identity(
  p_key_identity BYTEA,
  p_proof_org_id UUID,
  p_proof_user_id UUID,
  p_proof_ciphertext BYTEA,
  p_proof_nonce BYTEA
)
RETURNS SMALLINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  stored_identity BYTEA;
  has_mfa_material BOOLEAN;
  proof_complete BOOLEAN;
BEGIN
  IF p_key_identity IS NULL OR octet_length(p_key_identity) <> 32 THEN
    RETURN 0;
  END IF;
  proof_complete := p_proof_org_id IS NOT NULL
    AND p_proof_user_id IS NOT NULL
    AND p_proof_ciphertext IS NOT NULL
    AND p_proof_nonce IS NOT NULL;
  IF proof_complete IS DISTINCT FROM (
    p_proof_org_id IS NOT NULL
    OR p_proof_user_id IS NOT NULL
    OR p_proof_ciphertext IS NOT NULL
    OR p_proof_nonce IS NOT NULL
  ) THEN
    RETURN 0;
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  SELECT k.key_identity INTO stored_identity
    FROM public.mfa_key_identity AS k
   WHERE k.singleton
   FOR UPDATE;
  IF FOUND THEN
    IF stored_identity=p_key_identity THEN
      RETURN 1;
    END IF;
    RETURN 0;
  END IF;

  SELECT EXISTS (
    SELECT 1 FROM public.users AS u
     WHERE u.mfa_enabled
        OR u.mfa_enabled_at IS NOT NULL
        OR u.mfa_secret_ciphertext IS NOT NULL
        OR u.mfa_secret_nonce IS NOT NULL
        OR u.mfa_pending_expires_at IS NOT NULL
        OR u.mfa_last_totp_counter <> -1
        OR cardinality(u.mfa_recovery_hashes) > 0
  ) INTO has_mfa_material;

  IF NOT has_mfa_material THEN
    INSERT INTO public.mfa_key_identity(singleton,key_identity)
    VALUES(TRUE,p_key_identity);
    RETURN 1;
  END IF;

  IF proof_complete
     AND octet_length(p_proof_ciphertext)=36
     AND octet_length(p_proof_nonce)=12
     AND EXISTS (
       SELECT 1 FROM public.users AS u
        WHERE u.org_id=p_proof_org_id
          AND u.id=p_proof_user_id
          AND u.mfa_secret_ciphertext=p_proof_ciphertext
          AND u.mfa_secret_nonce=p_proof_nonce
     ) THEN
    INSERT INTO public.mfa_key_identity(singleton,key_identity)
    VALUES(TRUE,p_key_identity);
    RETURN 1;
  END IF;

  RETURN 2;
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_check_or_bind_mfa_key_identity(
  BYTEA,UUID,UUID,BYTEA,BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_check_or_bind_mfa_key_identity(
  BYTEA,UUID,UUID,BYTEA,BYTEA) TO "sentineledr-api";
