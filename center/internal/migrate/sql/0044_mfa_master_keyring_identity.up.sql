-- M4.292a: establish a stable active/next/previous MFA keyring identity state,
-- persist the exact key identity for each encrypted TOTP secret and recovery
-- hash set, and fence all new key-bearing writes against the database current
-- active identity. This migration does not attempt to transform recovery HMACs.

ALTER TABLE public.mfa_key_identity
  ADD COLUMN IF NOT EXISTS previous_key_identity BYTEA,
  ADD COLUMN IF NOT EXISTS next_key_identity BYTEA;

ALTER TABLE public.mfa_key_identity
  DROP CONSTRAINT IF EXISTS ck_mfa_key_identity_keyring;
ALTER TABLE public.mfa_key_identity
  ADD CONSTRAINT ck_mfa_key_identity_keyring CHECK (
    (previous_key_identity IS NULL OR octet_length(previous_key_identity)=32)
    AND (next_key_identity IS NULL OR octet_length(next_key_identity)=32)
    AND NOT (previous_key_identity IS NOT NULL AND next_key_identity IS NOT NULL)
    AND (previous_key_identity IS NULL OR previous_key_identity<>key_identity)
    AND (next_key_identity IS NULL OR next_key_identity<>key_identity)
  );

ALTER TABLE public.users
  ADD COLUMN IF NOT EXISTS mfa_secret_key_identity BYTEA,
  ADD COLUMN IF NOT EXISTS mfa_recovery_key_identity BYTEA;

-- A database that has already completed M4.285a has an unambiguous current
-- identity, so existing material can be tagged without opening any secret.
UPDATE public.users AS u
   SET mfa_secret_key_identity=k.key_identity
  FROM public.mfa_key_identity AS k
 WHERE k.singleton AND u.mfa_secret_ciphertext IS NOT NULL
   AND u.mfa_secret_key_identity IS NULL;
UPDATE public.users AS u
   SET mfa_recovery_key_identity=k.key_identity
  FROM public.mfa_key_identity AS k
 WHERE k.singleton AND cardinality(u.mfa_recovery_hashes)>0
   AND u.mfa_recovery_key_identity IS NULL;

-- A pre-M4.285 database may still have material before its first successful
-- proof. NULL tags are therefore a constrained legacy state. The new API
-- refuses to use them; successful proof in the keyring function below fills
-- them atomically with the identity it just authenticated.
ALTER TABLE public.users DROP CONSTRAINT IF EXISTS ck_users_mfa_state;
ALTER TABLE public.users ADD CONSTRAINT ck_users_mfa_state CHECK (
  (mfa_secret_ciphertext IS NULL)=(mfa_secret_nonce IS NULL)
  AND (mfa_secret_ciphertext IS NOT NULL OR mfa_secret_key_identity IS NULL)
  AND (mfa_secret_ciphertext IS NULL OR octet_length(mfa_secret_ciphertext)=36)
  AND (mfa_secret_nonce IS NULL OR octet_length(mfa_secret_nonce)=12)
  AND (mfa_secret_key_identity IS NULL OR octet_length(mfa_secret_key_identity)=32)
  AND (mfa_recovery_key_identity IS NULL OR octet_length(mfa_recovery_key_identity)=32)
  AND (cardinality(mfa_recovery_hashes)>0 OR mfa_recovery_key_identity IS NULL)
  AND cardinality(mfa_recovery_hashes) BETWEEN 0 AND 8
  AND mfa_last_totp_counter>=-1
  AND ((mfa_enabled AND mfa_secret_ciphertext IS NOT NULL AND mfa_enabled_at IS NOT NULL
        AND mfa_pending_expires_at IS NULL)
    OR (NOT mfa_enabled AND mfa_enabled_at IS NULL
        AND cardinality(mfa_recovery_hashes)=0 AND mfa_last_totp_counter=-1
        AND ((mfa_secret_ciphertext IS NULL AND mfa_pending_expires_at IS NULL)
          OR (mfa_secret_ciphertext IS NOT NULL AND mfa_pending_expires_at IS NOT NULL
              AND isfinite(mfa_pending_expires_at)))))
);

CREATE OR REPLACE FUNCTION public.sentineledr_check_or_bind_mfa_keyring(
  p_active_identity BYTEA,
  p_other_identity BYTEA,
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
  stored_active BYTEA;
  stored_previous BYTEA;
  stored_next BYTEA;
  has_mfa_material BOOLEAN;
  proof_complete BOOLEAN;
  old_dependencies BOOLEAN;
BEGIN
  IF p_active_identity IS NULL OR octet_length(p_active_identity)<>32
     OR (p_other_identity IS NOT NULL AND
       (octet_length(p_other_identity)<>32 OR p_other_identity=p_active_identity)) THEN
    RETURN 0;
  END IF;
  proof_complete := p_proof_org_id IS NOT NULL AND p_proof_user_id IS NOT NULL
    AND p_proof_ciphertext IS NOT NULL AND p_proof_nonce IS NOT NULL;
  IF proof_complete IS DISTINCT FROM (p_proof_org_id IS NOT NULL OR p_proof_user_id IS NOT NULL
    OR p_proof_ciphertext IS NOT NULL OR p_proof_nonce IS NOT NULL) THEN
    RETURN 0;
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  SELECT k.key_identity,k.previous_key_identity,k.next_key_identity
    INTO stored_active,stored_previous,stored_next
    FROM public.mfa_key_identity AS k WHERE k.singleton FOR UPDATE;
  IF NOT FOUND THEN
    SELECT EXISTS (SELECT 1 FROM public.users AS u
      WHERE u.mfa_enabled OR u.mfa_enabled_at IS NOT NULL
         OR u.mfa_secret_ciphertext IS NOT NULL OR u.mfa_secret_nonce IS NOT NULL
         OR u.mfa_pending_expires_at IS NOT NULL OR u.mfa_last_totp_counter<>-1
         OR cardinality(u.mfa_recovery_hashes)>0) INTO has_mfa_material;
    IF has_mfa_material AND NOT (proof_complete
      AND octet_length(p_proof_ciphertext)=36 AND octet_length(p_proof_nonce)=12
      AND EXISTS (SELECT 1 FROM public.users AS u
        WHERE u.org_id=p_proof_org_id AND u.id=p_proof_user_id
          AND u.mfa_secret_ciphertext=p_proof_ciphertext
          AND u.mfa_secret_nonce=p_proof_nonce)) THEN
      RETURN 2;
    END IF;
    INSERT INTO public.mfa_key_identity(singleton,key_identity,next_key_identity)
      VALUES(TRUE,p_active_identity,p_other_identity);
    UPDATE public.users SET mfa_secret_key_identity=p_active_identity
      WHERE mfa_secret_ciphertext IS NOT NULL AND mfa_secret_key_identity IS NULL;
    UPDATE public.users SET mfa_recovery_key_identity=p_active_identity
      WHERE cardinality(mfa_recovery_hashes)>0 AND mfa_recovery_key_identity IS NULL;
    RETURN 1;
  END IF;

  -- Once an identity exists, untagged material is not silently adopted by an
  -- arbitrary later replica. It indicates owner/direct-SQL drift and closes startup.
  IF EXISTS (SELECT 1 FROM public.users AS u
    WHERE (u.mfa_secret_ciphertext IS NOT NULL AND u.mfa_secret_key_identity IS NULL)
       OR (cardinality(u.mfa_recovery_hashes)>0 AND u.mfa_recovery_key_identity IS NULL)) THEN
    RETURN 0;
  END IF;

  IF p_other_identity IS NOT NULL THEN
    -- Prepare: old remains current, the second configured key becomes next.
    IF stored_active=p_active_identity AND stored_previous IS NULL AND stored_next IS NULL THEN
      UPDATE public.mfa_key_identity SET next_key_identity=p_other_identity WHERE singleton;
      RETURN 1;
    END IF;
    IF stored_active=p_active_identity AND stored_previous IS NULL AND stored_next=p_other_identity THEN
      RETURN 1;
    END IF;
    -- Activate: only a previously prepared next identity may become current.
    IF stored_active=p_other_identity AND stored_previous IS NULL AND stored_next=p_active_identity THEN
      UPDATE public.mfa_key_identity
         SET key_identity=p_active_identity,previous_key_identity=p_other_identity,next_key_identity=NULL
       WHERE singleton;
      RETURN 1;
    END IF;
    IF stored_active=p_active_identity AND stored_previous=p_other_identity AND stored_next IS NULL THEN
      RETURN 1;
    END IF;
    RETURN 0;
  END IF;

  IF stored_active<>p_active_identity THEN
    RETURN 0;
  END IF;
  -- A prepare rollout may overlap older single-key replicas. Their absence of
  -- p_other_identity must not cancel the operator-owned transition.
  IF stored_next IS NOT NULL THEN
    RETURN 1;
  END IF;
  IF stored_previous IS NULL THEN
    RETURN 1;
  END IF;
  SELECT EXISTS (SELECT 1 FROM public.users AS u
    WHERE u.mfa_secret_key_identity=stored_previous
       OR (u.mfa_recovery_key_identity=stored_previous AND cardinality(u.mfa_recovery_hashes)>0))
    INTO old_dependencies;
  IF old_dependencies THEN
    RETURN 0;
  END IF;
  UPDATE public.mfa_key_identity SET previous_key_identity=NULL WHERE singleton;
  RETURN 1;
END;
$$;

-- Every setup/confirm/regenerate write calls this inside its own statement or
-- transaction. The same advisory lock serializes it with activate/finalize, so
-- an already-running old-active replica cannot create a new old dependency.
CREATE OR REPLACE FUNCTION public.sentineledr_mfa_active_key_identity_matches(
  p_key_identity BYTEA
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE matched BOOLEAN;
BEGIN
  IF p_key_identity IS NULL OR octet_length(p_key_identity)<>32 THEN RETURN FALSE; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  SELECT EXISTS (SELECT 1 FROM public.mfa_key_identity AS k
    WHERE k.singleton AND k.key_identity=p_key_identity) INTO matched;
  RETURN matched;
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_check_or_bind_mfa_keyring(
  BYTEA,BYTEA,UUID,UUID,BYTEA,BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_check_or_bind_mfa_keyring(
  BYTEA,BYTEA,UUID,UUID,BYTEA,BYTEA) TO "sentineledr-api";
REVOKE ALL ON FUNCTION public.sentineledr_mfa_active_key_identity_matches(BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_mfa_active_key_identity_matches(BYTEA)
  TO "sentineledr-api";

GRANT SELECT (mfa_secret_key_identity,mfa_recovery_key_identity) ON public.users TO "sentineledr-api";
GRANT UPDATE (mfa_secret_key_identity,mfa_recovery_key_identity) ON public.users TO "sentineledr-api";

-- Reinstall existing maintenance/disaster-recovery functions so clearing MFA
-- material also clears its stable identities after the new CHECK is active.
CREATE OR REPLACE FUNCTION public.sentineledr_sweep_expired_mfa_pending()
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE cleared_count BIGINT;
BEGIN
  WITH candidates AS MATERIALIZED (
    SELECT u.id,u.mfa_pending_expires_at FROM public.users AS u
     WHERE NOT u.mfa_enabled AND u.mfa_pending_expires_at IS NOT NULL
       AND u.mfa_pending_expires_at<=statement_timestamp()
     ORDER BY u.mfa_pending_expires_at,u.id LIMIT 256 FOR UPDATE SKIP LOCKED
  ), cleared AS (
    UPDATE public.users AS u
       SET mfa_secret_ciphertext=NULL,mfa_secret_nonce=NULL,
           mfa_secret_key_identity=NULL,mfa_pending_expires_at=NULL
      FROM candidates AS c
     WHERE u.id=c.id AND NOT u.mfa_enabled
       AND u.mfa_pending_expires_at=c.mfa_pending_expires_at
       AND u.mfa_pending_expires_at<=statement_timestamp()
    RETURNING u.id
  ) SELECT count(*) INTO cleared_count FROM cleared;
  RETURN cleared_count;
END;
$$;

CREATE OR REPLACE FUNCTION public.sentineledr_admin_reset_user_mfa(
  p_org_id UUID,p_username TEXT,p_approved BOOLEAN
)
RETURNS TABLE(user_id UUID,auth_version BIGINT,changed BOOLEAN)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  target_id UUID;
  target_version BIGINT;
  target_mfa_enabled BOOLEAN;
  replay_ok BOOLEAN;
BEGIN
  IF p_org_id IS NULL OR p_username IS NULL OR p_approved IS DISTINCT FROM TRUE
     OR octet_length(p_username) NOT BETWEEN 1 AND 4096 THEN
    RAISE EXCEPTION 'invalid MFA disaster recovery request' USING ERRCODE='22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_org_id::text,263));
  SELECT u.id,u.auth_version,u.mfa_enabled INTO target_id,target_version,target_mfa_enabled
    FROM public.users AS u WHERE u.org_id=p_org_id AND lower(u.username)=lower(p_username)
      AND u.role='owner'::public.user_role_t AND u.is_active AND u.deleted_at IS NULL
    FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'MFA disaster recovery target unavailable' USING ERRCODE='P0002';
  END IF;
  IF NOT target_mfa_enabled THEN
    SELECT EXISTS (SELECT 1 FROM public.audit_logs AS a
      WHERE a.org_id=p_org_id AND a.user_id IS NULL AND a.action='user.mfa_reset'
        AND a.target_type='user' AND a.target_id=target_id::text
        AND a.detail->>'auth_version'=target_version::text
        AND a.detail->>'method'='adminctl_disaster_recovery') INTO replay_ok;
    IF NOT replay_ok THEN
      RAISE EXCEPTION 'MFA is not enabled for disaster recovery' USING ERRCODE='P0001';
    END IF;
    RETURN QUERY SELECT target_id,target_version,FALSE;
    RETURN;
  END IF;
  UPDATE public.users AS u SET
    mfa_enabled=FALSE,mfa_enabled_at=NULL,mfa_secret_ciphertext=NULL,mfa_secret_nonce=NULL,
    mfa_secret_key_identity=NULL,mfa_pending_expires_at=NULL,mfa_last_totp_counter=-1,
    mfa_recovery_hashes='{}'::bytea[],mfa_recovery_key_identity=NULL
   WHERE u.id=target_id AND u.org_id=p_org_id AND u.auth_version=target_version
     AND u.mfa_enabled AND u.role='owner'::public.user_role_t
     AND u.is_active AND u.deleted_at IS NULL
  RETURNING u.auth_version INTO target_version;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'MFA disaster recovery target changed' USING ERRCODE='40001';
  END IF;
  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES(p_org_id,NULL,'user.mfa_reset','user',target_id::text,
    jsonb_build_object('auth_version',target_version,'method','adminctl_disaster_recovery'));
  RETURN QUERY SELECT target_id,target_version,TRUE;
END;
$$;
