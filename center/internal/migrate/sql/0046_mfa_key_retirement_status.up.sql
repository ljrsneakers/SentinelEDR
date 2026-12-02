-- M4.294a: give the out-of-band admin capability a read-only, global MFA
-- previous-key retirement readiness view. The function returns only a phase
-- and aggregate dependency counts; key identities, users and ciphertext never
-- cross the database boundary.

CREATE OR REPLACE FUNCTION public.sentineledr_admin_mfa_key_retirement_status()
RETURNS TABLE(phase SMALLINT,previous_totp BIGINT,previous_recovery_sets BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  stored_active BYTEA;
  stored_previous BYTEA;
  stored_next BYTEA;
  invalid_dependencies BOOLEAN;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  SELECT k.key_identity,k.previous_key_identity,k.next_key_identity
    INTO stored_active,stored_previous,stored_next
    FROM public.mfa_key_identity AS k WHERE k.singleton;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;

  IF stored_previous IS NULL THEN
    -- Before activation, and after finalization, every persisted dependency
    -- must still belong to the current active identity. Unknown/untagged facts
    -- make the global readiness result invalid instead of being hidden.
    SELECT EXISTS (SELECT 1 FROM public.users AS u
      WHERE (u.mfa_secret_ciphertext IS NOT NULL
             AND u.mfa_secret_key_identity IS DISTINCT FROM stored_active)
         OR (cardinality(u.mfa_recovery_hashes)>0
             AND u.mfa_recovery_key_identity IS DISTINCT FROM stored_active))
      INTO invalid_dependencies;
    IF invalid_dependencies THEN
      RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
      RETURN;
    END IF;
    IF stored_next IS NULL THEN
      RETURN QUERY SELECT 1::SMALLINT,0::BIGINT,0::BIGINT;
    ELSE
      RETURN QUERY SELECT 2::SMALLINT,0::BIGINT,0::BIGINT;
    END IF;
    RETURN;
  END IF;

  IF stored_next IS NOT NULL THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  SELECT EXISTS (SELECT 1 FROM public.users AS u
    WHERE (u.mfa_secret_ciphertext IS NOT NULL
           AND u.mfa_secret_key_identity<>stored_active
           AND u.mfa_secret_key_identity<>stored_previous)
       OR (cardinality(u.mfa_recovery_hashes)>0
           AND u.mfa_recovery_key_identity<>stored_active
           AND u.mfa_recovery_key_identity<>stored_previous)
       OR (u.mfa_secret_ciphertext IS NOT NULL AND u.mfa_secret_key_identity IS NULL)
       OR (cardinality(u.mfa_recovery_hashes)>0 AND u.mfa_recovery_key_identity IS NULL))
    INTO invalid_dependencies;
  IF invalid_dependencies THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  RETURN QUERY SELECT 3::SMALLINT,
    (SELECT count(*) FROM public.users AS u
      WHERE u.mfa_secret_ciphertext IS NOT NULL
        AND u.mfa_secret_key_identity=stored_previous),
    (SELECT count(*) FROM public.users AS u
      WHERE cardinality(u.mfa_recovery_hashes)>0
        AND u.mfa_recovery_key_identity=stored_previous);
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_admin_mfa_key_retirement_status() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_admin_mfa_key_retirement_status()
  TO "sentineledr-admin";
