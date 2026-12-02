-- M4.296a: persist a stable, non-secret key identity for every refresh family
-- and make active/next/previous rotation state PostgreSQL-authoritative.
-- Existing live families remain NULL legacy facts until a presented raw token
-- proves both its MAC key and the stored family digest during rotation.

CREATE TABLE IF NOT EXISTS public.refresh_key_identity (
  singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
  key_identity BYTEA NOT NULL CHECK (octet_length(key_identity)=32),
  previous_key_identity BYTEA,
  next_key_identity BYTEA,
  CHECK (previous_key_identity IS NULL OR octet_length(previous_key_identity)=32),
  CHECK (next_key_identity IS NULL OR octet_length(next_key_identity)=32),
  CHECK (NOT (previous_key_identity IS NOT NULL AND next_key_identity IS NOT NULL)),
  CHECK (previous_key_identity IS NULL OR previous_key_identity<>key_identity),
  CHECK (next_key_identity IS NULL OR next_key_identity<>key_identity)
);

ALTER TABLE public.user_sessions
  ADD COLUMN IF NOT EXISTS refresh_key_identity BYTEA;

ALTER TABLE public.user_sessions DROP CONSTRAINT IF EXISTS ck_user_sessions_refresh_state;
ALTER TABLE public.user_sessions ADD CONSTRAINT ck_user_sessions_refresh_state CHECK (
  (refresh_generation IS NULL AND refresh_current_hash IS NULL
    AND refresh_previous_hash IS NULL AND refresh_previous_valid_until IS NULL
    AND refresh_expires_at IS NULL AND refresh_csrf_hash IS NULL
    AND refresh_key_identity IS NULL)
  OR
  (session_kind='full'
    AND refresh_generation BETWEEN 1 AND 9007199254740991
    AND octet_length(refresh_current_hash)=32
    AND octet_length(refresh_csrf_hash)=32
    AND (refresh_key_identity IS NULL OR octet_length(refresh_key_identity)=32)
    AND refresh_expires_at >= expires_at
    AND (refresh_previous_hash IS NULL) = (refresh_previous_valid_until IS NULL)
    AND (refresh_previous_hash IS NULL OR octet_length(refresh_previous_hash)=32)
    AND (refresh_previous_valid_until IS NULL
      OR (refresh_previous_valid_until >= created_at AND refresh_previous_valid_until <= refresh_expires_at)))
);

CREATE OR REPLACE FUNCTION public.sentineledr_check_or_bind_refresh_keyring(
  p_active_identity BYTEA,p_other_identity BYTEA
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
  authority TIMESTAMPTZ;
  blocking_dependencies BOOLEAN;
  invalid_dependencies BOOLEAN;
BEGIN
  IF p_active_identity IS NULL OR octet_length(p_active_identity)<>32
     OR (p_other_identity IS NOT NULL AND
       (octet_length(p_other_identity)<>32 OR p_other_identity=p_active_identity)) THEN
    RETURN 0;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:refresh-key-identity',296));
  SELECT k.key_identity,k.previous_key_identity,k.next_key_identity
    INTO stored_active,stored_previous,stored_next
    FROM public.refresh_key_identity AS k WHERE k.singleton FOR UPDATE;
  IF NOT FOUND THEN
    INSERT INTO public.refresh_key_identity(singleton,key_identity,next_key_identity)
      VALUES(TRUE,p_active_identity,p_other_identity);
    RETURN 1;
  END IF;

  IF p_other_identity IS NOT NULL THEN
    IF stored_active=p_active_identity AND stored_previous IS NULL AND stored_next IS NULL THEN
      UPDATE public.refresh_key_identity SET next_key_identity=p_other_identity WHERE singleton;
      RETURN 1;
    END IF;
    IF stored_active=p_active_identity AND stored_previous IS NULL AND stored_next=p_other_identity THEN
      RETURN 1;
    END IF;
    IF stored_active=p_other_identity AND stored_previous IS NULL AND stored_next=p_active_identity THEN
      UPDATE public.refresh_key_identity
         SET key_identity=p_active_identity,previous_key_identity=p_other_identity,next_key_identity=NULL
       WHERE singleton;
      RETURN 1;
    END IF;
    IF stored_active=p_active_identity AND stored_previous=p_other_identity AND stored_next IS NULL THEN
      RETURN 1;
    END IF;
    RETURN 0;
  END IF;

  IF stored_active<>p_active_identity THEN RETURN 0; END IF;
  -- Single-key replicas may coexist during prepare, but cannot cancel next.
  IF stored_next IS NOT NULL THEN RETURN 1; END IF;
  IF stored_previous IS NULL THEN RETURN 1; END IF;

  authority := statement_timestamp();
  SELECT EXISTS (SELECT 1 FROM public.user_sessions AS us
    WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
      AND us.refresh_expires_at>authority
      AND us.refresh_key_identity IS NOT NULL
      AND us.refresh_key_identity<>stored_active
      AND us.refresh_key_identity<>stored_previous) INTO invalid_dependencies;
  IF invalid_dependencies THEN RETURN 0; END IF;
  SELECT EXISTS (SELECT 1 FROM public.user_sessions AS us
    WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
      AND us.refresh_expires_at>authority
      AND (us.refresh_key_identity=stored_previous OR us.refresh_key_identity IS NULL))
    INTO blocking_dependencies;
  IF blocking_dependencies THEN RETURN 0; END IF;
  UPDATE public.refresh_key_identity SET previous_key_identity=NULL WHERE singleton;
  RETURN 1;
END;
$$;

CREATE OR REPLACE FUNCTION public.sentineledr_refresh_active_key_identity_matches(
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
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:refresh-key-identity',296));
  SELECT EXISTS (SELECT 1 FROM public.refresh_key_identity AS k
    WHERE k.singleton AND k.key_identity=p_key_identity) INTO matched;
  RETURN matched;
END;
$$;

CREATE OR REPLACE FUNCTION public.sentineledr_refresh_key_identity_is_configured(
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
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:refresh-key-identity',296));
  SELECT EXISTS (SELECT 1 FROM public.refresh_key_identity AS k
    WHERE k.singleton AND (k.key_identity=p_key_identity OR k.previous_key_identity=p_key_identity))
    INTO matched;
  RETURN matched;
END;
$$;

CREATE OR REPLACE FUNCTION public.sentineledr_admin_refresh_key_retirement_status()
RETURNS TABLE(phase SMALLINT,previous_live_families BIGINT,unknown_live_families BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  stored_active BYTEA;
  stored_previous BYTEA;
  stored_next BYTEA;
  authority TIMESTAMPTZ;
  invalid_dependencies BOOLEAN;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:refresh-key-identity',296));
  SELECT k.key_identity,k.previous_key_identity,k.next_key_identity
    INTO stored_active,stored_previous,stored_next
    FROM public.refresh_key_identity AS k WHERE k.singleton;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  authority := statement_timestamp();
  IF stored_previous IS NULL THEN
    SELECT EXISTS (SELECT 1 FROM public.user_sessions AS us
      WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
        AND us.refresh_expires_at>authority AND us.refresh_key_identity IS NOT NULL
        AND us.refresh_key_identity<>stored_active) INTO invalid_dependencies;
    IF invalid_dependencies THEN
      RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
      RETURN;
    END IF;
    RETURN QUERY SELECT CASE WHEN stored_next IS NULL THEN 1 ELSE 2 END::SMALLINT,
      0::BIGINT,
      (SELECT count(*) FROM public.user_sessions AS us
        WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
          AND us.refresh_expires_at>authority AND us.refresh_key_identity IS NULL);
    RETURN;
  END IF;
  IF stored_next IS NOT NULL THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  SELECT EXISTS (SELECT 1 FROM public.user_sessions AS us
    WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
      AND us.refresh_expires_at>authority AND us.refresh_key_identity IS NOT NULL
      AND us.refresh_key_identity<>stored_active AND us.refresh_key_identity<>stored_previous)
    INTO invalid_dependencies;
  IF invalid_dependencies THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  RETURN QUERY SELECT 3::SMALLINT,
    (SELECT count(*) FROM public.user_sessions AS us
      WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
        AND us.refresh_expires_at>authority AND us.refresh_key_identity=stored_previous),
    (SELECT count(*) FROM public.user_sessions AS us
      WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
        AND us.refresh_expires_at>authority AND us.refresh_key_identity IS NULL);
END;
$$;

REVOKE ALL ON public.refresh_key_identity FROM PUBLIC;
REVOKE ALL ON public.refresh_key_identity FROM "sentineledr-api";
REVOKE ALL ON public.refresh_key_identity FROM "sentineledr-admin";
REVOKE ALL ON FUNCTION public.sentineledr_check_or_bind_refresh_keyring(BYTEA,BYTEA) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_refresh_active_key_identity_matches(BYTEA) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_refresh_key_identity_is_configured(BYTEA) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sentineledr_admin_refresh_key_retirement_status() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_check_or_bind_refresh_keyring(BYTEA,BYTEA)
  TO "sentineledr-api";
GRANT EXECUTE ON FUNCTION public.sentineledr_refresh_active_key_identity_matches(BYTEA)
  TO "sentineledr-api";
GRANT EXECUTE ON FUNCTION public.sentineledr_refresh_key_identity_is_configured(BYTEA)
  TO "sentineledr-api";
GRANT EXECUTE ON FUNCTION public.sentineledr_admin_refresh_key_retirement_status()
  TO "sentineledr-admin";
GRANT SELECT (refresh_key_identity) ON public.user_sessions TO "sentineledr-api";
GRANT INSERT (refresh_key_identity) ON public.user_sessions TO "sentineledr-api";
GRANT UPDATE (refresh_key_identity) ON public.user_sessions TO "sentineledr-api";
