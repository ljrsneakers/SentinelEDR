-- M4.272a: bounded refresh family state anchored to the M4.271 access-session sid.
-- The early 0002 refresh_tokens table was never wired and contains a different,
-- unsafe model. Refuse to reinterpret any unexpected legacy rows silently.

DO $$
BEGIN
  IF to_regclass('public.refresh_tokens') IS NOT NULL
     AND EXISTS (SELECT 1 FROM refresh_tokens) THEN
    RAISE EXCEPTION 'legacy refresh token rows require explicit offline disposition';
  END IF;
END
$$;

ALTER TABLE user_sessions
  ADD COLUMN IF NOT EXISTS refresh_generation BIGINT,
  ADD COLUMN IF NOT EXISTS refresh_current_hash BYTEA,
  ADD COLUMN IF NOT EXISTS refresh_previous_hash BYTEA,
  ADD COLUMN IF NOT EXISTS refresh_previous_valid_until TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS refresh_expires_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS refresh_csrf_hash BYTEA;

ALTER TABLE user_sessions DROP CONSTRAINT IF EXISTS ck_user_sessions_refresh_state;
ALTER TABLE user_sessions ADD CONSTRAINT ck_user_sessions_refresh_state CHECK (
  (refresh_generation IS NULL AND refresh_current_hash IS NULL
    AND refresh_previous_hash IS NULL AND refresh_previous_valid_until IS NULL
    AND refresh_expires_at IS NULL AND refresh_csrf_hash IS NULL)
  OR
  (session_kind='full'
    AND refresh_generation BETWEEN 1 AND 9007199254740991
    AND octet_length(refresh_current_hash)=32
    AND octet_length(refresh_csrf_hash)=32
    AND refresh_expires_at >= expires_at
    AND (refresh_previous_hash IS NULL) = (refresh_previous_valid_until IS NULL)
    AND (refresh_previous_hash IS NULL OR octet_length(refresh_previous_hash)=32)
    AND (refresh_previous_valid_until IS NULL
      OR (refresh_previous_valid_until >= created_at AND refresh_previous_valid_until <= refresh_expires_at)))
);

GRANT SELECT (refresh_generation,refresh_current_hash,refresh_previous_hash,
  refresh_previous_valid_until,refresh_expires_at,refresh_csrf_hash)
  ON user_sessions TO "sentineledr-api";
GRANT INSERT (refresh_generation,refresh_current_hash,refresh_previous_hash,
  refresh_previous_valid_until,refresh_expires_at,refresh_csrf_hash)
  ON user_sessions TO "sentineledr-api";
GRANT UPDATE (expires_at,revoked_at,refresh_generation,refresh_current_hash,
  refresh_previous_hash,refresh_previous_valid_until,refresh_expires_at,refresh_csrf_hash)
  ON user_sessions TO "sentineledr-api";

-- Keep the orphaned legacy table inaccessible to application identities.
REVOKE ALL ON refresh_tokens FROM "sentineledr-api";
