-- M4.267a: a revocation generation lets the database advance auth_version
-- without granting the API direct UPDATE authority over auth_version.
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS session_generation BIGINT NOT NULL DEFAULT 0;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'ck_users_session_generation'
  ) THEN
    ALTER TABLE users ADD CONSTRAINT ck_users_session_generation
      CHECK (session_generation BETWEEN 0 AND 9007199254740990);
  END IF;
END $$;

CREATE OR REPLACE FUNCTION bump_user_auth_version()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF OLD.auth_version >= 9007199254740991 THEN
    RAISE EXCEPTION 'account authorization version exhausted' USING ERRCODE = '22003';
  END IF;
  NEW.auth_version := OLD.auth_version + 1;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_users_auth_version ON users;
CREATE TRIGGER trg_users_auth_version
BEFORE UPDATE OF password_hash, role, is_active, deleted_at, must_change_password, session_generation ON users
FOR EACH ROW
WHEN (
  OLD.password_hash IS DISTINCT FROM NEW.password_hash OR
  OLD.role IS DISTINCT FROM NEW.role OR
  OLD.is_active IS DISTINCT FROM NEW.is_active OR
  OLD.deleted_at IS DISTINCT FROM NEW.deleted_at OR
  OLD.must_change_password IS DISTINCT FROM NEW.must_change_password OR
  OLD.session_generation IS DISTINCT FROM NEW.session_generation
)
EXECUTE FUNCTION bump_user_auth_version();

GRANT UPDATE (session_generation) ON users TO "sentineledr-api";
