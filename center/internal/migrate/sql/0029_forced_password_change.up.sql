-- M4.264a: owner-issued temporary passwords never become ordinary sessions.
-- Existing and adminctl-managed users keep their established final password.
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;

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
BEFORE UPDATE OF password_hash, role, is_active, deleted_at, must_change_password ON users
FOR EACH ROW
WHEN (
  OLD.password_hash IS DISTINCT FROM NEW.password_hash OR
  OLD.role IS DISTINCT FROM NEW.role OR
  OLD.is_active IS DISTINCT FROM NEW.is_active OR
  OLD.deleted_at IS DISTINCT FROM NEW.deleted_at OR
  OLD.must_change_password IS DISTINCT FROM NEW.must_change_password
)
EXECUTE FUNCTION bump_user_auth_version();

-- Creation can mark an initial password temporary and owner reset can replace
-- only the password/flag pair. Role, active state and auth_version remain under
-- their existing independent boundaries.
GRANT INSERT (must_change_password) ON users TO "sentineledr-api";
GRANT UPDATE (must_change_password) ON users TO "sentineledr-api";
