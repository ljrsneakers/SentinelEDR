-- M4.263a: version every authorization-bearing account mutation so an already
-- issued JWT can be rejected immediately by the protected-request guard.
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS auth_version BIGINT NOT NULL DEFAULT 1;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'ck_users_auth_version'
  ) THEN
    ALTER TABLE users ADD CONSTRAINT ck_users_auth_version
      CHECK (auth_version BETWEEN 1 AND 9007199254740991);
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
BEFORE UPDATE OF password_hash, role, is_active, deleted_at ON users
FOR EACH ROW
WHEN (
  OLD.password_hash IS DISTINCT FROM NEW.password_hash OR
  OLD.role IS DISTINCT FROM NEW.role OR
  OLD.is_active IS DISTINCT FROM NEW.is_active OR
  OLD.deleted_at IS DISTINCT FROM NEW.deleted_at
)
EXECUTE FUNCTION bump_user_auth_version();

-- Remote lifecycle management remains limited to role/active. The trigger owns
-- auth_version; the API cannot set or roll it back directly.
GRANT UPDATE (role, is_active) ON users TO "sentineledr-api";
