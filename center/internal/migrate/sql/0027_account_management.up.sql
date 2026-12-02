-- M4.262a: owner-only account directory and pure account creation.
-- The API receives only INSERT on users; role/status/password updates remain denied.
CREATE INDEX IF NOT EXISTS ix_users_org_created
  ON users(org_id,created_at DESC,id DESC)
  WHERE deleted_at IS NULL;

GRANT INSERT (org_id,username,password_hash,role,is_active) ON users TO "sentineledr-api";
