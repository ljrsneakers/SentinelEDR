-- M4.266a: owners page through deleted identities by immutable deletion
-- identity before restoring the same UUID. Existing column grants from
-- M4.263a-M4.265a are sufficient; this migration intentionally adds no wider
-- table privilege.
CREATE INDEX IF NOT EXISTS ix_users_org_deleted
  ON users(org_id,deleted_at DESC,id DESC)
  WHERE deleted_at IS NOT NULL;
