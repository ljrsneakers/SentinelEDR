-- M4.299a: versioned Owner-controlled Agent permanent revocation. The tombstone
-- preserves identity/evidence and only blocks future Agent authorization; Server
-- lifecycle, certificate CA/CRL and Redis cursor retirement remain separate.

ALTER TABLE agents
  ADD COLUMN IF NOT EXISTS lifecycle_version BIGINT NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;

ALTER TABLE agents DROP CONSTRAINT IF EXISTS ck_agents_lifecycle_version;
ALTER TABLE agents ADD CONSTRAINT ck_agents_lifecycle_version
  CHECK (lifecycle_version BETWEEN 1 AND 9007199254740991);

ALTER TABLE agents DROP CONSTRAINT IF EXISTS ck_agents_revoked_at_status;
ALTER TABLE agents ADD CONSTRAINT ck_agents_revoked_at_status
  CHECK (revoked_at IS NULL OR status='revoked');

ALTER TABLE agents DROP CONSTRAINT IF EXISTS ck_agents_revoked_at_created;
ALTER TABLE agents ADD CONSTRAINT ck_agents_revoked_at_created
  CHECK (revoked_at IS NULL OR revoked_at >= created_at);

-- API already has credential-free SELECT on agents. Grant only the three columns
-- needed for the atomic tombstone CAS; it does not receive DELETE or Server writes.
GRANT UPDATE (status,lifecycle_version,revoked_at) ON agents TO "sentineledr-api";
