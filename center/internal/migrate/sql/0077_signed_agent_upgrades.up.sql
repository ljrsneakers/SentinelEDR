CREATE TYPE agent_upgrade_status AS ENUM
  ('pending','delivered','staged','succeeded','failed','rolled_back');

CREATE TABLE agent_releases (
  id            TEXT PRIMARY KEY,
  version       TEXT NOT NULL,
  architecture  TEXT NOT NULL CHECK (architecture IN ('amd64','arm64')),
  sha256        TEXT NOT NULL UNIQUE CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  size_bytes    BIGINT NOT NULL CHECK (size_bytes BETWEEN 1 AND 134217728),
  signature     TEXT NOT NULL CHECK (signature ~ '^[A-Za-z0-9+/]{86}$'),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (octet_length(id) BETWEEN 1 AND 64 AND id !~ '[[:cntrl:]]'),
  CHECK (version ~ '^[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}$')
);

CREATE TABLE agent_upgrade_jobs (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id         UUID NOT NULL REFERENCES organizations(id),
  agent_id       UUID NOT NULL,
  release_id     TEXT NOT NULL REFERENCES agent_releases(id),
  from_version   TEXT NOT NULL,
  target_version TEXT NOT NULL,
  status         agent_upgrade_status NOT NULL DEFAULT 'pending',
  requested_by   UUID NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  delivered_at   TIMESTAMPTZ,
  staged_at      TIMESTAMPTZ,
  completed_at   TIMESTAMPTZ,
  CONSTRAINT fk_agent_upgrade_agent_org FOREIGN KEY (agent_id,org_id)
    REFERENCES agents(id,org_id),
  CONSTRAINT fk_agent_upgrade_actor_org FOREIGN KEY (requested_by,org_id)
    REFERENCES users(id,org_id),
  CHECK (octet_length(from_version) BETWEEN 1 AND 128 AND from_version !~ '[[:cntrl:]]'),
  CHECK (target_version ~ '^[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}$')
);

CREATE UNIQUE INDEX ux_agent_upgrade_active
  ON agent_upgrade_jobs(agent_id)
  WHERE status IN ('pending','delivered','staged');
CREATE INDEX ix_agent_upgrade_org_created
  ON agent_upgrade_jobs(org_id,created_at DESC,id DESC);

GRANT SELECT ON agent_releases,agent_upgrade_jobs TO "sentineledr-api";
GRANT INSERT ON agent_releases,agent_upgrade_jobs TO "sentineledr-api";
GRANT SELECT ON agent_releases,agent_upgrade_jobs TO "sentineledr-ingest";
GRANT UPDATE (status,delivered_at,staged_at,completed_at)
  ON agent_upgrade_jobs TO "sentineledr-ingest";
