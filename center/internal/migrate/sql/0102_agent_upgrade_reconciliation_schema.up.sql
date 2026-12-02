-- M4.413b phase 1: schema primitives for fenced daemon-upgrade
-- reconciliation. Enum values are committed in this migration and are first
-- referenced by predicates/functions in 0103, because PostgreSQL forbids use
-- of a newly-added enum value before its transaction commits.

ALTER TYPE agent_upgrade_status ADD VALUE IF NOT EXISTS 'reconcile_required';
ALTER TYPE agent_upgrade_status ADD VALUE IF NOT EXISTS 'execution_unknown';
ALTER TYPE agent_upgrade_status ADD VALUE IF NOT EXISTS 'cancelled_before_switch';

ALTER TABLE agent_upgrade_jobs
  ADD COLUMN claim_epoch BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN reconcile_required_at TIMESTAMPTZ,
  ADD CONSTRAINT ck_agent_upgrade_claim_epoch CHECK (claim_epoch>=0);

ALTER TABLE agent_config_jobs
  ADD COLUMN claim_epoch BIGINT NOT NULL DEFAULT 0,
  ADD CONSTRAINT ck_agent_config_claim_epoch CHECK (claim_epoch>=0);

-- Pre-epoch rows are immutable historical facts. Give every already-claimed
-- row one legacy generation; pending rows remain zero until their first claim.
UPDATE agent_upgrade_jobs SET claim_epoch=1 WHERE status<>'pending';
UPDATE agent_config_jobs SET claim_epoch=1 WHERE status<>'pending';

CREATE TABLE agent_upgrade_reconciliation_observations (
  id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id                UUID NOT NULL REFERENCES organizations(id),
  agent_id              UUID NOT NULL,
  job_id                UUID NOT NULL REFERENCES agent_upgrade_jobs(id),
  claim_epoch           BIGINT NOT NULL CHECK (claim_epoch>0),
  outcome               TEXT NOT NULL CHECK (outcome IN
    ('no_durable_state','pending','switching','booting','cancelled_before_switch',
     'succeeded','rolled_back','invalid')),
  state_schema          TEXT NOT NULL CHECK (state_schema IN
    ('none','sentineledr-agent-release-v1','sentineledr-agent-release-state-v2')),
  state_status          TEXT NOT NULL CHECK (state_status IN
    ('none','pending','switching','booting','cancelled_before_switch',
     'succeeded','rolled_back','invalid')),
  state_job_id          UUID,
  state_claim_epoch     BIGINT CHECK (state_claim_epoch>=0),
  state_release_sha256  TEXT CHECK (state_release_sha256 IS NULL OR
    state_release_sha256 ~ '^[0-9a-f]{64}$'),
  state_from_version    TEXT CHECK (state_from_version IS NULL OR
    (octet_length(state_from_version) BETWEEN 1 AND 128 AND
     state_from_version !~ '[[:cntrl:]]')),
  release_sha256        TEXT NOT NULL CHECK (release_sha256 ~ '^[0-9a-f]{64}$'),
  known_good_sha256     TEXT NOT NULL CHECK (known_good_sha256 ~ '^[0-9a-f]{64}$'),
  current_fact          JSONB NOT NULL,
  staged_fact           JSONB NOT NULL,
  previous_fact         JSONB NOT NULL,
  updater_fact          JSONB NOT NULL,
  unit_fact             JSONB NOT NULL,
  public_key_fact       JSONB NOT NULL,
  evidence_sha256       TEXT NOT NULL CHECK (evidence_sha256 ~ '^[0-9a-f]{64}$'),
  captured_at           TIMESTAMPTZ NOT NULL,
  recorded_by           UUID NOT NULL,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT fk_agent_upgrade_observation_agent_org FOREIGN KEY (agent_id,org_id)
    REFERENCES agents(id,org_id),
  CONSTRAINT fk_agent_upgrade_observation_actor_org FOREIGN KEY (recorded_by,org_id)
    REFERENCES users(id,org_id),
  UNIQUE(job_id,claim_epoch,evidence_sha256)
);

CREATE INDEX ix_agent_upgrade_reconciliation_job
  ON agent_upgrade_reconciliation_observations(job_id,created_at DESC,id DESC);

GRANT SELECT ON agent_upgrade_reconciliation_observations TO "sentineledr-api";
