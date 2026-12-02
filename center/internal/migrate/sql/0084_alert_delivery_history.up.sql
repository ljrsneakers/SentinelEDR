-- M4.367a: persist a credential-free, body-free history of production alert
-- attempts. Worker writes only fixed identities/status/times; API is read-only.
ALTER TABLE findings
  ADD CONSTRAINT findings_id_org_unique UNIQUE (id,org_id);

CREATE TABLE alert_delivery_attempts (
  id            UUID PRIMARY KEY,
  org_id        UUID NOT NULL REFERENCES organizations(id),
  finding_id    UUID NOT NULL REFERENCES findings(id),
  kind          TEXT NOT NULL CHECK (kind IN ('telegram','webhook')),
  status        TEXT NOT NULL CHECK (status IN ('running','succeeded','unknown')),
  attempted_at  TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
  completed_at  TIMESTAMPTZ,
  FOREIGN KEY (finding_id,org_id) REFERENCES findings(id,org_id),
  CHECK ((status='running' AND completed_at IS NULL)
      OR (status IN ('succeeded','unknown') AND completed_at IS NOT NULL)),
  CHECK (completed_at IS NULL OR completed_at >= attempted_at)
);

CREATE INDEX ix_alert_delivery_attempts_org_time
  ON alert_delivery_attempts(org_id,attempted_at DESC,id DESC);

GRANT SELECT (id,org_id,finding_id,kind,status,attempted_at,completed_at)
  ON alert_delivery_attempts TO "sentineledr-api";

GRANT SELECT (id,org_id,finding_id,kind,status,attempted_at,completed_at)
  ON alert_delivery_attempts TO "sentineledr-worker";
GRANT INSERT (id,org_id,finding_id,kind,status,completed_at)
  ON alert_delivery_attempts TO "sentineledr-worker";
GRANT UPDATE (status,completed_at)
  ON alert_delivery_attempts TO "sentineledr-worker";
