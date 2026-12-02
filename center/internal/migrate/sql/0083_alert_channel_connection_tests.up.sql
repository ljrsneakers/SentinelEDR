-- M4.366a: API queues credential-free connection tests; Worker alone claims and
-- sends them with environment-only channel credentials. A claimed request is
-- never retried: expired running rows become unknown.
CREATE TABLE alert_channel_tests (
  request_id      UUID PRIMARY KEY,
  org_id          UUID NOT NULL REFERENCES organizations(id),
  actor_user_id   UUID NOT NULL REFERENCES users(id),
  kind            TEXT NOT NULL CHECK (kind IN ('telegram','webhook')),
  tested_version  BIGINT NOT NULL CHECK (tested_version BETWEEN 1 AND 2147483647),
  status          TEXT NOT NULL CHECK (status IN
                    ('queued','running','succeeded','unknown','unavailable','stale')),
  requested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  claimed_at      TIMESTAMPTZ,
  completed_at    TIMESTAMPTZ,
  FOREIGN KEY (actor_user_id,org_id) REFERENCES users(id,org_id),
  CHECK (
    (status='queued' AND claimed_at IS NULL AND completed_at IS NULL)
    OR (status='running' AND claimed_at IS NOT NULL AND completed_at IS NULL)
    OR (status='stale' AND claimed_at IS NULL AND completed_at IS NOT NULL)
    OR (status IN ('succeeded','unknown','unavailable')
        AND claimed_at IS NOT NULL AND completed_at IS NOT NULL)
  ),
  CHECK (claimed_at IS NULL OR claimed_at >= requested_at),
  CHECK (completed_at IS NULL OR completed_at >= COALESCE(claimed_at,requested_at))
);

CREATE INDEX ix_alert_channel_tests_queue
  ON alert_channel_tests(requested_at,request_id) WHERE status='queued';
CREATE INDEX ix_alert_channel_tests_running
  ON alert_channel_tests(claimed_at) WHERE status='running';
CREATE UNIQUE INDEX ux_alert_channel_tests_one_active
  ON alert_channel_tests(org_id,kind) WHERE status IN ('queued','running');

-- API can create and poll only the minimal result projection. Worker cannot read
-- actor identity and cannot insert/delete requests; it only claims/completes.
GRANT SELECT (request_id,org_id,actor_user_id,kind,tested_version,status,
              requested_at,claimed_at,completed_at)
  ON alert_channel_tests TO "sentineledr-api";
GRANT INSERT (request_id,org_id,actor_user_id,kind,tested_version,status)
  ON alert_channel_tests TO "sentineledr-api";

GRANT SELECT (request_id,org_id,kind,tested_version,status,requested_at,
              claimed_at,completed_at)
  ON alert_channel_tests TO "sentineledr-worker";
GRANT UPDATE (status,claimed_at,completed_at)
  ON alert_channel_tests TO "sentineledr-worker";
