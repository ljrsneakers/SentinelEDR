-- M4.270a: keep only the latest 100 credential-issuance facts per user. Client
-- origin is deliberately absent until the proxy trust chain is independently proven.

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS login_history_generation BIGINT NOT NULL DEFAULT 0
    CHECK (login_history_generation BETWEEN 0 AND 9007199254740991);

CREATE UNIQUE INDEX IF NOT EXISTS ux_users_id_org ON users(id,org_id);

CREATE TABLE IF NOT EXISTS user_login_history (
  user_id       UUID NOT NULL,
  org_id        UUID NOT NULL,
  slot          SMALLINT NOT NULL CHECK (slot BETWEEN 0 AND 99),
  generation    BIGINT NOT NULL CHECK (generation BETWEEN 1 AND 9007199254740991),
  method        TEXT NOT NULL CHECK (method IN ('password','password_totp','password_recovery')),
  session_kind  TEXT NOT NULL CHECK (session_kind IN ('full','password_change')),
  occurred_at   TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (user_id,slot),
  UNIQUE (user_id,generation),
  FOREIGN KEY (user_id,org_id) REFERENCES users(id,org_id),
  CHECK (slot=(generation % 100)::smallint)
);

CREATE INDEX IF NOT EXISTS ix_user_login_history_read
  ON user_login_history(org_id,user_id,generation DESC);

GRANT UPDATE (login_history_generation,last_login_at) ON users TO "sentineledr-api";
GRANT SELECT (user_id,org_id,slot,generation,method,session_kind,occurred_at)
  ON user_login_history TO "sentineledr-api";
GRANT INSERT (user_id,org_id,slot,generation,method,session_kind,occurred_at)
  ON user_login_history TO "sentineledr-api";
GRANT UPDATE (org_id,generation,method,session_kind,occurred_at)
  ON user_login_history TO "sentineledr-api";
