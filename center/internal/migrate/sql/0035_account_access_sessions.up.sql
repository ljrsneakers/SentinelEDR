-- M4.271a: bounded server-side access-session ledger. This is deliberately
-- not a refresh-token table and stores no client supplied device, IP, UA, or header.

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS access_session_generation BIGINT NOT NULL DEFAULT 0
    CHECK (access_session_generation BETWEEN 0 AND 9007199254740991);

CREATE TABLE IF NOT EXISTS user_sessions (
  user_id       UUID NOT NULL,
  org_id        UUID NOT NULL,
  slot          SMALLINT NOT NULL CHECK (slot BETWEEN 0 AND 15),
  id            UUID NOT NULL,
  generation    BIGINT NOT NULL CHECK (generation BETWEEN 1 AND 9007199254740991),
  auth_version  BIGINT NOT NULL CHECK (auth_version BETWEEN 1 AND 9007199254740991),
  session_kind  TEXT NOT NULL CHECK (session_kind IN ('full','password_change')),
  created_at    TIMESTAMPTZ NOT NULL,
  expires_at    TIMESTAMPTZ NOT NULL CHECK (expires_at >= created_at),
  revoked_at    TIMESTAMPTZ,
  PRIMARY KEY (user_id,slot),
  UNIQUE (id),
  UNIQUE (user_id,generation),
  FOREIGN KEY (user_id,org_id) REFERENCES users(id,org_id),
  CHECK (slot=(generation % 16)::smallint),
  CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX IF NOT EXISTS ix_user_sessions_read
  ON user_sessions(org_id,user_id,generation DESC);

GRANT UPDATE (access_session_generation,login_history_generation,last_login_at) ON users TO "sentineledr-api";
GRANT SELECT (user_id,org_id,slot,id,generation,auth_version,session_kind,created_at,expires_at,revoked_at)
  ON user_sessions TO "sentineledr-api";
GRANT INSERT (user_id,org_id,slot,id,generation,auth_version,session_kind,created_at,expires_at,revoked_at)
  ON user_sessions TO "sentineledr-api";
GRANT UPDATE (org_id,id,generation,auth_version,session_kind,created_at,expires_at,revoked_at)
  ON user_sessions TO "sentineledr-api";
