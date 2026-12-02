-- 0002 auth: refresh_tokens(JWT 刷新令牌,仅存哈希)
CREATE TABLE IF NOT EXISTS refresh_tokens (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID NOT NULL,
  user_id     UUID NOT NULL,
  token_hash  TEXT NOT NULL,
  user_agent  TEXT,
  ip          INET,
  expires_at  TIMESTAMPTZ NOT NULL,
  revoked_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_refresh_user ON refresh_tokens(user_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS ux_refresh_hash ON refresh_tokens(token_hash);
