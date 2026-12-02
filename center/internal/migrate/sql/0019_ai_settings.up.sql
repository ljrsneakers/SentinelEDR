-- 每组织一份 AI Provider 配置。API key 只保存应用层 AES-GCM 密文与 nonce；
-- 数据库和管理 API 都没有明文列。
CREATE TABLE IF NOT EXISTS ai_settings (
  org_id              UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  enabled             BOOLEAN NOT NULL DEFAULT FALSE,
  provider            TEXT NOT NULL DEFAULT 'none',
  model               TEXT NOT NULL DEFAULT '',
  endpoint            TEXT NOT NULL DEFAULT '',
  api_key_ciphertext  BYTEA NOT NULL DEFAULT ''::bytea,
  api_key_nonce       BYTEA NOT NULL DEFAULT ''::bytea,
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (provider IN ('none','deepseek','anthropic','local')),
  CHECK ((enabled AND provider <> 'none') OR NOT enabled),
  CHECK ((octet_length(api_key_ciphertext)=0) = (octet_length(api_key_nonce)=0))
);

REVOKE ALL PRIVILEGES ON ai_settings FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ai_settings TO "sentineledr-api";
GRANT SELECT ON ai_settings TO "sentineledr-worker";
