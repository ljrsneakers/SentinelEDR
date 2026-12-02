-- M4.370a: tenant-scoped Telegram/Webhook credentials. Plaintext exists only
-- inside API/Worker memory; PostgreSQL stores AES-256-GCM ciphertext and nonce.
ALTER TABLE alert_channels
  ADD COLUMN credentials_managed BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN credential_ciphertext BYTEA NOT NULL DEFAULT ''::bytea,
  ADD COLUMN credential_nonce BYTEA NOT NULL DEFAULT ''::bytea;

ALTER TABLE alert_channels
  ADD CONSTRAINT alert_channels_credential_shape_check CHECK (
    (NOT credentials_managed
      AND octet_length(credential_ciphertext)=0
      AND octet_length(credential_nonce)=0)
    OR
    (credentials_managed AND (
      (octet_length(credential_ciphertext)=0 AND octet_length(credential_nonce)=0)
      OR
      (octet_length(credential_ciphertext) BETWEEN 17 AND 16384
        AND octet_length(credential_nonce)=12)
    ))
  ) NOT VALID;
ALTER TABLE alert_channels VALIDATE CONSTRAINT alert_channels_credential_shape_check;

COMMENT ON COLUMN alert_channels.credentials_managed IS
  'false uses Worker environment fallback; true uses DB ciphertext or explicit disabled state';
COMMENT ON COLUMN alert_channels.credential_ciphertext IS
  'AES-256-GCM ciphertext; plaintext must never be returned by API, logs, or audit';

GRANT SELECT (org_id,kind,credentials_managed,credential_ciphertext,
              credential_nonce,version,updated_at)
  ON alert_channels TO "sentineledr-worker";
GRANT SELECT (org_id,kind,credentials_managed,credential_ciphertext,
              credential_nonce,version,updated_at,min_severity,enabled,id)
  ON alert_channels TO "sentineledr-api";
GRANT UPDATE (credentials_managed,credential_ciphertext,credential_nonce,version,updated_at)
  ON alert_channels TO "sentineledr-api";
