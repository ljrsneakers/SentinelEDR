-- M4.269a: replace the unused plaintext MFA placeholder with an encrypted
-- TOTP credential, one-time recovery hashes and a database replay counter.

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM users WHERE mfa_secret IS NOT NULL) THEN
    RAISE EXCEPTION 'legacy plaintext MFA data requires explicit operator cleanup';
  END IF;
END $$;

ALTER TABLE users DROP COLUMN IF EXISTS mfa_secret;
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS mfa_secret_ciphertext BYTEA,
  ADD COLUMN IF NOT EXISTS mfa_secret_nonce BYTEA,
  ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS mfa_enabled_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS mfa_last_totp_counter BIGINT NOT NULL DEFAULT -1,
  ADD COLUMN IF NOT EXISTS mfa_recovery_hashes BYTEA[] NOT NULL DEFAULT '{}';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'ck_users_mfa_state'
  ) THEN
    ALTER TABLE users ADD CONSTRAINT ck_users_mfa_state CHECK (
      (mfa_secret_ciphertext IS NULL) = (mfa_secret_nonce IS NULL)
      AND (mfa_secret_ciphertext IS NULL OR octet_length(mfa_secret_ciphertext) = 36)
      AND (mfa_secret_nonce IS NULL OR octet_length(mfa_secret_nonce) = 12)
      AND cardinality(mfa_recovery_hashes) BETWEEN 0 AND 8
      AND mfa_last_totp_counter >= -1
      AND (
        (mfa_enabled AND mfa_secret_ciphertext IS NOT NULL AND mfa_enabled_at IS NOT NULL
          AND cardinality(mfa_recovery_hashes) BETWEEN 0 AND 8)
        OR
        (NOT mfa_enabled AND mfa_enabled_at IS NULL AND cardinality(mfa_recovery_hashes) = 0
          AND mfa_last_totp_counter = -1)
      )
    );
  END IF;
END $$;

CREATE OR REPLACE FUNCTION bump_user_auth_version()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF OLD.auth_version >= 9007199254740991 THEN
    RAISE EXCEPTION 'account authorization version exhausted' USING ERRCODE = '22003';
  END IF;
  NEW.auth_version := OLD.auth_version + 1;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_users_auth_version ON users;
CREATE TRIGGER trg_users_auth_version
BEFORE UPDATE OF password_hash, role, is_active, deleted_at, must_change_password, session_generation, mfa_enabled ON users
FOR EACH ROW
WHEN (
  OLD.password_hash IS DISTINCT FROM NEW.password_hash OR
  OLD.role IS DISTINCT FROM NEW.role OR
  OLD.is_active IS DISTINCT FROM NEW.is_active OR
  OLD.deleted_at IS DISTINCT FROM NEW.deleted_at OR
  OLD.must_change_password IS DISTINCT FROM NEW.must_change_password OR
  OLD.session_generation IS DISTINCT FROM NEW.session_generation OR
  OLD.mfa_enabled IS DISTINCT FROM NEW.mfa_enabled
)
EXECUTE FUNCTION bump_user_auth_version();

GRANT UPDATE (mfa_secret_ciphertext, mfa_secret_nonce, mfa_enabled, mfa_enabled_at,
  mfa_last_totp_counter, mfa_recovery_hashes) ON users TO "sentineledr-api";
