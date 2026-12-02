-- M4.283a: make the database authoritative for the lifetime of an
-- unconfirmed TOTP enrollment. Legacy pending secrets have no trustworthy
-- creation time, so the first application clears them instead of inventing a
-- new validity window.

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM information_schema.columns
     WHERE table_schema = 'public'
       AND table_name = 'users'
       AND column_name = 'mfa_pending_expires_at'
  ) THEN
    EXECUTE 'ALTER TABLE users ADD COLUMN mfa_pending_expires_at TIMESTAMPTZ';
    EXECUTE $clear$
      UPDATE users
         SET mfa_secret_ciphertext = NULL,
             mfa_secret_nonce = NULL
       WHERE NOT mfa_enabled
         AND (mfa_secret_ciphertext IS NOT NULL OR mfa_secret_nonce IS NOT NULL)
    $clear$;
  END IF;
END $$;

ALTER TABLE users DROP CONSTRAINT IF EXISTS ck_users_mfa_state;
ALTER TABLE users ADD CONSTRAINT ck_users_mfa_state CHECK (
  (mfa_secret_ciphertext IS NULL) = (mfa_secret_nonce IS NULL)
  AND (mfa_secret_ciphertext IS NULL OR octet_length(mfa_secret_ciphertext) = 36)
  AND (mfa_secret_nonce IS NULL OR octet_length(mfa_secret_nonce) = 12)
  AND cardinality(mfa_recovery_hashes) BETWEEN 0 AND 8
  AND mfa_last_totp_counter >= -1
  AND (
    (mfa_enabled
      AND mfa_secret_ciphertext IS NOT NULL
      AND mfa_enabled_at IS NOT NULL
      AND mfa_pending_expires_at IS NULL)
    OR
    (NOT mfa_enabled
      AND mfa_enabled_at IS NULL
      AND cardinality(mfa_recovery_hashes) = 0
      AND mfa_last_totp_counter = -1
      AND (
        (mfa_secret_ciphertext IS NULL AND mfa_pending_expires_at IS NULL)
        OR
        (mfa_secret_ciphertext IS NOT NULL
          AND mfa_pending_expires_at IS NOT NULL
          AND isfinite(mfa_pending_expires_at))
      ))
  )
);

GRANT UPDATE (mfa_pending_expires_at) ON users TO "sentineledr-api";
