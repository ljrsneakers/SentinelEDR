-- M4.284a: physically clear expired, unconfirmed TOTP material in fixed-size
-- batches. The Worker receives only EXECUTE on this closed function; it never
-- gains general SELECT/UPDATE authority over users or MFA secret columns.

CREATE INDEX IF NOT EXISTS ix_users_mfa_pending_expiry
  ON public.users(mfa_pending_expires_at,id)
  WHERE NOT mfa_enabled AND mfa_pending_expires_at IS NOT NULL;

CREATE OR REPLACE FUNCTION public.sentineledr_sweep_expired_mfa_pending()
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  cleared_count BIGINT;
BEGIN
  WITH candidates AS MATERIALIZED (
    SELECT u.id,u.mfa_pending_expires_at
      FROM public.users AS u
     WHERE NOT u.mfa_enabled
       AND u.mfa_pending_expires_at IS NOT NULL
       AND u.mfa_pending_expires_at <= statement_timestamp()
     ORDER BY u.mfa_pending_expires_at,u.id
     LIMIT 256
     FOR UPDATE SKIP LOCKED
  ), cleared AS (
    UPDATE public.users AS u
       SET mfa_secret_ciphertext=NULL,
           mfa_secret_nonce=NULL,
           mfa_pending_expires_at=NULL
      FROM candidates AS c
     WHERE u.id=c.id
       AND NOT u.mfa_enabled
       AND u.mfa_pending_expires_at=c.mfa_pending_expires_at
       AND u.mfa_pending_expires_at <= statement_timestamp()
    RETURNING u.id
  )
  SELECT count(*) INTO cleared_count FROM cleared;

  RETURN cleared_count;
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_sweep_expired_mfa_pending() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_sweep_expired_mfa_pending()
  TO "sentineledr-worker";
