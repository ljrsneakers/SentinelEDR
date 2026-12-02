-- M4.372a: retain only an encrypted, short-lived production alert payload so an
-- administrator can explicitly request one new attempt after an unknown result.
-- API roles never receive ciphertext columns; Worker claims each retry once.
ALTER TABLE alert_delivery_attempts
  ADD CONSTRAINT alert_delivery_attempts_id_org_unique UNIQUE (id,org_id);

CREATE TABLE alert_delivery_outbox (
  id                UUID PRIMARY KEY,
  org_id            UUID NOT NULL REFERENCES organizations(id),
  finding_id        UUID NOT NULL REFERENCES findings(id),
  kind              TEXT NOT NULL CHECK (kind IN ('telegram','webhook','email')),
  source_attempt_id UUID,
  actor_user_id     UUID REFERENCES users(id),
  status            TEXT NOT NULL CHECK (status IN
                      ('prepared','queued','materializing','running','accepted','unknown','unavailable')),
  ciphertext        BYTEA NOT NULL DEFAULT ''::bytea,
  nonce             BYTEA NOT NULL DEFAULT ''::bytea,
  requested_at      TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
  claimed_at        TIMESTAMPTZ,
  completed_at      TIMESTAMPTZ,
  expires_at        TIMESTAMPTZ NOT NULL,
  FOREIGN KEY (finding_id,org_id) REFERENCES findings(id,org_id),
  FOREIGN KEY (source_attempt_id,org_id) REFERENCES alert_delivery_attempts(id,org_id),
  FOREIGN KEY (actor_user_id,org_id) REFERENCES users(id,org_id),
  CHECK (
    (source_attempt_id IS NULL AND actor_user_id IS NULL
      AND status IN ('prepared','accepted','unknown'))
    OR
    (source_attempt_id IS NOT NULL AND actor_user_id IS NOT NULL
      AND status IN ('queued','materializing','running','accepted','unknown','unavailable'))
  ),
  CHECK (
    (status IN ('prepared','running','unknown')
      AND octet_length(ciphertext) BETWEEN 1 AND 8192 AND octet_length(nonce)=12)
    OR
    (status IN ('queued','materializing','accepted','unavailable')
      AND octet_length(ciphertext)=0 AND octet_length(nonce)=0)
  ),
  CHECK (claimed_at IS NULL OR claimed_at >= requested_at),
  CHECK (completed_at IS NULL OR completed_at >= COALESCE(claimed_at,requested_at)),
  CHECK (expires_at > requested_at)
);

CREATE INDEX ix_alert_delivery_outbox_queue
  ON alert_delivery_outbox(requested_at,id) WHERE status='queued';
CREATE INDEX ix_alert_delivery_outbox_inflight
  ON alert_delivery_outbox(claimed_at,id) WHERE status IN ('materializing','running');
CREATE INDEX ix_alert_delivery_outbox_expiry
  ON alert_delivery_outbox(expires_at,id);
CREATE INDEX ix_alert_delivery_outbox_source
  ON alert_delivery_outbox(org_id,source_attempt_id,requested_at DESC,id DESC)
  WHERE source_attempt_id IS NOT NULL;

-- API sees only retry-request metadata and can insert only a body-free queued row.
GRANT SELECT (id,org_id,finding_id,kind,source_attempt_id,actor_user_id,status,
              requested_at,claimed_at,completed_at,expires_at)
  ON alert_delivery_outbox TO "sentineledr-api";
GRANT INSERT (id,org_id,finding_id,kind,source_attempt_id,actor_user_id,status,expires_at)
  ON alert_delivery_outbox TO "sentineledr-api";

-- Worker alone can persist/decrypt payload bytes and advance the one-shot state.
GRANT SELECT (id,org_id,finding_id,kind,source_attempt_id,status,ciphertext,nonce,
              requested_at,claimed_at,completed_at,expires_at)
  ON alert_delivery_outbox TO "sentineledr-worker";
GRANT INSERT (id,org_id,finding_id,kind,status,ciphertext,nonce,expires_at)
  ON alert_delivery_outbox TO "sentineledr-worker";
GRANT UPDATE (status,ciphertext,nonce,claimed_at,completed_at,expires_at)
  ON alert_delivery_outbox TO "sentineledr-worker";

-- Outbox payloads are sensitive derived data. A fixed function erases at most
-- 1,000 expired rows per beat without granting Worker table DELETE.
CREATE OR REPLACE FUNCTION public.sentineledr_sweep_alert_delivery_outbox()
RETURNS BIGINT
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
  WITH victims AS (
	SELECT candidate.ctid
		FROM public.alert_delivery_outbox AS candidate
	 WHERE candidate.expires_at <= statement_timestamp()
	   AND NOT EXISTS (
	     SELECT 1 FROM public.alert_delivery_outbox AS child
	      WHERE child.source_attempt_id=candidate.id
	   )
	 ORDER BY candidate.expires_at,candidate.id
     LIMIT 1000
     FOR UPDATE SKIP LOCKED
  ), deleted AS (
    DELETE FROM public.alert_delivery_outbox AS outbox
    USING victims
    WHERE outbox.ctid=victims.ctid
    RETURNING 1
  )
  SELECT count(*)::BIGINT FROM deleted;
$function$;

REVOKE ALL ON FUNCTION public.sentineledr_sweep_alert_delivery_outbox() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_sweep_alert_delivery_outbox()
  TO "sentineledr-worker";
