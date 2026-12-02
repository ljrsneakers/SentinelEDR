-- M4.371a: add the fixed Email channel to policy, connection-test and
-- credential-free delivery-history contracts. The existing policy table has
-- no kind CHECK; its API/Worker boundaries remain the primary allowlist.
ALTER TABLE alert_channel_tests
  DROP CONSTRAINT alert_channel_tests_kind_check;
ALTER TABLE alert_channel_tests
  ADD CONSTRAINT alert_channel_tests_kind_check
  CHECK (kind IN ('telegram','webhook','email')) NOT VALID;
ALTER TABLE alert_channel_tests VALIDATE CONSTRAINT alert_channel_tests_kind_check;

ALTER TABLE alert_delivery_attempts
  DROP CONSTRAINT alert_delivery_attempts_kind_check;
ALTER TABLE alert_delivery_attempts
  ADD CONSTRAINT alert_delivery_attempts_kind_check
  CHECK (kind IN ('telegram','webhook','email')) NOT VALID;
ALTER TABLE alert_delivery_attempts VALIDATE CONSTRAINT alert_delivery_attempts_kind_check;

-- The alert policy branch was frozen as api_audit_activity_v4 by later additive
-- audit migrations. Widen only that branch's exact allowlist; all newer wrapper
-- views continue to inherit it. A missing expected fragment fails closed.
DO $migration$
DECLARE
  current_definition TEXT;
  next_definition TEXT;
BEGIN
  SELECT pg_get_viewdef('public.api_audit_activity_v4'::regclass, true)
    INTO current_definition;
  next_definition := replace(
    current_definition,
    'ARRAY[''telegram''::text, ''webhook''::text]',
    'ARRAY[''telegram''::text, ''webhook''::text, ''email''::text]'
  );
  IF next_definition=current_definition THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='alert audit projection allowlist was not found';
  END IF;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_audit_activity_v4 '
       || 'WITH (security_barrier=true) AS ' || next_definition;
END;
$migration$;

REVOKE ALL ON api_audit_activity FROM PUBLIC;
GRANT SELECT ON api_audit_activity TO "sentineledr-api";
