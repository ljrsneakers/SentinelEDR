-- M4.368a: bound production alert-delivery history without granting Worker
-- direct DELETE authority. The fixed function preserves 90 days, converges
-- each organization toward 100,000 newest rows, and deletes at most 1,000
-- rows per call. Multiple Worker replicas cooperate through SKIP LOCKED.
CREATE INDEX ix_alert_delivery_attempts_retention
  ON alert_delivery_attempts(attempted_at,id);

CREATE OR REPLACE FUNCTION public.sentineledr_sweep_alert_delivery_history()
RETURNS BIGINT
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
  WITH over_cap_org AS (
    SELECT org_id
    FROM public.alert_delivery_attempts
    GROUP BY org_id
    HAVING count(*) > 100000
    ORDER BY org_id
    LIMIT 1
  ), expired AS (
    SELECT ctid
    FROM public.alert_delivery_attempts
    WHERE attempted_at < statement_timestamp() - interval '90 days'
    ORDER BY attempted_at,id
    LIMIT 1000
    FOR UPDATE SKIP LOCKED
  ), over_capacity AS (
    SELECT ctid
    FROM public.alert_delivery_attempts
    WHERE org_id=(SELECT org_id FROM over_cap_org)
    ORDER BY attempted_at DESC,id DESC
    LIMIT 1000 OFFSET 100000
    FOR UPDATE SKIP LOCKED
  ), victims AS (
    SELECT ctid FROM expired
    UNION
    SELECT ctid FROM over_capacity
    LIMIT 1000
  ), deleted AS (
    DELETE FROM public.alert_delivery_attempts AS attempts
    USING victims
    WHERE attempts.ctid=victims.ctid
    RETURNING 1
  )
  SELECT count(*)::BIGINT FROM deleted;
$function$;

REVOKE ALL ON FUNCTION public.sentineledr_sweep_alert_delivery_history() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_sweep_alert_delivery_history()
  TO "sentineledr-worker";
