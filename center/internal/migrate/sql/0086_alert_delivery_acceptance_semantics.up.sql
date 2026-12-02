-- M4.369a: a nil sender result proves only that the upstream Telegram/Webhook
-- interface accepted the request. It does not prove downstream delivery or
-- human read. Rename the terminal fact so API clients cannot infer more.
ALTER TABLE alert_delivery_attempts
  DROP CONSTRAINT alert_delivery_attempts_status_check;
ALTER TABLE alert_delivery_attempts
  DROP CONSTRAINT alert_delivery_attempts_check;

UPDATE alert_delivery_attempts SET status='accepted' WHERE status='succeeded';

ALTER TABLE alert_delivery_attempts
  ADD CONSTRAINT alert_delivery_attempts_status_check
  CHECK (status IN ('running','accepted','unknown')) NOT VALID;
ALTER TABLE alert_delivery_attempts
  ADD CONSTRAINT alert_delivery_attempts_completion_check
  CHECK ((status='running' AND completed_at IS NULL)
      OR (status IN ('accepted','unknown') AND completed_at IS NOT NULL)) NOT VALID;

ALTER TABLE alert_delivery_attempts
  VALIDATE CONSTRAINT alert_delivery_attempts_status_check;
ALTER TABLE alert_delivery_attempts
  VALIDATE CONSTRAINT alert_delivery_attempts_completion_check;

COMMENT ON COLUMN alert_delivery_attempts.status IS
  'accepted means upstream interface acceptance only; unknown is never automatically retried';
