-- M4.363a: a real status transition may notify the current assignee using the
-- already unique source audit identity. No status, title, evidence, actor or
-- other dynamic text is copied into the inbox row.
ALTER TABLE user_notifications
  DROP CONSTRAINT user_notifications_kind_check;

ALTER TABLE user_notifications
  ADD CONSTRAINT user_notifications_kind_check
  CHECK (kind IN ('assigned','status_changed')) NOT VALID;

ALTER TABLE user_notifications
  VALIDATE CONSTRAINT user_notifications_kind_check;
