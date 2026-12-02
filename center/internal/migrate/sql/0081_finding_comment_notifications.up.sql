-- M4.364a: immutable comments are their own idempotent source facts; do not
-- manufacture a second audit fact or copy comment text into the inbox.
ALTER TABLE user_notifications
  ADD COLUMN source_comment_id BIGINT;

ALTER TABLE user_notifications
  ADD CONSTRAINT user_notifications_source_comment_id_fkey
  FOREIGN KEY (source_comment_id) REFERENCES finding_comments(id) NOT VALID;

ALTER TABLE user_notifications
  ADD CONSTRAINT user_notifications_source_comment_id_key UNIQUE (source_comment_id);

ALTER TABLE user_notifications
  ALTER COLUMN source_audit_id DROP NOT NULL;

ALTER TABLE user_notifications
  DROP CONSTRAINT user_notifications_kind_check;

ALTER TABLE user_notifications
  ADD CONSTRAINT user_notifications_kind_check
  CHECK (kind IN ('assigned','status_changed','comment_added')) NOT VALID;

ALTER TABLE user_notifications
  ADD CONSTRAINT user_notifications_source_check
  CHECK (
    (kind IN ('assigned','status_changed')
      AND source_audit_id IS NOT NULL AND source_comment_id IS NULL)
    OR
    (kind='comment_added'
      AND source_audit_id IS NULL AND source_comment_id IS NOT NULL)
  ) NOT VALID;

ALTER TABLE user_notifications
  VALIDATE CONSTRAINT user_notifications_source_comment_id_fkey;
ALTER TABLE user_notifications
  VALIDATE CONSTRAINT user_notifications_kind_check;
ALTER TABLE user_notifications
  VALIDATE CONSTRAINT user_notifications_source_check;

GRANT INSERT (source_comment_id) ON user_notifications TO "sentineledr-api";
