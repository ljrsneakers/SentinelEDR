-- M4.365a: authenticated users may mute only future status/comment inbox facts.
-- Assignment remains mandatory. Absence means both optional kinds are enabled.
CREATE TABLE user_notification_preferences (
  org_id                  UUID NOT NULL,
  user_id                 UUID NOT NULL,
  status_changed_enabled  BOOLEAN NOT NULL DEFAULT TRUE,
  comment_added_enabled   BOOLEAN NOT NULL DEFAULT TRUE,
  version                 BIGINT NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
  updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id,user_id),
  FOREIGN KEY (user_id,org_id) REFERENCES users(id,org_id)
);

-- API access is column-minimal and the Store always fixes org/user to JWT claims.
-- No DELETE, no cross-user selector, and no writable assignment flag exist.
GRANT SELECT (org_id,user_id,status_changed_enabled,comment_added_enabled,version)
  ON user_notification_preferences TO "sentineledr-api";
GRANT INSERT (org_id,user_id,status_changed_enabled,comment_added_enabled,version)
  ON user_notification_preferences TO "sentineledr-api";
GRANT UPDATE (status_changed_enabled,comment_added_enabled,version,updated_at)
  ON user_notification_preferences TO "sentineledr-api";
