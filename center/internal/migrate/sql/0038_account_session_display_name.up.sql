-- M4.275a: current-user display note for the authenticated access session.
-- The value is not a device identity and is never populated from IP, UA or headers.

ALTER TABLE user_sessions
  ADD COLUMN IF NOT EXISTS display_name TEXT NOT NULL DEFAULT '';

ALTER TABLE user_sessions DROP CONSTRAINT IF EXISTS ck_user_sessions_display_name_bytes;
ALTER TABLE user_sessions ADD CONSTRAINT ck_user_sessions_display_name_bytes
  CHECK (octet_length(display_name) BETWEEN 0 AND 64);

GRANT SELECT (display_name) ON user_sessions TO "sentineledr-api";
GRANT INSERT (display_name) ON user_sessions TO "sentineledr-api";
GRANT UPDATE (display_name) ON user_sessions TO "sentineledr-api";
