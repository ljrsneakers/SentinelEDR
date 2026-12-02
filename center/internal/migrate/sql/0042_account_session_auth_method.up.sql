-- M4.287a: bind the login proof used to create an access session to that
-- revocable session row. Existing rows remain explicitly unknown; the
-- application always writes a proven method for new sessions.

ALTER TABLE user_sessions
  ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'unknown';

ALTER TABLE user_sessions DROP CONSTRAINT IF EXISTS ck_user_sessions_auth_method;
ALTER TABLE user_sessions ADD CONSTRAINT ck_user_sessions_auth_method
  CHECK (auth_method IN ('unknown','password','password_totp','password_recovery'));

GRANT SELECT (auth_method) ON user_sessions TO "sentineledr-api";
GRANT INSERT (auth_method) ON user_sessions TO "sentineledr-api";
GRANT UPDATE (auth_method) ON user_sessions TO "sentineledr-api";
