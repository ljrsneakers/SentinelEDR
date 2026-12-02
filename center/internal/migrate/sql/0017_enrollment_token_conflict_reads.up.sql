-- M4.244a: enrollment seeding uses ON CONFLICT(token_hash), while atomic
-- redemption reads the token identity, scope, expiry and revocation state and
-- returns id. Keep name, org_id and created_at unreadable.
GRANT SELECT (id, token_hash, scopes, expires_at, revoked_at)
ON api_tokens TO "sentineledr-ingest";
