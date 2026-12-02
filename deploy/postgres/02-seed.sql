-- SentinelEDR seed data (idempotent, runs after 01-schema.sql).
--
-- The default single-tenant organization every agent attaches to until the
-- token→org mapping lands. Its id is fixed and MUST match storage.DefaultOrgID
-- in the Go code (center/internal/storage/storage.go), so a fresh database and
-- the application converge on the same tenant. ON CONFLICT keeps re-runs safe.
INSERT INTO organizations (id, name, plan)
VALUES ('00000000-0000-0000-0000-000000000001', 'default', 'standard')
ON CONFLICT (id) DO NOTHING;
