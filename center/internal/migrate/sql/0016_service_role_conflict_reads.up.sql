-- M4.243a: PostgreSQL checks the explicit ON CONFLICT target with SELECT
-- privilege. Enrollment and admin bootstrap only need the organization UUID;
-- keep names and every other organization column unreadable.
GRANT SELECT (id) ON organizations TO "sentineledr-ingest", "sentineledr-admin";
