-- M4.265a: the API may soft-delete one version-checked organization account.
-- It still has no table-level UPDATE and cannot overwrite identity, role,
-- password, auth_version or historical references.
GRANT UPDATE (deleted_at) ON users TO "sentineledr-api";
