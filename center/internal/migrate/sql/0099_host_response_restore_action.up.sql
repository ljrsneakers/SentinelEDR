-- M4.383a phase 1: PostgreSQL does not allow a newly added enum value to be
-- consumed by another statement before the transaction commits. Keep this
-- type evolution in its own forward-only migration.

ALTER TYPE public.host_response_action ADD VALUE 'restore_file';
