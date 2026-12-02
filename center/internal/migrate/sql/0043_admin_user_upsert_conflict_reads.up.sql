-- M4.289a: adminctl's partial-index UPSERT needs conflict-key reads, but granting
-- those columns to the LOGIN capability would also permit username enumeration.
-- Keep the complete operation behind one fixed SECURITY DEFINER function and
-- remove the historical direct users-table write/read grants.

CREATE OR REPLACE FUNCTION public.sentineledr_admin_upsert_user(
  p_org_id uuid,
  p_username text,
  p_password_hash text,
  p_role public.user_role_t,
  p_reactivate boolean
) RETURNS TABLE(user_id uuid)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
  INSERT INTO public.users (org_id, username, password_hash, role, is_active, must_change_password)
  VALUES (p_org_id,p_username,p_password_hash,p_role,TRUE,FALSE)
  ON CONFLICT (org_id, pg_catalog.lower(username)) WHERE deleted_at IS NULL
  DO UPDATE SET
    password_hash = EXCLUDED.password_hash,
    role = EXCLUDED.role,
    is_active = TRUE,
    must_change_password = FALSE
  WHERE public.users.is_active OR p_reactivate
  RETURNING public.users.id
$function$;

REVOKE ALL ON FUNCTION public.sentineledr_admin_upsert_user(uuid,text,text,public.user_role_t,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_admin_upsert_user(uuid,text,text,public.user_role_t,boolean)
  TO "sentineledr-admin";

REVOKE INSERT, UPDATE ON TABLE public.users FROM "sentineledr-admin";
REVOKE SELECT (id) ON TABLE public.users FROM "sentineledr-admin";
