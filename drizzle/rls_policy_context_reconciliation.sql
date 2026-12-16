-- Reconcile temporary rehearsal read policies with the least-privilege
-- context predicates from the current 0001_rls_policies.sql.
-- Safe on both older rehearsal snapshots and fresh installations.

DO $$
BEGIN
  IF current_user <> 'postgres' THEN
    RAISE EXCEPTION 'RLS policy reconciliation must run as the postgres migration role';
  END IF;
END $$;

DROP POLICY IF EXISTS samgrove_runtime_read_users ON public.users;
DROP POLICY IF EXISTS users_select ON public.users;
CREATE POLICY users_select ON public.users FOR SELECT USING (
  samgrove_security._in_gatekeeper('authorize')
  OR samgrove_security._in_gatekeeper('sync_user')
  OR samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() IN ('auth_lookup', 'tenant_scoped') AND uid = samgrove_security.current_user_uid())
);

DROP POLICY IF EXISTS samgrove_runtime_read_roles ON public.roles;
DROP POLICY IF EXISTS roles_select ON public.roles;
CREATE POLICY roles_select ON public.roles FOR SELECT USING (
  samgrove_security._in_gatekeeper('authorize')
  OR samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'tenant_scoped', 'auth_lookup', 'system_seed')
);

DROP POLICY IF EXISTS samgrove_runtime_read_permissions ON public.permissions;
DROP POLICY IF EXISTS permissions_select ON public.permissions;
CREATE POLICY permissions_select ON public.permissions FOR SELECT USING (
  samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'tenant_scoped', 'auth_lookup', 'system_seed')
);

DROP POLICY IF EXISTS samgrove_runtime_read_role_permissions ON public.role_permissions;
DROP POLICY IF EXISTS role_permissions_select ON public.role_permissions;
CREATE POLICY role_permissions_select ON public.role_permissions FOR SELECT USING (
  samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'tenant_scoped', 'auth_lookup', 'system_seed')
);
