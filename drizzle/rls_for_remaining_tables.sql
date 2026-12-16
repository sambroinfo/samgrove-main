-- Complete FORCE RLS coverage for identity/RBAC and private gatekeeper state.
-- Reconciles older rehearsal databases whose applied 0001 migration predates the
-- four identity/RBAC tables; safe after the current 0001 migration as well.

DO $$
BEGIN
  IF current_user <> 'postgres' THEN
    RAISE EXCEPTION 'RLS completion migration must run as the postgres migration role';
  END IF;
END $$;

ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.users FORCE ROW LEVEL SECURITY;
ALTER TABLE public.roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.roles FORCE ROW LEVEL SECURITY;
ALTER TABLE public.permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.permissions FORCE ROW LEVEL SECURITY;
ALTER TABLE public.role_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.role_permissions FORCE ROW LEVEL SECURITY;

ALTER TABLE samgrove_security.signing_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE samgrove_security.signing_secrets FORCE ROW LEVEL SECURITY;
ALTER TABLE samgrove_security.tx_contexts ENABLE ROW LEVEL SECURITY;
ALTER TABLE samgrove_security.tx_contexts FORCE ROW LEVEL SECURITY;
ALTER TABLE samgrove_security.used_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE samgrove_security.used_nonces FORCE ROW LEVEL SECURITY;
ALTER TABLE samgrove_security.gatekeeper_locks ENABLE ROW LEVEL SECURITY;
ALTER TABLE samgrove_security.gatekeeper_locks FORCE ROW LEVEL SECURITY;

-- Replace the SELECT policies with the same context-aware definitions used by
-- the current 0001 migration. Never add USING (true): that would widen user/RBAC
-- visibility for every runtime session because permissive policies are ORed.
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

-- Private gatekeeper tables intentionally receive no direct runtime policies or grants.
