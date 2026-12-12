-- Reversible Rollback for 0001_rls_policies.sql (All 27 Tables + samgrove_security)
-- Disables Row-Level Security and removes policies created in 0001_rls_policies.sql.
-- Intended ONLY for emergency rollback in staging/production maintenance windows.

DO $$
DECLARE
  v_tbl text;
  v_pol record;
  v_tables text[] := ARRAY[
    'platform_identities',
    'tenants',
    'users',
    'roles',
    'permissions',
    'role_permissions',
    'tenant_memberships',
    'platform_modules',
    'tenant_modules',
    'tenant_domains',
    'software_products',
    'license_plans',
    'licensed_companies',
    'company_licenses',
    'company_branches',
    'license_installations',
    'license_domains',
    'product_modules_catalog',
    'license_entitlements',
    'license_history_events',
    'software_releases',
    'installation_update_logs',
    'licensing_idempotency_keys',
    'license_transfer_requests',
    'license_validation_logs',
    'audit_logs',
    'samgrove_inquiries'
  ];
BEGIN
  FOREACH v_tbl IN ARRAY v_tables LOOP
    FOR v_pol IN
      SELECT policyname
      FROM pg_policies
      WHERE schemaname = 'public' AND tablename = v_tbl
    LOOP
      EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', v_pol.policyname, v_tbl);
    END LOOP;
    EXECUTE format('ALTER TABLE public.%I NO FORCE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('ALTER TABLE public.%I DISABLE ROW LEVEL SECURITY', v_tbl);
  END LOOP;
END $$;

DROP SCHEMA IF EXISTS samgrove_security CASCADE;
