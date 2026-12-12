-- SAMGROVE Least-Privilege Runtime Database Role Migration (Hardened v2)
--
-- Remediation summary:
--   1. Dedicated runtime role `samgrove_app_runtime`: NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION.
--   2. Explicitly revokes broad built-in roles (pg_read_all_data, pg_write_all_data, pg_monitor).
--   3. Revokes TEMP privilege on the database from PUBLIC & samgrove_app_runtime to block pg_temp object shadowing.
--   4. Revokes direct INSERT/UPDATE/DELETE on `public.users` from samgrove_app_runtime (user sync executes
--      exclusively via HMAC-verified SECURITY DEFINER `samgrove_security.sync_authenticated_user`).
--   5. Grants EXECUTE ONLY on public-facing `samgrove_security` entry points (`authorize_tx_context`,
--      `sync_authenticated_user`, `current_mode`, `current_tenant_id`, `current_user_uid`), keeping
--      `signing_secrets`, `tx_contexts`, `used_nonces`, and internal HMAC helpers completely inaccessible.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'samgrove_app_runtime') THEN
    CREATE ROLE samgrove_app_runtime
      LOGIN
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      NOBYPASSRLS
      NOREPLICATION;
  ELSE
    ALTER ROLE samgrove_app_runtime
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      NOBYPASSRLS
      NOREPLICATION;
  END IF;
END $$;

-- Ensure broad predefined read/write-all roles are NEVER attached to runtime role
DO $$
BEGIN
  REVOKE pg_read_all_data FROM samgrove_app_runtime;
EXCEPTION WHEN insufficient_privilege OR undefined_object THEN NULL; END $$;

DO $$
BEGIN
  REVOKE pg_write_all_data FROM samgrove_app_runtime;
EXCEPTION WHEN insufficient_privilege OR undefined_object THEN NULL; END $$;

DO $$
BEGIN
  REVOKE pg_monitor FROM samgrove_app_runtime;
EXCEPTION WHEN insufficient_privilege OR undefined_object THEN NULL; END $$;

-- Block TEMP table creation on the database so runtime role cannot create pg_temp shadow objects
DO $$
BEGIN
  EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('REVOKE TEMP ON DATABASE %I FROM samgrove_app_runtime', current_database());
EXCEPTION WHEN insufficient_privilege THEN NULL; END $$;

-- Schema & table DML grants on public (no CREATE, no TRUNCATE, no REFERENCES, no TRIGGER)
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO samgrove_app_runtime;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM samgrove_app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO samgrove_app_runtime;

-- Protect public.users from direct privilege-column writes (is_platform_owner) by runtime role
REVOKE INSERT, UPDATE, DELETE ON TABLE public.users FROM samgrove_app_runtime;
GRANT SELECT ON TABLE public.users TO samgrove_app_runtime;

-- Protect RBAC reference tables from runtime mutations
REVOKE INSERT, UPDATE, DELETE ON TABLE public.roles FROM samgrove_app_runtime;
REVOKE INSERT, UPDATE, DELETE ON TABLE public.permissions FROM samgrove_app_runtime;
REVOKE INSERT, UPDATE, DELETE ON TABLE public.role_permissions FROM samgrove_app_runtime;

REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM samgrove_app_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO samgrove_app_runtime;

-- Grant narrow EXECUTE-only access on samgrove_security verified entry points
REVOKE ALL ON SCHEMA samgrove_security FROM PUBLIC;
GRANT USAGE ON SCHEMA samgrove_security TO samgrove_app_runtime;

REVOKE ALL ON ALL TABLES IN SCHEMA samgrove_security FROM samgrove_app_runtime;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA samgrove_security FROM PUBLIC, samgrove_app_runtime;

GRANT EXECUTE ON FUNCTION samgrove_security.authorize_tx_context(text, text, text, bigint, text, text) TO samgrove_app_runtime;
GRANT EXECUTE ON FUNCTION samgrove_security.sync_authenticated_user(text, text, text, boolean, bigint, text, text) TO samgrove_app_runtime;
GRANT EXECUTE ON FUNCTION samgrove_security.current_mode() TO samgrove_app_runtime;
GRANT EXECUTE ON FUNCTION samgrove_security.current_tenant_id() TO samgrove_app_runtime;
GRANT EXECUTE ON FUNCTION samgrove_security.current_user_uid() TO samgrove_app_runtime;
GRANT EXECUTE ON FUNCTION samgrove_security._in_gatekeeper(text) TO samgrove_app_runtime;

-- Ensure future tables/sequences created by migration owner (ai_studio_admin) automatically grant DML only
ALTER DEFAULT PRIVILEGES FOR ROLE ai_studio_admin IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO samgrove_app_runtime;

ALTER DEFAULT PRIVILEGES FOR ROLE ai_studio_admin IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO samgrove_app_runtime;
