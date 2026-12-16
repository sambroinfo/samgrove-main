-- SAMGROVE Supabase Runtime & SECURITY DEFINER Ownership Migration
--
-- Preconditions:
--   - Run only on the fresh SAMGROVE Supabase project.
--   - Execute as the Supabase postgres migration role.
--   - 0000_baseline_schema.sql and 0001_rls_policies.sql must already be applied.
--
-- Security model:
--   - samgrove_app_runtime is the only normal application login (NOBYPASSRLS).
--   - samgrove_security_owner is a NOLOGIN BYPASSRLS owner used only by narrowly
--     scoped SECURITY DEFINER functions. It receives no login credential.
--   - Supabase Data API roles receive no access to the SAMGROVE public schema.
--   - The runtime password is provisioned out-of-band; never put it in migration SQL.

DO $$
BEGIN
  IF current_user <> 'postgres' THEN
    RAISE EXCEPTION 'SAMGROVE Supabase role migration must run as the postgres migration role';
  END IF;
END $$;

-- Dedicated function owner. BYPASSRLS is required only because the gatekeeper
-- must verify live identity/membership rows while those tables FORCE RLS.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'samgrove_security_owner') THEN
    CREATE ROLE samgrove_security_owner
      NOLOGIN
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      INHERIT
      BYPASSRLS
      NOREPLICATION;
  ELSE
    ALTER ROLE samgrove_security_owner
      NOLOGIN
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      INHERIT
      BYPASSRLS
      NOREPLICATION;
  END IF;
END $$;

-- Dedicated application login. Do not set or rotate its password in committed SQL.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'samgrove_app_runtime') THEN
    CREATE ROLE samgrove_app_runtime
      LOGIN
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      NOINHERIT
      NOBYPASSRLS
      NOREPLICATION
      CONNECTION LIMIT 20;
  ELSE
    ALTER ROLE samgrove_app_runtime
      LOGIN
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      NOINHERIT
      NOBYPASSRLS
      NOREPLICATION
      CONNECTION LIMIT 20;
  END IF;
END $$;

-- Remove unexpected elevated role memberships if present.
DO $$
DECLARE
  v_role text;
BEGIN
  FOREACH v_role IN ARRAY ARRAY[
    'pg_read_all_data',
    'pg_write_all_data',
    'pg_monitor',
    'service_role',
    'samgrove_security_owner'
  ] LOOP
    -- Supabase-managed built-in roles may exist without being granted to the
    -- runtime login. Revoke only an actual membership; attempting REVOKE for a
    -- non-member can fail when the migration role lacks ADMIN OPTION on that
    -- managed role. If an unexpected membership does exist and cannot be
    -- revoked by this migration identity, let PostgreSQL abort the migration.
    IF EXISTS (
      SELECT 1
      FROM pg_auth_members m
      JOIN pg_roles granted_role ON granted_role.oid = m.roleid
      JOIN pg_roles member_role ON member_role.oid = m.member
      WHERE granted_role.rolname = v_role
        AND member_role.rolname = 'samgrove_app_runtime'
    ) THEN
      EXECUTE format('REVOKE %I FROM samgrove_app_runtime', v_role);
    END IF;
  END LOOP;
END $$;

-- Make runtime query resolution deterministic and keep pg_temp behind public.
ALTER ROLE samgrove_app_runtime
  SET search_path = pg_catalog, public, pg_temp;
ALTER ROLE samgrove_app_runtime SET row_security = on;
ALTER ROLE samgrove_app_runtime SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE samgrove_app_runtime SET lock_timeout = '5s';

-- Supabase Data API is not used by the current Express + Firebase architecture.
-- Revoke both schema access and object privileges as defense in depth.
REVOKE ALL ON SCHEMA public FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, anon, authenticated, service_role, samgrove_app_runtime;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, anon, authenticated, service_role, samgrove_app_runtime;

GRANT USAGE ON SCHEMA public TO samgrove_app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO samgrove_app_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO samgrove_app_runtime;

-- Users are synchronized only through the signed SECURITY DEFINER entry point.
REVOKE INSERT, UPDATE, DELETE ON TABLE public.users FROM samgrove_app_runtime;
GRANT SELECT ON TABLE public.users TO samgrove_app_runtime;

-- RBAC reference data is mutable only by the platform's controlled bootstrap/admin path.
REVOKE INSERT, UPDATE, DELETE ON TABLE public.roles FROM samgrove_app_runtime;
REVOKE INSERT, UPDATE, DELETE ON TABLE public.permissions FROM samgrove_app_runtime;
REVOKE INSERT, UPDATE, DELETE ON TABLE public.role_permissions FROM samgrove_app_runtime;
GRANT SELECT ON TABLE public.roles, public.permissions, public.role_permissions TO samgrove_app_runtime;

-- Runtime privileges for future application tables created by the migration owner.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON TABLES FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO samgrove_app_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON SEQUENCES FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO samgrove_app_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;

-- Keep the private security schema unavailable to Supabase API roles.
REVOKE ALL ON SCHEMA samgrove_security FROM PUBLIC, anon, authenticated, service_role;
GRANT USAGE ON SCHEMA samgrove_security TO samgrove_app_runtime, samgrove_security_owner;
REVOKE ALL ON ALL TABLES IN SCHEMA samgrove_security
  FROM PUBLIC, anon, authenticated, service_role, samgrove_app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA samgrove_security
  TO samgrove_security_owner;

-- The SECURITY DEFINER owner has only the database-truth reads and user-sync writes it needs.
GRANT USAGE ON SCHEMA public TO samgrove_security_owner;
GRANT SELECT ON TABLE public.users, public.tenants, public.tenant_memberships, public.roles
  TO samgrove_security_owner;
GRANT INSERT, UPDATE ON TABLE public.users TO samgrove_security_owner;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA samgrove_security
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO samgrove_security_owner;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA samgrove_security
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;

-- Transfer all SECURITY DEFINER functions away from the broad postgres role.
-- Temporary CREATE is required by PostgreSQL for ownership transfer.
GRANT CREATE ON SCHEMA samgrove_security TO samgrove_security_owner;
GRANT samgrove_security_owner TO postgres;

ALTER FUNCTION samgrove_security._hmac_sha256_hex(text, text)
  OWNER TO samgrove_security_owner;
ALTER FUNCTION samgrove_security._constant_time_eq(text, text)
  OWNER TO samgrove_security_owner;
ALTER FUNCTION samgrove_security.authorize_tx_context(text, text, text, bigint, text, text)
  OWNER TO samgrove_security_owner;
ALTER FUNCTION samgrove_security.sync_authenticated_user(text, text, text, boolean, bigint, text, text)
  OWNER TO samgrove_security_owner;
ALTER FUNCTION samgrove_security.current_mode()
  OWNER TO samgrove_security_owner;
ALTER FUNCTION samgrove_security.current_tenant_id()
  OWNER TO samgrove_security_owner;
ALTER FUNCTION samgrove_security.current_user_uid()
  OWNER TO samgrove_security_owner;
ALTER FUNCTION samgrove_security._in_gatekeeper(text)
  OWNER TO samgrove_security_owner;

REVOKE CREATE ON SCHEMA samgrove_security FROM samgrove_security_owner;

-- Revoke default PUBLIC/API/runtime execution, then grant only the exact RLS entry points.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA samgrove_security
  FROM PUBLIC, anon, authenticated, service_role, samgrove_app_runtime;

GRANT EXECUTE ON FUNCTION samgrove_security.authorize_tx_context(text, text, text, bigint, text, text)
  TO samgrove_app_runtime;
GRANT EXECUTE ON FUNCTION samgrove_security.sync_authenticated_user(text, text, text, boolean, bigint, text, text)
  TO samgrove_app_runtime;
GRANT EXECUTE ON FUNCTION samgrove_security.current_mode()
  TO samgrove_app_runtime;
GRANT EXECUTE ON FUNCTION samgrove_security.current_tenant_id()
  TO samgrove_app_runtime;
GRANT EXECUTE ON FUNCTION samgrove_security.current_user_uid()
  TO samgrove_app_runtime;
-- Policies call this transaction-bound boolean guard; it reveals no private table data.
GRANT EXECUTE ON FUNCTION samgrove_security._in_gatekeeper(text)
  TO samgrove_app_runtime;

-- Future functions created by either owner must not become PUBLIC callable by default.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA samgrove_security
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE samgrove_security_owner IN SCHEMA samgrove_security
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- Runtime password provisioning is deliberately out-of-band:
--   1. Connect to Supabase with the postgres admin identity over TLS.
--   2. Run psql's interactive: \\password samgrove_app_runtime
--   3. Store the generated password only in DATABASE_RUNTIME_URL / deployment secrets.
