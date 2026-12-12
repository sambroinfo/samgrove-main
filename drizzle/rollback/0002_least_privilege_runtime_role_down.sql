-- Supabase rollback for 0002_least_privilege_runtime_role.sql
--
-- This disables the application login and removes its grants. It deliberately does
-- NOT restore Supabase Data API access to public, remove FORCE RLS, or reassign
-- SECURITY DEFINER functions to postgres. Those are separate reviewed operations.

ALTER ROLE samgrove_app_runtime NOLOGIN;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM samgrove_app_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE USAGE, SELECT ON SEQUENCES FROM samgrove_app_runtime;

DO $$
BEGIN
  REVOKE ALL ON ALL FUNCTIONS IN SCHEMA samgrove_security FROM samgrove_app_runtime;
  REVOKE ALL ON ALL TABLES IN SCHEMA samgrove_security FROM samgrove_app_runtime;
  REVOKE USAGE ON SCHEMA samgrove_security FROM samgrove_app_runtime;
EXCEPTION WHEN invalid_schema_name THEN NULL;
END $$;

REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM samgrove_app_runtime;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM samgrove_app_runtime;
REVOKE USAGE ON SCHEMA public FROM samgrove_app_runtime;

-- The NOLOGIN samgrove_security_owner remains because it owns the SECURITY DEFINER
-- functions required by the already-installed RLS policies. Remove it only through
-- a separately reviewed rollback of 0001 after all application connections are stopped.
