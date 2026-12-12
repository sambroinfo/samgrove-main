-- Reversible Rollback for 0002_least_privilege_runtime_role.sql
-- Revokes privileges granted to samgrove_app_runtime and reverts default privileges.
-- Note: Does not DROP ROLE samgrove_app_runtime automatically if Cloud Run connections still use it;
-- switch SQL_USER first before dropping the role.

ALTER DEFAULT PRIVILEGES FOR ROLE ai_studio_admin IN SCHEMA public
  REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM samgrove_app_runtime;

ALTER DEFAULT PRIVILEGES FOR ROLE ai_studio_admin IN SCHEMA public
  REVOKE USAGE, SELECT ON SEQUENCES FROM samgrove_app_runtime;

DO $$
BEGIN
  REVOKE ALL ON ALL FUNCTIONS IN SCHEMA samgrove_security FROM samgrove_app_runtime;
  REVOKE ALL ON ALL TABLES IN SCHEMA samgrove_security FROM samgrove_app_runtime;
  REVOKE USAGE ON SCHEMA samgrove_security FROM samgrove_app_runtime;
EXCEPTION WHEN invalid_schema_name THEN NULL; END $$;

REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM samgrove_app_runtime;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM samgrove_app_runtime;
REVOKE USAGE ON SCHEMA public FROM samgrove_app_runtime;

-- Only drop once no Cloud Run revision connects as samgrove_app_runtime:
-- DROP ROLE IF EXISTS samgrove_app_runtime;
