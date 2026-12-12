# Supabase PostgreSQL Integration

## Target project

- Supabase project: `samgrove-main`
- Project ref: `ktsvnwivqosdpgkizjzu`
- Region: Singapore (`ap-southeast-1`)
- PostgreSQL: 17.12
- Initial project status: `ACTIVE_HEALTHY`
- Initial database inspection: `public` contained zero application tables; no SAMGROVE runtime role existed.

## Connection configuration

The application and Drizzle Kit accept `DATABASE_URL`. Use the Supabase **Session Pooler** connection URI copied from the project's Connect panel. Keep the password in a local `.env` file or deployment secret manager. Never commit a populated connection URI.

The existing `SQL_HOST` / `SQL_USER` / `SQL_PASSWORD` / `SQL_DB_NAME` variables remain as a compatibility fallback for the previous PostgreSQL deployment.

## Security and migration gate

**Do not run the existing Cloud SQL rehearsal scripts against Supabase.** They invoke Google Cloud / Cloud SQL Auth Proxy and assume a disposable Cloud SQL database.

**Do not apply `drizzle/0000_baseline_schema.sql`, `0001_rls_policies.sql`, or `0002_least_privilege_runtime_role.sql` to this project yet.** The current scripts contain Cloud SQL-specific owner assumptions (notably `ai_studio_admin`), role/default-privilege assumptions, and schema grants that require a Supabase-hosted PostgreSQL review first.

Initial read-only role inspection found:

- `postgres`: `CREATEROLE`, `CREATEDB`, and `BYPASSRLS` enabled; not a PostgreSQL superuser.
- `supabase_admin`: platform superuser-managed role.
- Supabase API roles `anon`, `authenticated`, and `service_role` exist.
- `samgrove_app_runtime` does not yet exist.

The intended model remains a dedicated `samgrove_app_runtime` login role with `NOBYPASSRLS`, narrow grants, HMAC-verified transaction context, and forced RLS. A Supabase-specific migration must explicitly establish object ownership, SECURITY DEFINER function ownership/search_path/EXECUTE grants, default privileges, and the boundary between the server-side application role and Supabase API roles. Do not substitute `service_role` for the application runtime role because it bypasses RLS.

## Required next steps

1. Configure a local `DATABASE_URL` using the Session Pooler URI; do not paste the password into chat or Git.
2. Build a Supabase-specific migration path after reviewing all existing baseline and RLS SQL, including rollback and runtime connection behavior.
3. Add automated tests for role attributes, object ownership, function privileges, RLS coverage, tenant isolation, and runtime-role denial cases.
4. Run migrations only after a reviewed, isolated rehearsal plan and explicit operator approval.
5. Keep `SAMGROVE_RLS_ENFORCED=false` until the full Supabase rehearsal and API tests pass.

This document records the initial integration boundary; it does not authorize schema changes or enable RLS enforcement.
