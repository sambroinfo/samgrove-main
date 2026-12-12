# Supabase Compatibility & Security Audit

**Repository:** `sambroinfo/samgrove-main`  
**Audited ref:** `feature/supabase-postgres-connection`  
**Target:** Supabase project `samgrove-main` (`ktsvnwivqosdpgkizjzu`, Singapore)  
**Database:** PostgreSQL 17.12  
**Audit date:** 2026-12-13

## Scope and safety boundary

This is a read-only compatibility and security audit of the repository and the target Supabase database. No schema, role, policy, extension, migration, or data changes were made. The Supabase migration list is empty; there are no SAMGROVE application tables, no RLS policies, and no `samgrove_app_runtime` role in the target project.

The successful local connection test used the downloaded Supabase root CA explicitly and verified TLS. That test used a read-only SELECT. The application pool itself has not yet been verified with the CA configured.

## Verified repository consistency

- `src/db/schema.ts` defines 27 PostgreSQL tables.
- `drizzle/0000_baseline_schema.sql` creates the same 27 tables.
- `drizzle/0001_rls_policies.sql` enables and forces RLS on all 27 tables; there are no missing or extra table names in this comparison.
- Eight SECURITY DEFINER functions are defined in the RLS migration; each pins `search_path = pg_catalog`.
- The RLS policies use the private `samgrove_security` helper functions and transaction-bound HMAC context. The application code has a legacy non-signed GUC path when `SAMGROVE_RLS_ENFORCED` is false; this must remain disabled for enforcement until the Supabase migration and runtime tests are complete.
- The Drizzle journal has three entries (baseline, RLS, runtime role), but the target Supabase migration history is empty. Do not mark these existing migrations as applied or run them blindly.

## Findings requiring remediation before migration

### Blocker — Application connection currently uses the Supabase `postgres` role

The successful test reports `current_user = postgres`. The target role inspection confirms `postgres` has `BYPASSRLS` and `CREATEROLE`. It is appropriate for controlled administrative migration work, but it must not be the application's normal runtime identity after RLS is enabled. The application must switch to a dedicated `samgrove_app_runtime` login with `NOBYPASSRLS`, and the app's secret manager must receive that role's password. Never use Supabase `service_role` as the runtime role; it also bypasses RLS.

### Blocker — The app's PostgreSQL pool does not load the Supabase CA certificate

The local diagnostic succeeded only because it explicitly passed the downloaded CA to `pg.Pool({ ssl: { ca, rejectUnauthorized: true } })`. The current `src/db/index.ts` creates the application pool using only `connectionString`, and `src/db/drizzle.config.ts` uses only `{ url: databaseUrl }`. Neither reads the CA file. Therefore the actual app and Drizzle Kit may still fail with `SELF_SIGNED_CERT_IN_CHAIN`.

Add a documented server-only CA path setting (for example `DATABASE_SSL_CA_PATH`) and load the PEM certificate into explicit TLS options for both the app pool and Drizzle Kit. Avoid combining a parsed `sslmode` URL option with an explicit SSL object unless verified against the installed `pg-connection-string` behavior; the successful diagnostic removed `sslmode` from the parsed URL and supplied the CA explicitly. Keep `rejectUnauthorized: true`. Do not use `NODE_TLS_REJECT_UNAUTHORIZED=0` or `rejectUnauthorized: false`.

### Blocker — Cloud SQL owner assumption is incompatible with this Supabase project

`drizzle/0002_least_privilege_runtime_role.sql` changes default privileges for `ai_studio_admin`. That role is not present in the target project. The successful connection runs as `postgres`; Supabase's `postgres` role is not a superuser but has CREATEROLE and BYPASSRLS. The migration owner and default-privilege owner must be intentionally designed for Supabase, not copied from Cloud SQL. The current migration's `ALTER DEFAULT PRIVILEGES FOR ROLE ai_studio_admin` statements are not valid for this target as written.

### High — Supabase default privileges grant API roles broad table access

Read-only inspection of `pg_default_acl` found default table DML and sequence privileges for `anon`, `authenticated`, and `service_role` on objects created in `public` by both `postgres` and `supabase_admin`. The current `0002` migration does not revoke these explicit per-role grants. Its `REVOKE ALL ON SCHEMA public FROM PUBLIC` does not remove the explicit schema USAGE grants currently held by `anon`, `authenticated`, and `service_role`.

Because the current SAMGROVE app uses its Express/Firebase server rather than Supabase Data API clients, the Supabase-specific privilege plan should default to no direct table access for `anon`, `authenticated`, or `service_role` unless a separately reviewed feature explicitly needs it. Revoke existing and future per-role grants as appropriate, and make sure the decision is reflected in policies and tests. Do not assume RLS protects `service_role`; that role has BYPASSRLS.

### High — Avoid a baseline-to-RLS exposure window

The baseline and RLS scripts are separate journal entries. On this Supabase project, newly created public tables inherit broad default privileges for API roles. Do not apply the baseline alone and leave tables without RLS. The Supabase migration plan must make schema creation, explicit privilege hardening, and RLS activation atomic (or otherwise prove that no exposed table is reachable during an intermediate state).

### High — Runtime role password provisioning is missing

The current role migration creates `samgrove_app_runtime LOGIN` without a password and has no secure provisioning step. A login role without a configured password cannot be used for normal password-authenticated pooler connections. Keep credentials out of committed SQL and Git. Create the role with safe attributes and provision its password separately through a secure operator/secret-manager step, then configure the application runtime URL to use that role.

### High — Replay protection uses UNLOGGED tables

`0001_rls_policies.sql` creates `samgrove_security.used_nonces` as UNLOGGED. PostgreSQL truncates unlogged tables after a crash and does not replicate their contents to standbys. This weakens the claimed single-use nonce replay protection across a crash/failover during the nonce validity window. Prefer a logged nonce table (with bounded cleanup and suitable indexes) or explicitly redesign and test replay guarantees.

### High — SECURITY DEFINER ownership must be explicit

The RLS migration comments describe a gatekeeper owned by `ai_studio_admin`, but the SQL does not explicitly set function ownership. On this target, functions created through the current connection would be owned by `postgres`, which has BYPASSRLS. The eight SECURITY DEFINER functions do pin `search_path` to `pg_catalog` and use schema-qualified references, which is positive. The Supabase design must explicitly choose and document the function owner, ensure it has only the intended privileges, revoke EXECUTE from PUBLIC and all unintended API roles, and grant only the exact entry points to the runtime role. Test the effective owner and function ACLs after creation.

### Medium — Runtime and migration identities need separate configuration

`src/db/index.ts` uses `DATABASE_URL` for the application pool. `src/db/drizzle.config.ts` also uses `DATABASE_URL` for Drizzle Kit, while the legacy fallback expects `SQL_ADMIN_USER` / `SQL_ADMIN_PASSWORD`. For Supabase, do not let the app runtime silently inherit the administrative `postgres` connection string. Introduce distinct server-side runtime and migration credentials, with migration credentials used only by controlled migration/rehearsal commands.

### Medium — Architecture documentation is stale

`docs/PHASE_01_ARCHITECTURE.md` still describes Cloud SQL as the active database and says 18 tables were pushed, while the current schema and baseline contain 27 tables and the new target is Supabase. Update this only after the Supabase migration design is finalized, and distinguish the prior Cloud SQL history from the new Supabase target.

## Supabase-specific implementation plan

1. Add CA-aware TLS configuration to the application pool and Drizzle Kit; test both with certificate verification enabled.
2. Separate runtime and migration database URLs/configuration. Keep `postgres` for controlled migration work only; use a dedicated NOBYPASSRLS runtime login for the app.
3. Rewrite the runtime-role migration for Supabase's actual role model and current migration owner. Remove the `ai_studio_admin` assumptions and design secure password provisioning outside committed SQL.
4. Review all default privileges and explicitly define whether Supabase API roles should have any access to SAMGROVE application tables. Default to no direct API-role grants for the current Express/Firebase architecture.
5. Rework the baseline + RLS + grants as an atomic Supabase migration plan. Keep the private security schema unexposed.
6. Change replay-protection storage from UNLOGGED to logged (or document and test a safer alternative).
7. Explicitly set and verify SECURITY DEFINER ownership, pinned search paths, EXECUTE ACLs, schema ACLs, table ownership, sequence ACLs, and RLS policy applicability.
8. Add integration tests against a disposable/rehearsal Supabase-compatible database for role attributes, API-role denial, runtime-role denial, function ACLs, RLS coverage, tenant isolation, and forged/replayed context.
9. Run Supabase advisors and a complete isolated rehearsal. Only after review and explicit operator approval should any production project DDL be applied.
10. Keep `SAMGROVE_RLS_ENFORCED=false` until the full Supabase rehearsal and application tests pass.

## Current database safety status

- Project status: `ACTIVE_HEALTHY`
- Database version: PostgreSQL 17.12
- SAMGROVE application tables: 0
- SAMGROVE RLS policies: 0
- SAMGROVE migrations recorded in Supabase: 0
- `samgrove_app_runtime` role: absent
- Database DDL/data writes performed during this audit: none
- Required next gate: implement and review Supabase-specific TLS/configuration and migration changes on a feature branch; do not apply migrations to the target project during this phase.
