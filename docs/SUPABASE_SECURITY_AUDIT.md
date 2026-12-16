# Supabase Compatibility & Security Audit

**Repository:** `sambroinfo/samgrove-main`  
**Audited ref:** `feature/supabase-postgres-connection`  
**Target:** Supabase project `samgrove-main` (`ktsvnwivqosdpgkizjzu`, Singapore)  
**Database:** PostgreSQL 17.12  
**Audit date:** 2026-12-16

## Current verified target state

Read-only inspection confirmed that the target database initially had no SAMGROVE application tables, RLS policies, migration records, or `samgrove_app_runtime` role. The manual connection test succeeded with the downloaded Supabase root CA and `rejectUnauthorized: true`. No database DDL, role, policy, migration, or data changes have been performed by this implementation work.

## Repository consistency

- `src/db/schema.ts` defines 27 PostgreSQL tables.
- `drizzle/0000_baseline_schema.sql` creates the same 27 tables.
- `drizzle/0001_rls_policies.sql` enables and forces RLS on all 27 tables.
- Eight SECURITY DEFINER functions pin `search_path = pg_catalog`.
- The application uses Firebase Auth and Express; current design does not require direct Supabase Data API access.

## Changes implemented on the feature branch

1. Added `src/db/connectionConfig.ts` to parse PostgreSQL URLs, load a configured PEM CA, remove URL SSL parameters that could override explicit driver TLS settings, and enforce `rejectUnauthorized: true`.
2. Updated the application pool to require `DATABASE_RUNTIME_URL` for Supabase. It refuses to use `DATABASE_URL`, `DATABASE_MIGRATION_URL`, or a Supabase `SQL_HOST` fallback as an application runtime identity.
3. Updated Drizzle Kit to use `DATABASE_MIGRATION_URL` (or the migration-only `DATABASE_URL` compatibility alias), never the application runtime URL, with the explicit CA certificate.
4. Updated `.env.example` and `.gitignore` for separate runtime/migration credentials and local-only CA storage.
5. Hardened the baseline migration to deny Supabase API-role access to `public` before application tables are created, avoiding an unprotected interval between baseline creation and RLS activation.
6. Changed `used_nonces` from UNLOGGED to logged storage so committed nonce records survive crash recovery/failover.
7. Replaced the Cloud SQL `ai_studio_admin` assumptions in the runtime-role migration with Supabase `postgres` ownership and a dedicated NOLOGIN `samgrove_security_owner` role. SECURITY DEFINER functions are transferred to that owner, which has BYPASSRLS but only narrow object grants. The application role remains NOBYPASSRLS.
8. Removed the old database-wide TEMP privilege revocation. The runtime role gets a deterministic search path with `pg_temp` after `public`.
9. Made the rollback disable the runtime login and remove its grants without silently reopening public Data API access.
10. Changed the live PostgreSQL integration test so it cannot auto-connect just because ordinary `SQL_*` settings exist in `.env`. It now requires a separate test URL, CA path, and explicit opt-in flag.
11. Added unit tests for CA loading, URL credential decoding, TLS verification configuration, and runtime/migration identity separation.

## Remaining blockers before any production migration

### Blocker — Changes have not yet been executed in a disposable rehearsal

The repository connector can commit the source changes, but it has not run the project's Windows PowerShell/npm environment. The new TypeScript tests and migration SQL have not yet been executed against a disposable PostgreSQL 17 instance. No production DDL is authorized by this audit.

### Blocker — Runtime password and secret provisioning are still operator steps

The migration deliberately does not contain a password. The `samgrove_app_runtime` password must be provisioned securely after migration rehearsal, and the resulting URL stored as `DATABASE_RUNTIME_URL`. The HMAC context secret must be securely provisioned in the server environment and private signing-secret table.

### High — Standalone transaction-context nonce claim is implemented but not yet rehearsed

Migration 0006 adds claim_tx_context_nonce, which validates and commits each signed context nonce through a standalone autocommit RPC before withTenantDb opens the protected business transaction. The transaction gatekeeper now requires that committed claim. A business-transaction rollback can no longer restore the nonce. This fix is source-complete but remains unverified against disposable PostgreSQL 17; replay-race and rollback tests are still required before enabling SAMGROVE_RLS_ENFORCED.

### High — Validate SECURITY DEFINER owner transfer on hosted Supabase

The new migration creates `samgrove_security_owner` as NOLOGIN + BYPASSRLS, grants it only the required database-truth/private-state privileges, and transfers the eight SECURITY DEFINER functions to it. This is materially narrower than leaving those functions owned by the general `postgres` role, but hosted Supabase role-creation and ownership-transfer behavior must be verified on a disposable project before production.

### High — Supabase API access is intentionally disabled for SAMGROVE public schema

The baseline revokes schema usage and table/sequence defaults for `anon`, `authenticated`, and `service_role`. This matches the current Express + Firebase architecture. Any future browser-side Supabase Data API feature must introduce explicit grants and matching RLS policies in a separate reviewed change.

### Medium — Historical Phase 01 documentation

`docs/PHASE_01_ARCHITECTURE.md` records the earlier Cloud SQL deployment and 18-table snapshot. That information is retained as historical context and now explicitly distinguishes the new Supabase target; the current schema contains 27 tables.

## Required next gates

1. Run `npm test` and `npm run lint` in the repository's supported Windows environment.
2. Rehearse migrations 0000 → 0001 → 0002 → 0003 → 0004 → 0005 → 0006 on a disposable Supabase-compatible PostgreSQL 17 database using the postgres migration identity.
3. Verify the exact role attributes, membership graph, function owners, function EXECUTE ACLs, schema/table/sequence ACLs, and all 27 RLS policies.
4. Test tenant A/B isolation, platform-owner and licensing modes, signed user sync, GUC spoofing, forged signatures, expired signatures, replay races, and transaction rollback.
5. Verify migration 0006 nonce claim behavior under concurrent replay and business-transaction rollback.
6. Run Supabase security/performance advisors against the rehearsal project.
7. Only after review and a separate explicit operator approval may production migrations be considered.

Keep `SAMGROVE_RLS_ENFORCED=false` until all gates pass.
