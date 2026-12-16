# Supabase PostgreSQL Integration

## Target project

- Supabase project: `samgrove-main`
- Project ref: `ktsvnwivqosdpgkizjzu`
- Region: Singapore (`ap-southeast-1`)
- PostgreSQL: 17.12
- Initial project status: `ACTIVE_HEALTHY`
- Initial database inspection: no SAMGROVE application tables, policies, migrations, or runtime role.

## Connection identities

SAMGROVE uses separate database identities:

- `DATABASE_RUNTIME_URL`: application-only URL for `samgrove_app_runtime` (LOGIN, NOBYPASSRLS).
- `DATABASE_MIGRATION_URL`: administrative URL for controlled Drizzle migration operations only.
- `DATABASE_URL`: deprecated migration-only compatibility alias. The application refuses to use it as a runtime URL.
- `DATABASE_SSL_CA_PATH`: local path to the downloaded Supabase root CA PEM certificate.

The application pool refuses to start against Supabase if the dedicated runtime URL or CA certificate is missing. It also refuses to fall back to the Supabase `postgres` account through legacy `SQL_*` variables. For the Session Pooler, use the database role name plus the project ref as the pooler username (for example, `samgrove_app_runtime.ktsvnwivqosdpgkizjzu`); the actual PostgreSQL role remains `samgrove_app_runtime`. Drizzle Kit uses the migration URL and the same explicit CA certificate. The TLS configuration keeps `rejectUnauthorized: true`; URL-level SSL options are removed before the driver receives the explicit CA configuration so they cannot override it.

Example local-only configuration (never commit populated credentials):

```dotenv
DATABASE_RUNTIME_URL=
DATABASE_MIGRATION_URL=
DATABASE_URL=
DATABASE_SSL_CA_PATH=./certificates/supabase-prod-ca.crt
```

Keep the downloaded certificate under the ignored `certificates/` directory. It is public CA material, not a password, but should remain local and be deployed through the application's certificate/configuration mechanism.

## Supabase migration sequence

The Drizzle journal order is:

1. `0000_baseline_schema.sql`: requires `current_user = postgres`, verifies Supabase API roles exist, and removes `public` schema access plus default table/sequence privileges for `PUBLIC`, `anon`, `authenticated`, and `service_role` before creating application tables. This closes the interval before RLS is enabled.
2. `0001_rls_policies.sql`: creates the private `samgrove_security` schema, signed transaction context functions, and the complete context-aware ENABLE + FORCE RLS policy set for all 27 application tables. Nonce records are logged tables; ephemeral transaction context and gatekeeper lock tables remain UNLOGGED.
3. `0002_least_privilege_runtime_role.sql`: creates the runtime login and a separate NOLOGIN SECURITY DEFINER owner; grants the runtime only the required table/function privileges; removes Supabase Data API role access from the SAMGROVE schemas; configures default privileges and role search path.
4. 0003_signed_user_sync_payload.sql: binds all mutable Firebase user-sync fields into the signed HMAC payload.
5. 0004_auth_sync_autocommit_hardening.sql: validates and consumes the user-sync nonce in a standalone autocommit RPC so a later request rollback cannot undo the user-sync claim.
6. 0005_tx_context_timestamp_validation.sql: hardens signed transaction-context mode, timestamp, nonce, and signature validation.
7. 0006_tx_context_nonce_autocommit.sql: commits the signed transaction nonce claim through a standalone RPC before opening the protected business transaction; rollback cannot restore the nonce. Disposable PostgreSQL 17 replay/rollback rehearsal is still required before RLS enforcement.
8. `rls_for_remaining_tables.sql`: enables and forces RLS on all four private gatekeeper tables, and reconciles the SELECT policies on users, roles, permissions, and role_permissions to the same context-aware predicates in the current 0001 source. It removes the temporary broad runtime-read policy names from the earlier rehearsal snapshot; it never uses `USING (true)`. The private gatekeeper tables intentionally have no runtime grants or policies.
9. `rls_policy_context_reconciliation.sql`: reasserts the context-aware SELECT policies as a forward-only correction for rehearsal databases that had already applied the earlier broad policy variant.

After migration 9, all 27 public tables and all four private security tables must have both `relrowsecurity` and `relforcerowsecurity` set. The current checked-in 0001 source defines 108 public policies; the older rehearsal snapshot had 92 before migration 8 and 96 afterward. The private security tables have no direct runtime access, and no `samgrove_runtime_read_*` policy may remain.

All nine migrations must be executed in Drizzle journal order by the Supabase `postgres` migration identity. Do not run the old Cloud SQL/GCP staging scripts against Supabase. Do not mark migrations applied manually.

## SECURITY DEFINER ownership

`samgrove_security_owner` is NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, BYPASSRLS, and owns the eight private SECURITY DEFINER functions. It receives only the table privileges required for:
- validating live user/tenant/membership/role facts;
- updating the user row through the signed user-sync entry point;
- accessing private signing secret, transaction context, nonce, and gatekeeper state.

The application runtime role is not a member of this owner role. It has NOBYPASSRLS and no direct DML privileges on `public.users`, `roles`, `permissions`, or `role_permissions`. It receives EXECUTE only on the signed context, user-sync, policy accessor, and transaction-bound gatekeeper functions.

The current Express + Firebase application does not use Supabase Data API access. The migrations therefore deny `anon`, `authenticated`, and `service_role` access to the SAMGROVE `public` and private security schemas. If a future feature deliberately adopts Supabase Data API, its schema/table grants and RLS policies must be designed and reviewed separately. Never use `service_role` as the application database login because it bypasses RLS.

## Runtime password provisioning

The migration intentionally creates `samgrove_app_runtime` without embedding a password in SQL or Git. After the role migration has been rehearsed and explicitly approved, provision its password interactively with psql (`\\password samgrove_app_runtime`) or another secure password-management workflow. Put the resulting runtime URL only in the deployment secret store as `DATABASE_RUNTIME_URL`. Do not put the runtime password in committed migration SQL, source files, or chat.

The private HMAC secret in `SAMGROVE_RLS_CONTEXT_SECRET` must also be provisioned as a server-side secret and inserted into the private signing-secret store through a reviewed secure operation. It must never be committed or exposed to browser code.

## Test safety

The PostgreSQL adversarial integration test no longer activates merely because `SQL_*` variables exist in `.env`. It requires all of:
- `SAMGROVE_RUN_POSTGRES_INTEGRATION=true`
- `SAMGROVE_RLS_TEST_DATABASE_URL`
- `SAMGROVE_RLS_TEST_DATABASE_SSL_CA_PATH`

The owner-bootstrap and licensing E2E database tests also require `SAMGROVE_RUN_APP_DB_TESTS=true`, `SAMGROVE_APP_TEST_DATABASE_URL`, and `SAMGROVE_APP_TEST_DATABASE_SSL_CA_PATH`. The tests temporarily map those explicitly named test-only values into the app connection settings before importing the server modules. They are skipped by default, even if an admin `DATABASE_URL`, production `DATABASE_RUNTIME_URL`, or legacy `SQL_*` settings are present. Use a dedicated disposable/rehearsal database, not the production Supabase project. The ordinary `bun run test` suite should remain offline with respect to Supabase unless the explicit opt-in variables are set.

### Loopback-only local adversarial test runner

After the disposable local PostgreSQL 17 database has the 27-table baseline and migrations 0006–0008 installed, run:

```powershell
.\scripts\run-local-rls-adversarial-tests.ps1
```

This runner:
- accepts only a database name beginning with `samgrove_rls_rehearsal_` and a loopback host;
- prompts for the local PostgreSQL administrator password as a hidden secure input;
- verifies 27 public FORCE-RLS tables, four private FORCE-RLS tables, zero broad `samgrove_runtime_read_*` policies, and the migration 0006 nonce-claim function before starting;
- enables the adversarial test's non-TLS connection mode only for `127.0.0.1`, `localhost`, or `::1`;
- creates its fixtures in the test connection's temporary schema and does not apply migrations or persist application data;
- restores the previous process environment and disposes the secure password object.

This local-only mode is not a substitute for the separate hosted Supabase-compatible PostgreSQL 17 rehearsal using verified CA TLS.

## Migration and rollout gate

- The production Supabase project `samgrove-main` has not been changed. A separate disposable free-tier project, `samgrove-phase01-rehearsal`, was used for the PostgreSQL 17.12 migration and RLS rehearsal.
- Do not run migrations on the target project yet.
- Review the migration SQL and run TypeScript/unit tests first.
- Rehearse all nine migrations on a disposable Supabase-compatible PostgreSQL 17 database.
- Verify role attributes, function ownership/ACLs, schema/table/sequence privileges, RLS coverage, signed context, user sync, tenant isolation, forged context rejection, and rollback behavior.
- Resolve the nonce rollback caveat documented in `SUPABASE_SECURITY_AUDIT.md`.
- Keep `SAMGROVE_RLS_ENFORCED=false` until the complete rehearsal and application tests pass.

This document describes the repository implementation target; it does not indicate that the production Supabase schema has been installed.
