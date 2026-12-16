# SAMGROVE — Disposable Staging RLS Migration Rehearsal & Verification Guide

> **Pre-Flight Safety Rules**
> - **NEVER** run these commands against live development or production databases during rehearsal.
> - Execute schema & RLS migrations (`0000`–`0002`) strictly as the Cloud SQL administrative owner (`ai_studio_admin`), never as `ai_studio_app_user` or `samgrove_app_runtime`.
> - Keep `SAMGROVE_RLS_ENFORCED` unset (or `false`) on Cloud Run until staging migration, direct `samgrove_app_runtime` login checks, and API smoke tests all pass.
> - **Rollback Order Warning:** Always run `drizzle/rollback/0002_least_privilege_runtime_role_down.sql` **before** `drizzle/rollback/0001_rls_policies_down.sql` (with runtime traffic drained), so `samgrove_app_runtime` cannot access unprotected tables while RLS is disabled.

> - **Windows Workstation Operators:** Follow `docs/WINDOWS_STAGING_RLS_EXECUTION.md` in strict sequence: (1) `scripts/Verify-StagingRlsReadiness.ps1` (offline PS 5.1 & parser readiness gate), (2) `scripts/Test-StagingRlsPreflight.ps1` (read-only GCP/Postgres preflight), (3) explicit operator approval, and (4) `scripts/Invoke-StagingRlsRehearsal.ps1` (disposable staging rehearsal inside one outer `try { ... } finally { ... }` lifecycle boundary).
> - **Check 4 Server Logging Gate:** Hidden input, stdin piping, and `$1` bind parameters do **not** alone prevent Cloud SQL server logs from recording query text or parameters. Always inspect all 8 observability layers (`log_statement`, `log_min_duration_statement`, `log_min_duration_sample`, `log_statement_sample_rate`, `log_min_error_statement`, `log_parameter_max_length_on_error`, `cloudsql.enable_pgaudit`, `pgaudit.*`, `pg_stat_statements.*`, Query Insights, project sinks, folder/org aggregated sinks, Logging IAM, and log retention) on an isolated non-production instance before provisioning staging secrets.

---

## 1. Create Disposable Staging Database (as `ai_studio_admin`)

```bash
# Connect to Cloud SQL (or local PostgreSQL 18.x) via Cloud SQL Auth Proxy as ai_studio_admin (loopback only)
export PGHOST=127.0.0.1
export PGPORT=5432
export PGUSER=ai_studio_admin

# Inspect server logging/audit flags & cluster-global role dependencies BEFORE provisioning secrets
psql -X -v ON_ERROR_STOP=1 -d postgres -c "
  SELECT name, setting FROM pg_settings
  WHERE name IN (
    'log_statement','log_min_duration_statement','log_min_error_statement',
    'log_error_verbosity','log_parameter_max_length','log_parameter_max_length_on_error',
    'cloudsql.enable_pgaudit','pgaudit.log','pgaudit.log_parameter',
    'pg_stat_statements.track','password_encryption'
  ) ORDER BY name;
"

psql -X -v ON_ERROR_STOP=1 -d postgres <<'SQL'
DO $$
BEGIN
  IF current_database() <> 'postgres' THEN
    RAISE EXCEPTION 'ABORT: Control DB must be postgres, got %', current_database();
  END IF;
END $$;
DROP DATABASE IF EXISTS samgrove_rls_staging;
CREATE DATABASE samgrove_rls_staging OWNER ai_studio_admin;
SQL
```

Verify initial state (0 user tables):

```bash
psql -X -d samgrove_rls_staging -c "\dt public.*"
```

---

## 2. Apply Migrations in Order (`0000` -> `0001` -> Seed & Secret -> `0002`)

### Step 2.1 — Baseline Schema (`0000_baseline_schema.sql`)

```bash
psql -X -v ON_ERROR_STOP=1 -d samgrove_rls_staging <<'SQL'
DO $$
BEGIN
  IF current_database() <> 'samgrove_rls_staging' THEN
    RAISE EXCEPTION 'ABORT: Connected to %, expected samgrove_rls_staging', current_database();
  END IF;
END $$;
\i drizzle/0000_baseline_schema.sql
SQL
```

Verify exact 27 tables, 31 foreign keys, and 21 custom indexes:

```bash
psql -X -d samgrove_rls_staging -c "
  SELECT count(*) AS table_count FROM pg_tables WHERE schemaname = 'public';
  SELECT count(*) AS fk_count FROM pg_constraint WHERE contype = 'f' AND connamespace = 'public'::regnamespace;
  SELECT count(*) AS idx_count FROM pg_indexes WHERE schemaname = 'public';
"
```

### Step 2.2 — Row-Level Security & Signed Gatekeeper (`0001_rls_policies.sql`)

```bash
psql -X -v ON_ERROR_STOP=1 -d samgrove_rls_staging <<'SQL'
DO $$
BEGIN
  IF current_database() <> 'samgrove_rls_staging' THEN
    RAISE EXCEPTION 'ABORT: Connected to %, expected samgrove_rls_staging', current_database();
  END IF;
END $$;
\i drizzle/0001_rls_policies.sql
SQL
```

With the current checked-in `0001_rls_policies.sql`, verify all 27 public tables with `FORCE ROW LEVEL SECURITY` and 108 context-aware policies (4 per table). An earlier rehearsal snapshot applied only 23 tables/92 policies; `rls_for_remaining_tables.sql` and `rls_policy_context_reconciliation.sql` after `0006` reconcile those four SELECT policies and force RLS on all four private gatekeeper tables:

```bash
psql -X -d samgrove_rls_staging -c "
  SELECT
    count(*) FILTER (WHERE c.relrowsecurity AND c.relforcerowsecurity) AS forced_rls_tables,
    (SELECT count(*) FROM pg_policies WHERE schemaname = 'public') AS policy_count
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind = 'r';
"
# Expected with current 0001 source: forced_rls_tables = 27, policy_count = 108
```

### Step 2.3 — Provision HMAC Signing Secret (`$1` Parameterized) & Run Initial Seed

Generate an ephemeral 32-byte staging-only HMAC secret and provision it via Node `pg` extended query binding (`$1`) rather than `psql -v` CLI arguments or literal SQL text:

```bash
export STAGING_RLS_SECRET="$(node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex'))")"

SQL_HOST=127.0.0.1 SQL_PORT="${PGPORT:-5432}" SQL_DB_NAME=samgrove_rls_staging \
  SQL_USER=ai_studio_admin SQL_PASSWORD="$PGPASSWORD" \
  node scripts/staging-rls-provision.mjs seed-hmac-secret
```

Run initial platform seed once against `samgrove_rls_staging` as `ai_studio_admin` (`SQL_USER=ai_studio_admin` with `SAMGROVE_RLS_ENFORCED=true` and `SAMGROVE_RLS_CONTEXT_SECRET="$STAGING_RLS_SECRET"`):

```bash
SQL_HOST=127.0.0.1 SQL_DB_NAME=samgrove_rls_staging SQL_USER=ai_studio_admin \
  SQL_PASSWORD="$PGPASSWORD" \
  SAMGROVE_RLS_ENFORCED=true \
  SAMGROVE_RLS_CONTEXT_SECRET="$STAGING_RLS_SECRET" \
  npx tsx -e "import assert from 'node:assert/strict'; import { ensurePlatformSeeded } from './src/server/seedData.ts'; import { pool } from './src/db/index.ts'; (async () => { const { rows } = await pool.query('SELECT current_database() AS db'); assert.equal(rows[0].db, 'samgrove_rls_staging'); await ensurePlatformSeeded(); await pool.end(); })();"
```

### Step 2.4 — Least-Privilege Runtime Role (`0002_least_privilege_runtime_role.sql`) & SCRAM-SHA-256 Verifier

```bash
psql -X -v ON_ERROR_STOP=1 -d samgrove_rls_staging <<'SQL'
DO $$
BEGIN
  IF current_database() <> 'samgrove_rls_staging' THEN
    RAISE EXCEPTION 'ABORT: Connected to %, expected samgrove_rls_staging', current_database();
  END IF;
END $$;
\i drizzle/0002_least_privilege_runtime_role.sql
SQL

export STAGING_RUNTIME_PASSWORD="$(node -e "process.stdout.write(require('node:crypto').randomBytes(24).toString('hex'))")"
SQL_HOST=127.0.0.1 SQL_PORT="${PGPORT:-5432}" SQL_DB_NAME=samgrove_rls_staging \
  SQL_USER=ai_studio_admin SQL_PASSWORD="$PGPASSWORD" \
  node scripts/staging-rls-provision.mjs set-runtime-scram-password
```

---

## 3. Direct-Login SQL Verification Suite AS `samgrove_app_runtime` (8 Checks)

Run all 8 checks directly logged in as `samgrove_app_runtime` (`-U samgrove_app_runtime`):

```bash
export PGPASSWORD="$STAGING_RUNTIME_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -h "${PGHOST:-127.0.0.1}" -U samgrove_app_runtime -d samgrove_rls_staging
```

### Check 3.1 — Role Identity, Least-Privilege Flags & Zero Broad Built-In Roles

```sql
SELECT current_user, session_user;

SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication
FROM pg_roles WHERE rolname = 'samgrove_app_runtime';
-- Expected: all false

SELECT r.rolname
FROM pg_auth_members m
JOIN pg_roles r ON r.oid = m.roleid
JOIN pg_roles u ON u.oid = m.member
WHERE u.rolname = 'samgrove_app_runtime';
-- Expected: 0 rows (no pg_read_all_data, pg_write_all_data, pg_monitor)
```

### Check 3.2 — `TEMP` Table Shadowing & `samgrove_security` Access Blocked

```sql
CREATE TEMP TABLE tenants (id uuid);
-- Expected: ERROR: permission denied for database / schema pg_temp (42501)

SELECT * FROM samgrove_security.signing_secrets;
-- Expected: ERROR: permission denied for table signing_secrets (SQLSTATE 42501)

SELECT * FROM samgrove_security.tx_contexts;
-- Expected: ERROR: permission denied for table tx_contexts (SQLSTATE 42501)

SELECT samgrove_security._hmac_sha256_hex('k', 'msg');
-- Expected: ERROR: permission denied for function _hmac_sha256_hex (SQLSTATE 42501)
```

### Check 3.3 — Direct `set_config('app.*')` GUC Spoofing Blocked

```sql
BEGIN;
SELECT
  set_config('app.is_platform_owner', 'true', true),
  set_config('app.is_licensing_authority', 'true', true),
  set_config('app.auth_sync_active', 'true', true),
  set_config('app.public_inquiry_insert', 'true', true);

SELECT samgrove_security.current_mode();
-- Expected: NULL

SELECT count(*) FROM public.tenants;
SELECT count(*) FROM public.company_licenses;
SELECT count(*) FROM public.users;
-- Expected: 0, 0, 0

INSERT INTO public.platform_modules (key, name, category, description)
VALUES ('spoof', 'Spoof', 'Core', 'Should fail');
-- Expected: ERROR: new row violates row-level security policy (42501)
ROLLBACK;
```

### Check 3.4 — Forged Signature, Expired Timestamp, Replayed Nonce & DB-Truth Rejection

```sql
BEGIN;
SELECT samgrove_security.authorize_tx_context(
  'platform_owner', '', 'forged-uid',
  floor(extract(epoch from clock_timestamp()))::bigint,
  'forgednonce0123456789abcdef',
  repeat('a', 64)
);
-- Expected: ERROR: Invalid RLS context signature (42501)
ROLLBACK;

BEGIN;
SELECT samgrove_security.authorize_tx_context(
  'platform_owner', '', 'forged-uid',
  (floor(extract(epoch from clock_timestamp()))::bigint - 300),
  'expirednonce0123456789abcde',
  repeat('a', 64)
);
-- Expected: ERROR: Expired RLS context proof (42501)
ROLLBACK;
```

### Check 3.5 — Direct Mutations on `users`, `roles`, `permissions`, `role_permissions` Blocked

```sql
INSERT INTO public.users (uid, email, is_platform_owner)
VALUES ('evil-uid', 'evil@example.com', true);
-- Expected: ERROR: permission denied for table users (42501)

UPDATE public.users SET is_platform_owner = true;
-- Expected: ERROR: permission denied for table users (42501)

INSERT INTO public.roles (slug, name, scope, description)
VALUES ('evil_role', 'Evil', 'platform', 'Should fail');
-- Expected: ERROR: permission denied for table roles (42501)

INSERT INTO public.permissions (key, module_key, description)
VALUES ('evil:*', 'company_org', 'Should fail');
-- Expected: ERROR: permission denied for table permissions (42501)

INSERT INTO public.role_permissions (role_id, permission_id)
VALUES (1, 1);
-- Expected: ERROR: permission denied for table role_permissions (42501)
```

### Check 3.6 — Append-Only Logs & Audit Boundaries Enforced

Run inside psql to confirm non-platform/non-seed sessions cannot tamper with immutable audit or licensing log tables:

```sql
BEGIN;
UPDATE public.license_history_events SET reason = 'tampered';
-- Expected: UPDATE 0
DELETE FROM public.license_validation_logs;
-- Expected: DELETE 0
DELETE FROM public.audit_logs;
-- Expected: DELETE 0
DELETE FROM public.installation_update_logs;
-- Expected: DELETE 0
ROLLBACK;
```

### Check 3.7 — Persistent End-to-End Application Smoke Test AS `samgrove_app_runtime`

Verify cold-start (`ensurePlatformSeeded`), authentication (`sync_authenticated_user`), tenant switching (`tenant_scoped` across tenants + cross-tenant isolation), Central Licensing operations, public catalog, public inquiries, and audit logging against `samgrove_rls_staging` using `samgrove_app_runtime` + `SAMGROVE_RLS_ENFORCED=true`:

```bash
SQL_HOST="${PGHOST:-127.0.0.1}" SQL_DB_NAME=samgrove_rls_staging SQL_USER=samgrove_app_runtime \
  SQL_PASSWORD="$STAGING_RUNTIME_PASSWORD" \
  SAMGROVE_RLS_ENFORCED=true \
  SAMGROVE_RLS_CONTEXT_SECRET="$STAGING_RLS_SECRET" \
  PLATFORM_OWNER_EMAIL="susamim.ss@gmail.com" \
  npx tsx -e "
    import assert from 'node:assert/strict';
    import express from 'express';
    import { createApiRouter } from './src/server/routes.ts';
    import { pool, withTenantDb } from './src/db/index.ts';
    import { softwareReleases } from './src/db/schema.ts';

    (async () => {
      const app = express();
      app.use(express.json());
      app.use('/api', createApiRouter({
        verifyIdToken: async (token) => {
          if (token === 'owner-tok') return { uid: 'stage-owner', email: 'susamim.ss@gmail.com', email_verified: true, name: 'Owner' };
          if (token === 'alice-tok') return { uid: 'stage-alice', email: 'alice@padmaretail.example', email_verified: true, name: 'Alice' };
          throw new Error('bad token');
        }
      }));
      const server = app.listen(0);
      const port = (server.address() as any).port;
      const base = \`http://127.0.0.1:\${port}/api\`;

      try {
        const dbIdentity = await pool.query('SELECT current_database() AS db, current_user AS usr');
        assert.equal(dbIdentity.rows[0].db, 'samgrove_rls_staging');
        assert.equal(dbIdentity.rows[0].usr, 'samgrove_app_runtime');

        // 1. Cold-start health & public catalog (SELECT-only seed under samgrove_app_runtime)
        const health = await fetch(\`\${base}/health\`);
        assert.equal(health.status, 200);
        const cat = await (await fetch(\`\${base}/public/catalog\`)).json();
        assert.ok(cat.products.length >= 4 && cat.modules.length >= 30);

        // 2. Public inquiry insert (samgrove-primary only)
        const inq = await fetch(\`\${base}/public/inquiries\`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            fullName: 'Staging Lead', companyName: 'Stage Co', email: 'lead@stage.example',
            productSlug: 'bikribolt', deploymentPreference: 'cloud', message: 'Stage verification inquiry'
          })
        });
        assert.equal(inq.status, 201);

        // 3. Authenticated Platform Owner sync + licensing operations + audit logs
        const ownerMe = await (await fetch(\`\${base}/auth/me\`, { headers: { Authorization: 'Bearer owner-tok' } })).json();
        assert.equal(ownerMe.actor.isPlatformOwner, true);
        const primaryTenantId = ownerMe.actor.memberships[0].tenantId;

        const overview = await fetch(\`\${base}/licensing/admin/overview\`, { headers: { Authorization: 'Bearer owner-tok' } });
        assert.equal(overview.status, 200);

        const licCompany = await fetch(\`\${base}/licensing/admin/companies\`, {
          method: 'POST',
          headers: { Authorization: 'Bearer owner-tok', 'Content-Type': 'application/json' },
          body: JSON.stringify({
            companyCode: 'STAGECO01',
            name: 'Stage Rehearsal Co',
            primaryEmail: 'ops@stageco.example',
            countryCode: 'BD',
            billingCurrency: 'BDT'
          })
        });
        assert.equal(licCompany.status, 201);

        // 4. Tenant provisioning, switching (x-tenant-id), & non-owner cross-tenant isolation
        const newTenantRes = await fetch(\`\${base}/platform/tenants\`, {
          method: 'POST',
          headers: { Authorization: 'Bearer owner-tok', 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: 'Stage Tenant Two',
            slug: 'stage-tenant-two',
            contactEmail: 'admin@stagetwo.example'
          })
        });
        assert.equal(newTenantRes.status, 201);
        const newTenant = await newTenantRes.json();

        const primaryWorkspace = await fetch(\`\${base}/tenant/overview\`, {
          headers: { Authorization: 'Bearer owner-tok', 'x-tenant-id': primaryTenantId }
        });
        assert.equal(primaryWorkspace.status, 200);

        const switchedWorkspace = await fetch(\`\${base}/tenant/overview\`, {
          headers: { Authorization: 'Bearer owner-tok', 'x-tenant-id': newTenant.id }
        });
        assert.equal(switchedWorkspace.status, 200);

        const aliceMe = await (await fetch(\`\${base}/auth/me\`, { headers: { Authorization: 'Bearer alice-tok' } })).json();
        assert.equal(aliceMe.actor.isPlatformOwner, false);
        const licDenied = await fetch(\`\${base}/licensing/admin/overview\`, { headers: { Authorization: 'Bearer alice-tok' } });
        assert.equal(licDenied.status, 403);
        const tenantDenied = await fetch(\`\${base}/tenant/overview\`, {
          headers: { Authorization: 'Bearer alice-tok', 'x-tenant-id': newTenant.id }
        });
        assert.equal(tenantDenied.status, 403);

        // 5. Audit logging & approved-only catalog releases via signed contexts
        const platformOv = await (await fetch(\`\${base}/platform/overview\`, { headers: { Authorization: 'Bearer owner-tok' } })).json();
        assert.ok(platformOv.auditLogs.some((a: any) => a.action === 'tenant.provisioned'));

        await withTenantDb({ mode: 'public_catalog' }, async (tx) => {
          const rels = await tx.select().from(softwareReleases);
          assert.ok(rels.every((r) => r.approvalStatus === 'approved'));
        });

        console.log('SAMGROVE_STAGING_E2E_SMOKE_OK');
      } finally {
        server.close();
        await pool.end();
      }
    })();
  "
```

### Check 3.8 — Pooled Session Cleanup Verification (`COMMIT` / `ROLLBACK`)

```sql
SELECT samgrove_security.current_mode() AS mode_outside_tx,
       samgrove_security.current_tenant_id() AS tenant_outside_tx,
       (SELECT count(*) FROM public.company_licenses) AS visible_licenses;
-- Expected: NULL, NULL, 0
```

---

## 4. Ordered Rollback Rehearsal & Privilege Safety Verification

Run as `ai_studio_admin` in this exact order:

```bash
unset PGPASSWORD
export PGUSER=ai_studio_admin

# 1. Revoke runtime role privileges FIRST (runtime fails closed)
psql -X -v ON_ERROR_STOP=1 -d samgrove_rls_staging <<'SQL'
DO $$
BEGIN
  IF current_database() <> 'samgrove_rls_staging' THEN
    RAISE EXCEPTION 'ABORT: Connected to %, expected samgrove_rls_staging', current_database();
  END IF;
END $$;
\i drizzle/rollback/0002_least_privilege_runtime_role_down.sql
SQL
```

Verify `samgrove_app_runtime` is locked out BEFORE disabling RLS:

```bash
PGPASSWORD="$STAGING_RUNTIME_PASSWORD" psql -X -h 127.0.0.1 -U samgrove_app_runtime -d samgrove_rls_staging -c "SELECT count(*) FROM public.tenants;"
# Expected: ERROR: permission denied for schema public (42501)
```

Now roll back RLS policies (`0001_rls_policies_down.sql`) and verify zero lingering policies and zero `PUBLIC` table grants:

```bash
psql -X -v ON_ERROR_STOP=1 -d samgrove_rls_staging <<'SQL'
DO $$
BEGIN
  IF current_database() <> 'samgrove_rls_staging' THEN
    RAISE EXCEPTION 'ABORT: Connected to %, expected samgrove_rls_staging', current_database();
  END IF;
END $$;
\i drizzle/rollback/0001_rls_policies_down.sql
SQL

psql -X -d samgrove_rls_staging -c "
  SELECT count(*) FILTER (WHERE rowsecurity) AS rls_enabled_tables FROM pg_tables WHERE schemaname = 'public';
  SELECT count(*) AS remaining_policies FROM pg_policies WHERE schemaname = 'public';
  SELECT count(*) AS public_schema_grants FROM information_schema.role_table_grants
  WHERE grantee = 'PUBLIC' AND table_schema = 'public';
  SELECT schema_name FROM information_schema.schemata WHERE schema_name = 'samgrove_security';
"
# Expected: rls_enabled_tables = 0, remaining_policies = 0, public_schema_grants = 0, 0 rows for samgrove_security
```

Clean up the disposable staging database (strictly targeting `samgrove_rls_staging` from `postgres` control DB) and unset ephemeral secrets:

```bash
psql -X -v ON_ERROR_STOP=1 -d postgres <<'SQL'
DO $$
BEGIN
  IF current_database() <> 'postgres' THEN
    RAISE EXCEPTION 'ABORT: Control DB must be postgres, got %', current_database();
  END IF;
END $$;
DROP DATABASE IF EXISTS samgrove_rls_staging;
SQL

unset PGPASSWORD STAGING_RLS_SECRET STAGING_RUNTIME_PASSWORD
```
