import 'dotenv/config';
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { and, eq, sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Client } from 'pg';
import * as schema from '../db/schema.ts';
import { loadSupabasePgConnection } from '../db/connectionConfig.ts';
import {
  resolvePgLocalSettings,
  resolveSignedTxContextParams,
  signUserSyncPayload,
  withTenantDb,
  type SchemaDatabase,
} from '../db/tenantDb.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '../..');

const TEST_SIGNING_SECRET = 'samgrove-rls-test-secret-0123456789abcdef0123456789abcdef';

const PRIMARY_TENANT_ID = '11111111-1111-4111-8111-111111111111';
const TENANT_A_ID = '22222222-2222-4222-8222-222222222222';
const TENANT_B_ID = '33333333-3333-4333-8333-333333333333';
const TENANT_SUSPENDED_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

const OWNER_UID = 'uid-platform-owner';
const ALICE_UID = 'uid-tenant-a-admin';
const BOB_UID = 'uid-tenant-b-admin';
const OFFICER_UID = 'uid-licensing-officer';

const COMPANY_UNLINKED_ID = '44444444-4444-4444-8444-444444444444';
const COMPANY_A_ID = '55555555-5555-4555-8555-555555555555';
const COMPANY_B_ID = '66666666-6666-4666-8666-666666666666';

const LICENSE_UNLINKED_ID = '77777777-7777-4777-8777-777777777777';
const LICENSE_A_ID = '88888888-8888-4888-8888-888888888888';
const LICENSE_B_ID = '99999999-9999-4999-8999-999999999999';

const ALL_27_TABLES = [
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
  'samgrove_inquiries',
] as const;

function extractPgErrorCode(err: unknown): string | undefined {
  if (!err || typeof err !== 'object') return undefined;
  const direct = (err as { code?: string }).code;
  if (direct) return direct;
  const cause = (err as { cause?: { code?: string } }).cause;
  return cause?.code;
}

// -----------------------------------------------------------------------------
// 1. Pure Unit Tests for Context Validation & HMAC Proof Generation
// -----------------------------------------------------------------------------

test('resolvePgLocalSettings and resolveSignedTxContextParams reject invalid inputs fail-closed', () => {
  assert.throws(() =>
    resolvePgLocalSettings({ mode: 'tenant_scoped', tenantId: '', userUid: ALICE_UID })
  );
  assert.throws(() =>
    resolvePgLocalSettings({ mode: 'tenant_scoped', tenantId: 'not-a-uuid', userUid: ALICE_UID })
  );
  assert.throws(() =>
    resolvePgLocalSettings({ mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: '   ' })
  );
  assert.throws(() =>
    resolvePgLocalSettings({
      mode: 'platform_owner',
      userUid: OWNER_UID,
      isPlatformOwner: false as unknown as true,
    })
  );
  assert.throws(() =>
    resolvePgLocalSettings({
      mode: 'licensing_authority',
      userUid: OFFICER_UID,
      isPlatformOwner: false,
      isLicensingOfficer: false,
    })
  );
  assert.throws(() =>
    resolveSignedTxContextParams(
      { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
      'too-short-secret'
    )
  );
  assert.throws(() =>
    signUserSyncPayload(
      { uid: '   ', email: 'test@example.com', displayName: 'Test', grantOwner: false },
      TEST_SIGNING_SECRET
    )
  );
  assert.throws(
    () =>
      resolveSignedTxContextParams(
        { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
        TEST_SIGNING_SECRET,
        1700000000,
        'not-a-valid-nonce'
      ),
    /nonce must be 16 bytes/
  );
  assert.throws(
    () =>
      signUserSyncPayload(
        { uid: 'firebase-uid', email: 'test@example.com', displayName: 'Test', grantOwner: false },
        TEST_SIGNING_SECRET,
        1700000000,
        'not-a-valid-nonce'
      ),
    /nonce must be 16 bytes/
  );
});

test('signUserSyncPayload binds email and display name into an unambiguous UTF-8 HMAC', () => {
  const base = {
    uid: 'firebase-uid',
    email: 'user@example.com',
    displayName: 'Name | with delimiter 😀',
    grantOwner: false,
  };
  const proof = signUserSyncPayload(
    base,
    TEST_SIGNING_SECRET,
    1700000000,
    '00112233445566778899aabbccddeeff'
  );
  const canonical = [
    'sync_user',
    `${Buffer.byteLength(base.uid, 'utf8')}:${base.uid}`,
    `${Buffer.byteLength(base.email, 'utf8')}:${base.email}`,
    `${Buffer.byteLength(base.displayName, 'utf8')}:${base.displayName}`,
    'false',
    '1700000000',
    '00112233445566778899aabbccddeeff',
  ].join('|');
  const expected = crypto.createHmac('sha256', TEST_SIGNING_SECRET).update(canonical, 'utf8').digest('hex');
  assert.equal(proof.signature, expected);
  assert.notEqual(
    signUserSyncPayload({ ...base, email: 'attacker@example.com' }, TEST_SIGNING_SECRET, 1700000000, '00112233445566778899aabbccddeeff').signature,
    proof.signature
  );
  assert.notEqual(
    signUserSyncPayload({ ...base, displayName: 'Tampered Name' }, TEST_SIGNING_SECRET, 1700000000, '00112233445566778899aabbccddeeff').signature,
    proof.signature
  );
});

test('signed user-sync hardening rejects NULL proof fields and uses a standalone autocommit RPC', () => {
  const migration = fs.readFileSync(
    path.join(ROOT_DIR, 'drizzle/0004_auth_sync_autocommit_hardening.sql'),
    'utf8'
  );
  const contextMigration = fs.readFileSync(
    path.join(ROOT_DIR, 'drizzle/0005_tx_context_timestamp_validation.sql'),
    'utf8'
  );
  const baselineRls = fs.readFileSync(path.join(ROOT_DIR, 'drizzle/0001_rls_policies.sql'), 'utf8');
  const authMiddleware = fs.readFileSync(path.join(ROOT_DIR, 'src/server/authMiddleware.ts'), 'utf8');
  const signedBranch = authMiddleware
    .split("const user = isSignedRlsEnforced()")[1]
    ?.split(": await withTenantDb")[0] ?? '';

  assert.match(migration, /p_grant_owner IS NULL OR p_issued_at_epoch IS NULL/);
  assert.match(migration, /p_issued_at_epoch < v_now_epoch - 60/);
  assert.match(migration, /p_issued_at_epoch > v_now_epoch \+ 60/);
  assert.match(migration, /p_nonce !~ '\^\[0-9a-f\]\{32\}\$'/);
  assert.match(migration, /p_signature !~ '\^\[0-9a-f\]\{64\}\$'/);
  assert.match(migration, /EXCEPTION WHEN unique_violation/);
  assert.match(migration, /REVOKE ALL ON FUNCTION samgrove_security\.sync_authenticated_user/);
  assert.match(contextMigration, /p_mode IS NULL OR p_mode NOT IN/);
  assert.match(contextMigration, /p_issued_at_epoch IS NULL OR p_nonce IS NULL/);
  assert.match(contextMigration, /p_issued_at_epoch < v_now_epoch - 60/);
  assert.match(contextMigration, /p_issued_at_epoch > v_now_epoch \+ 60/);
  assert.match(contextMigration, /REVOKE ALL ON FUNCTION samgrove_security\.authorize_tx_context/);
  assert.match(baselineRls, /p_mode IS NULL OR p_mode NOT IN/);
  assert.match(baselineRls, /p_issued_at_epoch IS NULL OR p_nonce IS NULL/);
  assert.match(signedBranch, /pool\.query</);
  assert.doesNotMatch(signedBranch, /withTenantDb/);
  assert.match(authMiddleware, /Do not wrap this RPC in withTenantDb\(\)/);
});

test('signed RLS context nonce is committed before the protected transaction', () => {
  const migration = fs.readFileSync(path.join(ROOT_DIR, 'drizzle/0006_tx_context_nonce_autocommit.sql'), 'utf8');
  const tenantDb = fs.readFileSync(path.join(ROOT_DIR, 'src/db/tenantDb.ts'), 'utf8');
  const dbIndex = fs.readFileSync(path.join(ROOT_DIR, 'src/db/index.ts'), 'utf8');
  assert.match(migration, /CREATE OR REPLACE FUNCTION samgrove_security\.claim_tx_context_nonce/);
  assert.match(migration, /INSERT INTO samgrove_security\.used_nonces/);
  assert.match(migration, /nonce was not claimed or has expired/);
  assert.match(tenantDb, /await claimNonce\(signed\);\s*return targetDb\.transaction/);
  assert.match(dbIndex, /pool\.query\([\s\S]*claim_tx_context_nonce/);
});

test('resolveSignedTxContextParams generates deterministic HMAC-SHA256 signatures', () => {
  const signed = resolveSignedTxContextParams(
    { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
    TEST_SIGNING_SECRET,
    1700000000,
    '00112233445566778899aabbccddeeff'
  );
  assert.equal(signed.mode, 'tenant_scoped');
  assert.equal(signed.tenantId, TENANT_A_ID);
  assert.equal(signed.userUid, ALICE_UID);
  assert.match(signed.signature, /^[0-9a-f]{64}$/);
});

// -----------------------------------------------------------------------------
// 2. Complete 27-Table Migration, Rollback & Security Audit
// -----------------------------------------------------------------------------

test('All 27 schema tables enforce FORCE RLS, zero raw app.* GUC trust, and safe SECURITY DEFINER functions', () => {
  const schemaSrc = fs.readFileSync(path.join(ROOT_DIR, 'src/db/schema.ts'), 'utf8');
  const schemaTables = [...schemaSrc.matchAll(/pgTable\(\s*'([^']+)'/g)].map((m) => m[1]);
  assert.equal(schemaTables.length, 27);
  assert.deepEqual([...schemaTables].sort(), [...ALL_27_TABLES].sort());

  const baseline = fs.readFileSync(path.join(ROOT_DIR, 'drizzle/0000_baseline_schema.sql'), 'utf8');
  const rlsSql = fs.readFileSync(path.join(ROOT_DIR, 'drizzle/0001_rls_policies.sql'), 'utf8');
  const roleSql = fs
    .readFileSync(path.join(ROOT_DIR, 'drizzle/0002_least_privilege_runtime_role.sql'), 'utf8')
    .replace(/\r\n/g, '\n');
  const rlsCompletionSql = fs
    .readFileSync(path.join(ROOT_DIR, 'drizzle/rls_for_remaining_tables.sql'), 'utf8')
    .replace(/\r\n/g, '\n');
  const rlsPolicyReconciliationSql = fs
    .readFileSync(path.join(ROOT_DIR, 'drizzle/rls_policy_context_reconciliation.sql'), 'utf8')
    .replace(/\r\n/g, '\n');
  const rlsDown = fs.readFileSync(
    path.join(ROOT_DIR, 'drizzle/rollback/0001_rls_policies_down.sql'),
    'utf8'
  );
  const roleDown = fs.readFileSync(
    path.join(ROOT_DIR, 'drizzle/rollback/0002_least_privilege_runtime_role_down.sql'),
    'utf8'
  );

  // Verify ZERO policies rely on spoofable current_setting('app.*')
  assert.equal(/current_setting\s*\(/i.test(rlsSql), false);

  // Verify every SECURITY DEFINER function pins search_path = pg_catalog and revokes PUBLIC execute
  const definerBlocks = rlsSql.split(/CREATE OR REPLACE FUNCTION/).slice(1);
  assert.equal(definerBlocks.length, 8);
  for (const block of definerBlocks) {
    assert.match(block, /SECURITY DEFINER/);
    assert.match(block, /SET search_path = pg_catalog\b/);
    assert.equal(/SET search_path =.*(pg_temp|public)/i.test(block), false);
    assert.match(block, /REVOKE ALL ON FUNCTION samgrove_security\.[a-z0-9_]+\([^)]*\) FROM PUBLIC;/i);
  }

  // Verify Phase F hardening clauses exist in 0001_rls_policies.sql
  assert.match(rlsSql, /t\.tenant_type = 'primary'\s+AND t\.slug = 'samgrove-primary'\s+AND r\.slug IN \('platform_owner', 'licensing_officer'\)/);
  assert.match(rlsSql, /r\.id = tenant_memberships\.role_id AND r\.scope = 'tenant'/);

  for (const tbl of ALL_27_TABLES) {
    assert.match(baseline, new RegExp(`CREATE TABLE IF NOT EXISTS "${tbl}"`));
    assert.match(rlsSql, new RegExp(`ALTER TABLE public\\.${tbl} ENABLE ROW LEVEL SECURITY;`));
    assert.match(rlsSql, new RegExp(`ALTER TABLE public\\.${tbl} FORCE ROW LEVEL SECURITY;`));
    assert.match(rlsSql, new RegExp(`CREATE POLICY ${tbl}_select ON public\\.${tbl}`));
    assert.match(rlsSql, new RegExp(`CREATE POLICY ${tbl}_insert ON public\\.${tbl}`));
    assert.match(rlsSql, new RegExp(`CREATE POLICY ${tbl}_update ON public\\.${tbl}`));
    assert.match(rlsSql, new RegExp(`CREATE POLICY ${tbl}_delete ON public\\.${tbl}`));
    assert.match(rlsDown, new RegExp(`'${tbl}'`));
  }

  assert.match(baseline, /REVOKE ALL ON SCHEMA public FROM PUBLIC, anon, authenticated, service_role/);
  assert.match(roleSql, /CREATE ROLE samgrove_app_runtime/);
  assert.match(roleSql, /NOBYPASSRLS/);
  assert.match(roleSql, /FROM pg_auth_members/);
  assert.match(rlsCompletionSql, /ALTER TABLE samgrove_security\.signing_secrets FORCE ROW LEVEL SECURITY/);
  assert.match(rlsCompletionSql, /CREATE POLICY users_select ON public\.users FOR SELECT/);
  assert.doesNotMatch(rlsCompletionSql, /CREATE POLICY [^;]+USING\s*\(\s*true\s*\)/i);
  assert.match(rlsPolicyReconciliationSql, /DROP POLICY IF EXISTS samgrove_runtime_read_users/);
  assert.doesNotMatch(rlsPolicyReconciliationSql, /CREATE POLICY [^;]+USING\s*\(\s*true\s*\)/i);
  assert.match(roleSql, /CREATE ROLE samgrove_security_owner/);
  assert.match(roleSql, /BYPASSRLS/);
  assert.ok(roleSql.includes('ALTER FUNCTION samgrove_security.authorize_tx_context(text, text, text, bigint, text, text)\n  OWNER TO samgrove_security_owner;'));
  assert.ok(roleSql.includes('ALTER ROLE samgrove_app_runtime\n  SET search_path = pg_catalog, public, pg_temp;'));
  assert.match(roleSql, /REVOKE ALL ON SCHEMA public FROM PUBLIC, anon, authenticated, service_role/);
  assert.ok(roleSql.includes('REVOKE INSERT, UPDATE, DELETE ON TABLE public.users FROM samgrove_app_runtime;'));
  assert.ok(roleSql.includes('GRANT EXECUTE ON FUNCTION samgrove_security.authorize_tx_context(text, text, text, bigint, text, text)'));
  assert.doesNotMatch(roleSql, /ai_studio_admin/);
  assert.ok(rlsSql.includes('CREATE TABLE IF NOT EXISTS samgrove_security.used_nonces'));
  assert.equal(rlsSql.includes('CREATE UNLOGGED TABLE IF NOT EXISTS samgrove_security.used_nonces'), false);
  assert.match(roleDown, /ALTER ROLE samgrove_app_runtime NOLOGIN/);
  assert.match(roleDown, /REVOKE ALL ON ALL TABLES IN SCHEMA public FROM samgrove_app_runtime/);
});

// -----------------------------------------------------------------------------
// 3. Real PostgreSQL Adversarial Tests (GUC Spoofing, Signed Context, 27-Table Isolation)
// -----------------------------------------------------------------------------

const rlsTestDatabaseUrl = process.env.SAMGROVE_RLS_TEST_DATABASE_URL;
const rlsTestLocalMode = process.env.SAMGROVE_RLS_TEST_LOCAL === 'true';
const hasDbEnv =
  process.env.SAMGROVE_RUN_POSTGRES_INTEGRATION === 'true' &&
  Boolean(rlsTestDatabaseUrl) &&
  (rlsTestLocalMode || Boolean(process.env.SAMGROVE_RLS_TEST_DATABASE_SSL_CA_PATH));

function resolveRlsTestConnection() {
  if (!rlsTestLocalMode) {
    return loadSupabasePgConnection(
      rlsTestDatabaseUrl!,
      process.env.SAMGROVE_RLS_TEST_DATABASE_SSL_CA_PATH!
    );
  }

  const parsed = new URL(rlsTestDatabaseUrl!);
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!['127.0.0.1', 'localhost', '::1'].includes(hostname)) {
    throw new Error('Local RLS integration mode is restricted to loopback PostgreSQL hosts.');
  }

  return { connectionString: rlsTestDatabaseUrl!, ssl: false };
}

test(
  'Opt-in PostgreSQL adversarial security review: GUC spoofing blocked, HMAC+DB-truth enforced, all 27 tables isolated',
  { skip: hasDbEnv ? false : 'Set SAMGROVE_RUN_POSTGRES_INTEGRATION=true with a dedicated test database URL and CA path, or use the loopback-only local test runner' },
  async (t) => {
    const testConnection = resolveRlsTestConnection();
    const tempClient = new Client({
      connectionString: testConnection.connectionString,
      ssl: testConnection.ssl,
      connectionTimeoutMillis: 15000,
      application_name: 'samgrove-rls-isolated-integration-test',
    });
    await tempClient.connect();
    await tempClient.query('SET search_path = pg_temp, pg_catalog, public');
    const tempDb = drizzle(tempClient, { schema }) as unknown as SchemaDatabase;

    try {
      // Create pg_temp shadow tables covering all security-relevant tables + private state tables
      await tempClient.query(`
        CREATE TEMP TABLE _sec_signing_secrets (
          id integer PRIMARY KEY,
          hmac_secret text NOT NULL
        );
        INSERT INTO _sec_signing_secrets (id, hmac_secret) VALUES (1, '${TEST_SIGNING_SECRET}');

        CREATE TEMP TABLE _sec_tx_contexts (
          backend_pid integer NOT NULL,
          tx_id xid8 NOT NULL,
          mode text NOT NULL,
          tenant_id uuid,
          user_uid text NOT NULL,
          expires_at timestamptz NOT NULL,
          PRIMARY KEY (backend_pid, tx_id)
        );

        CREATE TEMP TABLE _sec_used_nonces (
          nonce text PRIMARY KEY,
          expires_at timestamptz NOT NULL
        );

        CREATE TEMP TABLE _sec_gatekeeper_locks (
          backend_pid integer NOT NULL,
          tx_id xid8 NOT NULL,
          purpose text NOT NULL,
          PRIMARY KEY (backend_pid, tx_id)
        );

        CREATE TEMP TABLE tenants (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
          slug text NOT NULL UNIQUE,
          name text NOT NULL,
          tenant_type text NOT NULL DEFAULT 'external',
          status text NOT NULL DEFAULT 'active',
          country_code text NOT NULL DEFAULT 'BD',
          currency text NOT NULL DEFAULT 'BDT',
          default_locale text NOT NULL DEFAULT 'en',
          isolation_mode text NOT NULL DEFAULT 'shared_rls',
          logo_url text,
          theme_config jsonb NOT NULL,
          contact_email text,
          created_at timestamp NOT NULL DEFAULT now(),
          updated_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE users (
          uid text PRIMARY KEY,
          email text NOT NULL,
          display_name text,
          is_platform_owner boolean NOT NULL DEFAULT false,
          status text NOT NULL DEFAULT 'active',
          created_at timestamp NOT NULL DEFAULT now(),
          last_seen_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE roles (
          id serial PRIMARY KEY,
          slug text NOT NULL UNIQUE,
          name text NOT NULL,
          scope text NOT NULL DEFAULT 'tenant',
          description text NOT NULL
        );

        CREATE TEMP TABLE permissions (
          id serial PRIMARY KEY,
          key text NOT NULL UNIQUE,
          module_key text NOT NULL,
          description text NOT NULL
        );

        CREATE TEMP TABLE role_permissions (
          id serial PRIMARY KEY,
          role_id integer NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
          permission_id integer NOT NULL REFERENCES permissions(id) ON DELETE CASCADE
        );

        CREATE TEMP TABLE platform_modules (
          key text PRIMARY KEY,
          name text NOT NULL,
          category text NOT NULL,
          description text NOT NULL,
          default_enabled boolean NOT NULL DEFAULT false,
          is_core boolean NOT NULL DEFAULT false,
          sort_order integer NOT NULL DEFAULT 0
        );

        CREATE TEMP TABLE tenant_memberships (
          id serial PRIMARY KEY,
          tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
          user_uid text NOT NULL REFERENCES users(uid) ON DELETE CASCADE,
          role_id integer NOT NULL REFERENCES roles(id),
          status text NOT NULL DEFAULT 'active',
          created_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE tenant_modules (
          id serial PRIMARY KEY,
          tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
          module_key text NOT NULL REFERENCES platform_modules(key) ON DELETE CASCADE,
          enabled boolean NOT NULL DEFAULT false,
          config jsonb NOT NULL DEFAULT '{}'::jsonb,
          updated_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE tenant_domains (
          id serial PRIMARY KEY,
          tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
          hostname text NOT NULL UNIQUE,
          experience_type text NOT NULL DEFAULT 'corporate',
          verification_token text NOT NULL,
          verification_status text NOT NULL DEFAULT 'pending',
          ssl_status text NOT NULL DEFAULT 'not_provisioned',
          is_primary boolean NOT NULL DEFAULT false,
          created_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE samgrove_inquiries (
          id serial PRIMARY KEY,
          tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
          full_name text NOT NULL,
          company_name text NOT NULL,
          email text NOT NULL,
          country_code text NOT NULL DEFAULT 'BD',
          product_slug text NOT NULL,
          deployment_preference text NOT NULL DEFAULT 'cloud',
          message text NOT NULL,
          status text NOT NULL DEFAULT 'new',
          created_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE audit_logs (
          id serial PRIMARY KEY,
          actor_uid text,
          actor_email text,
          tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
          action text NOT NULL,
          resource_type text NOT NULL,
          resource_id text,
          metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
          created_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE software_products (
          id serial PRIMARY KEY,
          slug text NOT NULL UNIQUE,
          name text NOT NULL,
          tagline text NOT NULL,
          tagline_bn text NOT NULL,
          category text NOT NULL,
          description text NOT NULL,
          description_bn text NOT NULL,
          status text NOT NULL DEFAULT 'active',
          logo_slot_url text,
          screenshot_slot_url text,
          supported_deployment_types jsonb NOT NULL DEFAULT '["cloud","self_hosted"]'::jsonb,
          base_pricing_bdt integer NOT NULL DEFAULT 0,
          base_pricing_usd integer NOT NULL DEFAULT 0,
          features jsonb NOT NULL DEFAULT '[]'::jsonb,
          modules jsonb NOT NULL DEFAULT '[]'::jsonb,
          sort_order integer NOT NULL DEFAULT 0,
          updated_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE license_plans (
          id serial PRIMARY KEY,
          product_id integer NOT NULL REFERENCES software_products(id) ON DELETE CASCADE,
          slug text NOT NULL UNIQUE,
          name text NOT NULL,
          license_type text NOT NULL,
          cloud_install_limit integer NOT NULL DEFAULT 1,
          self_hosted_install_limit integer NOT NULL DEFAULT 1,
          cloud_domain_limit integer NOT NULL DEFAULT 1,
          self_hosted_domain_limit integer NOT NULL DEFAULT 1,
          branch_limit integer NOT NULL DEFAULT 1,
          offline_grace_days integer NOT NULL DEFAULT 30,
          update_entitlement_months integer NOT NULL DEFAULT 12,
          support_entitlement_months integer NOT NULL DEFAULT 12,
          price_bdt integer NOT NULL DEFAULT 0,
          price_usd integer NOT NULL DEFAULT 0,
          included_modules jsonb NOT NULL DEFAULT '[]'::jsonb
        );

        CREATE TEMP TABLE licensed_companies (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
          company_code text NOT NULL UNIQUE,
          name text NOT NULL,
          legal_name text,
          primary_email text NOT NULL,
          phone text,
          country_code text NOT NULL DEFAULT 'BD',
          billing_currency text NOT NULL DEFAULT 'BDT',
          linked_tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
          status text NOT NULL DEFAULT 'active',
          created_at timestamp NOT NULL DEFAULT now(),
          updated_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE company_licenses (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
          license_key text NOT NULL UNIQUE,
          license_key_hash text,
          license_key_masked text,
          company_id uuid REFERENCES licensed_companies(id) ON DELETE SET NULL,
          company_name text NOT NULL,
          company_email text NOT NULL,
          linked_tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
          product_id integer NOT NULL REFERENCES software_products(id),
          plan_id integer NOT NULL REFERENCES license_plans(id),
          license_type text NOT NULL,
          status text NOT NULL DEFAULT 'active',
          installation_type_support text NOT NULL DEFAULT 'hybrid',
          cloud_install_limit integer NOT NULL DEFAULT 1,
          self_hosted_install_limit integer NOT NULL DEFAULT 1,
          cloud_domain_limit integer NOT NULL DEFAULT 1,
          self_hosted_domain_limit integer NOT NULL DEFAULT 1,
          branch_limit integer NOT NULL DEFAULT 1,
          offline_grace_days integer NOT NULL DEFAULT 30,
          issued_at timestamp NOT NULL DEFAULT now(),
          expires_at timestamp,
          updates_until timestamp,
          support_until timestamp,
          last_renewed_at timestamp,
          suspended_at timestamp,
          suspended_reason text,
          revoked_at timestamp,
          revoked_reason text,
          entitled_modules jsonb NOT NULL DEFAULT '[]'::jsonb,
          entitled_addons jsonb NOT NULL DEFAULT '[]'::jsonb,
          notes text
        );

        CREATE TEMP TABLE license_entitlements (
          id serial PRIMARY KEY,
          license_id uuid NOT NULL REFERENCES company_licenses(id) ON DELETE CASCADE,
          item_key text NOT NULL,
          item_name text NOT NULL,
          item_kind text NOT NULL,
          is_core boolean NOT NULL DEFAULT false,
          status text NOT NULL DEFAULT 'active',
          purchased_at timestamp NOT NULL DEFAULT now(),
          expires_at timestamp,
          updates_until timestamp,
          support_until timestamp,
          granted_by_uid text,
          notes text
        );

        CREATE TEMP TABLE license_installations (
          id serial PRIMARY KEY,
          license_id uuid NOT NULL REFERENCES company_licenses(id) ON DELETE CASCADE,
          installation_uuid text NOT NULL UNIQUE,
          installation_type text NOT NULL,
          domain text NOT NULL,
          domain_verified boolean NOT NULL DEFAULT false,
          branch_code text NOT NULL DEFAULT 'HQ',
          branch_name text NOT NULL DEFAULT 'Headquarters',
          app_version text NOT NULL DEFAULT '1.0.0',
          environment_label text NOT NULL DEFAULT 'production',
          status text NOT NULL DEFAULT 'active',
          revoked_at timestamp,
          revoked_reason text,
          last_validated_at timestamp NOT NULL DEFAULT now(),
          last_token_id text,
          created_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE license_history_events (
          id serial PRIMARY KEY,
          license_id uuid NOT NULL REFERENCES company_licenses(id) ON DELETE CASCADE,
          event_type text NOT NULL,
          actor_uid text,
          actor_email text,
          previous_state jsonb NOT NULL DEFAULT '{}'::jsonb,
          new_state jsonb NOT NULL DEFAULT '{}'::jsonb,
          reason text,
          created_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE license_domains (
          id serial PRIMARY KEY,
          license_id uuid NOT NULL REFERENCES company_licenses(id) ON DELETE CASCADE,
          installation_id integer REFERENCES license_installations(id) ON DELETE SET NULL,
          domain text NOT NULL,
          deployment_type text NOT NULL DEFAULT 'self_hosted',
          txt_record_name text NOT NULL,
          verification_token text NOT NULL,
          verification_status text NOT NULL DEFAULT 'pending',
          approval_status text NOT NULL DEFAULT 'pending',
          last_checked_at timestamp,
          verified_at timestamp,
          approved_by_uid text,
          approved_at timestamp,
          removed_at timestamp,
          created_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE platform_identities (
          id serial PRIMARY KEY,
          brand_name text NOT NULL DEFAULT 'SAMGROVE',
          parent_company text NOT NULL DEFAULT 'SR Tech & Communication',
          attribution_text text NOT NULL DEFAULT 'SAMGROVE — A Technology Brand of SR Tech & Communication.',
          primary_market text NOT NULL DEFAULT 'BD',
          default_currency text NOT NULL DEFAULT 'BDT',
          supported_locales jsonb NOT NULL DEFAULT '["en","bn"]'::jsonb,
          supported_currencies jsonb NOT NULL DEFAULT '["BDT","USD"]'::jsonb,
          logo_asset_slot text,
          created_at timestamp NOT NULL DEFAULT now(),
          updated_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE company_branches (
          id serial PRIMARY KEY,
          license_id uuid NOT NULL REFERENCES company_licenses(id) ON DELETE CASCADE,
          company_id uuid REFERENCES licensed_companies(id) ON DELETE SET NULL,
          branch_code text NOT NULL,
          branch_name text NOT NULL,
          city text,
          country_code text NOT NULL DEFAULT 'BD',
          status text NOT NULL DEFAULT 'active',
          created_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE product_modules_catalog (
          id serial PRIMARY KEY,
          product_id integer NOT NULL REFERENCES software_products(id) ON DELETE CASCADE,
          module_key text NOT NULL,
          name text NOT NULL,
          kind text NOT NULL DEFAULT 'module',
          description text NOT NULL,
          price_bdt integer NOT NULL DEFAULT 0,
          price_usd integer NOT NULL DEFAULT 0,
          default_update_months integer NOT NULL DEFAULT 12
        );

        CREATE TEMP TABLE software_releases (
          id serial PRIMARY KEY,
          product_id integer NOT NULL REFERENCES software_products(id) ON DELETE CASCADE,
          version text NOT NULL,
          channel text NOT NULL DEFAULT 'stable',
          checksum_sha256 text NOT NULL,
          min_compatible_version text NOT NULL DEFAULT '1.0.0',
          release_notes text NOT NULL,
          approval_status text NOT NULL DEFAULT 'pending',
          approved_by_uid text,
          approved_at timestamp,
          created_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE license_transfer_requests (
          id serial PRIMARY KEY,
          license_id uuid NOT NULL REFERENCES company_licenses(id) ON DELETE CASCADE,
          installation_id integer REFERENCES license_installations(id) ON DELETE SET NULL,
          request_type text NOT NULL,
          requested_by_email text NOT NULL,
          current_value text NOT NULL,
          requested_value text NOT NULL,
          reason text NOT NULL,
          status text NOT NULL DEFAULT 'pending',
          reviewed_by_uid text,
          reviewed_at timestamp,
          created_at timestamp NOT NULL DEFAULT now()
        );

        CREATE TEMP TABLE license_validation_logs (
          id serial PRIMARY KEY,
          license_id uuid NOT NULL REFERENCES company_licenses(id) ON DELETE CASCADE,
          installation_uuid text NOT NULL,
          event_type text NOT NULL,
          outcome text NOT NULL,
          ip_address text,
          details jsonb NOT NULL DEFAULT '{}'::jsonb,
          created_at timestamp NOT NULL DEFAULT now()
        );
      `);

      const theme = JSON.stringify({
        mode: 'dark',
        accentPrimary: '#10b981',
        accentSecondary: '#38bdf8',
        storefrontExperience: 'corporate',
        headerNavigation: [],
      });

      await tempClient.query(
        `INSERT INTO pg_temp.tenants (id, slug, name, tenant_type, status, theme_config) VALUES
          ($1, 'samgrove-primary', 'SAMGROVE', 'primary', 'active', $5::jsonb),
          ($2, 'alpha-corp', 'Alpha Corp', 'external', 'active', $5::jsonb),
          ($3, 'beta-corp', 'Beta Corp', 'external', 'active', $5::jsonb),
          ($4, 'suspended-corp', 'Suspended Corp', 'external', 'suspended', $5::jsonb)`,
        [PRIMARY_TENANT_ID, TENANT_A_ID, TENANT_B_ID, TENANT_SUSPENDED_ID, theme]
      );

      await tempClient.query(`
        INSERT INTO pg_temp.users (uid, email, display_name, is_platform_owner) VALUES
          ('${OWNER_UID}', 'owner@samgrove.com', 'Owner', true),
          ('${ALICE_UID}', 'alice@alpha.com', 'Alice', false),
          ('${BOB_UID}', 'bob@beta.com', 'Bob', false),
          ('${OFFICER_UID}', 'officer@samgrove.com', 'Licensing Officer', false);

        INSERT INTO pg_temp.roles (id, slug, name, scope, description) VALUES
          (1, 'platform_owner', 'Platform Owner', 'platform', 'Full platform access'),
          (2, 'tenant_admin', 'Tenant Admin', 'tenant', 'Tenant administrator'),
          (3, 'licensing_officer', 'Licensing Officer', 'licensing', 'Central Licensing administrator');

        INSERT INTO pg_temp.platform_modules (key, name, category, description) VALUES
          ('analytics', 'Analytics', 'insights', 'Tenant analytics'),
          ('billing', 'Billing', 'commerce', 'Tenant billing');

        INSERT INTO pg_temp.tenant_memberships (tenant_id, user_uid, role_id) VALUES
          ('${PRIMARY_TENANT_ID}', '${OWNER_UID}', 1),
          ('${PRIMARY_TENANT_ID}', '${OFFICER_UID}', 3),
          ('${TENANT_A_ID}', '${ALICE_UID}', 2),
          ('${TENANT_B_ID}', '${BOB_UID}', 2),
          ('${TENANT_SUSPENDED_ID}', '${ALICE_UID}', 2);

        INSERT INTO pg_temp.tenant_modules (tenant_id, module_key, enabled) VALUES
          ('${TENANT_A_ID}', 'analytics', true),
          ('${TENANT_B_ID}', 'analytics', true),
          ('${TENANT_B_ID}', 'billing', false);

        INSERT INTO pg_temp.tenant_domains (tenant_id, hostname, verification_token) VALUES
          ('${TENANT_A_ID}', 'alpha.example.com', 'tok-a'),
          ('${TENANT_B_ID}', 'beta.example.com', 'tok-b');

        INSERT INTO pg_temp.samgrove_inquiries (tenant_id, full_name, company_name, email, product_slug, message) VALUES
          ('${PRIMARY_TENANT_ID}', 'Prospect Primary', 'Primary Co', 'p@example.com', 'bikribolt', 'Hello'),
          ('${TENANT_A_ID}', 'Inquiry A', 'Alpha', 'a@alpha.com', 'bikribolt', 'Tenant A lead'),
          ('${TENANT_B_ID}', 'Inquiry B', 'Beta', 'b@beta.com', 'campus-suite', 'Tenant B lead');

        INSERT INTO pg_temp.audit_logs (actor_uid, tenant_id, action, resource_type, resource_id) VALUES
          ('${ALICE_UID}', '${TENANT_A_ID}', 'module.toggled', 'tenant_module', 'analytics'),
          ('${BOB_UID}', '${TENANT_B_ID}', 'module.toggled', 'tenant_module', 'billing'),
          ('${OFFICER_UID}', NULL, 'license.issued', 'company_license', '${LICENSE_UNLINKED_ID}');

        INSERT INTO pg_temp.software_products (id, slug, name, tagline, tagline_bn, category, description, description_bn) VALUES
          (1, 'bikribolt', 'BikriBolt', 'POS', 'পিওএস', 'commerce', 'Retail POS', 'রিটেইল');

        INSERT INTO pg_temp.license_plans (id, product_id, slug, name, license_type) VALUES
          (1, 1, 'bikribolt-annual', 'Annual Plan', 'annual');

        INSERT INTO pg_temp.licensed_companies (id, company_code, name, primary_email, linked_tenant_id) VALUES
          ('${COMPANY_UNLINKED_ID}', 'CMP-UNLINKED', 'Standalone Co', 'ops@standalone.example', NULL),
          ('${COMPANY_A_ID}', 'CMP-ALPHA', 'Alpha Co', 'ops@alpha.example', '${TENANT_A_ID}'),
          ('${COMPANY_B_ID}', 'CMP-BETA', 'Beta Co', 'ops@beta.example', '${TENANT_B_ID}');

        INSERT INTO pg_temp.company_licenses (id, license_key, license_key_hash, company_id, company_name, company_email, linked_tenant_id, product_id, plan_id, license_type) VALUES
          ('${LICENSE_UNLINKED_ID}', 'SG-MASK-0001', 'hash-unlinked', '${COMPANY_UNLINKED_ID}', 'Standalone Co', 'ops@standalone.example', NULL, 1, 1, 'annual'),
          ('${LICENSE_A_ID}', 'SG-MASK-0002', 'hash-alpha', '${COMPANY_A_ID}', 'Alpha Co', 'ops@alpha.example', '${TENANT_A_ID}', 1, 1, 'annual'),
          ('${LICENSE_B_ID}', 'SG-MASK-0003', 'hash-beta', '${COMPANY_B_ID}', 'Beta Co', 'ops@beta.example', '${TENANT_B_ID}', 1, 1, 'annual');

        INSERT INTO pg_temp.license_entitlements (license_id, item_key, item_name, item_kind) VALUES
          ('${LICENSE_A_ID}', 'analytics', 'Analytics', 'module'),
          ('${LICENSE_B_ID}', 'billing', 'Billing', 'module'),
          ('${LICENSE_UNLINKED_ID}', 'inventory_warehouse', 'Inventory', 'module');

        INSERT INTO pg_temp.license_installations (license_id, installation_uuid, installation_type, domain) VALUES
          ('${LICENSE_A_ID}', 'inst-alpha-001', 'cloud', 'alpha.example.com'),
          ('${LICENSE_UNLINKED_ID}', 'inst-unlinked-001', 'self_hosted', 'pos.standalone.example');

        INSERT INTO pg_temp.license_history_events (license_id, event_type, actor_uid) VALUES
          ('${LICENSE_A_ID}', 'created', '${OFFICER_UID}'),
          ('${LICENSE_UNLINKED_ID}', 'created', '${OFFICER_UID}');
      `);

      // Install the exact pg_temp equivalent of `samgrove_security` verification functions & policies
      await tempClient.query(`
        CREATE OR REPLACE FUNCTION pg_temp._hmac_sha256_hex(p_key text, p_message text)
        RETURNS text LANGUAGE plpgsql AS $$
        DECLARE
          v_key bytea := pg_catalog.convert_to(p_key, 'UTF8');
          v_ipad bytea := pg_catalog.decode(pg_catalog.repeat('36', 64), 'hex');
          v_opad bytea := pg_catalog.decode(pg_catalog.repeat('5c', 64), 'hex');
          v_i integer;
          v_b integer;
        BEGIN
          IF pg_catalog.length(v_key) > 64 THEN v_key := pg_catalog.sha256(v_key); END IF;
          IF pg_catalog.length(v_key) < 64 THEN
            v_key := v_key || pg_catalog.decode(pg_catalog.repeat('00', 64 - pg_catalog.length(v_key)), 'hex');
          END IF;
          FOR v_i IN 0..63 LOOP
            v_b := pg_catalog.get_byte(v_key, v_i);
            v_ipad := pg_catalog.set_byte(v_ipad, v_i, v_b # 54);
            v_opad := pg_catalog.set_byte(v_opad, v_i, v_b # 92);
          END LOOP;
          RETURN pg_catalog.encode(
            pg_catalog.sha256(v_opad || pg_catalog.sha256(v_ipad || pg_catalog.convert_to(p_message, 'UTF8'))),
            'hex'
          );
        END;
        $$;

        CREATE OR REPLACE FUNCTION pg_temp.authorize_tx_context(
          p_mode text,
          p_tenant_id text,
          p_user_uid text,
          p_issued_at_epoch bigint,
          p_nonce text,
          p_signature text
        ) RETURNS void LANGUAGE plpgsql AS $$
        DECLARE
          v_secret text;
          v_expected text;
          v_now_epoch bigint;
          v_tenant_uuid uuid := NULL;
          v_ok boolean := false;
        BEGIN
          IF p_mode NOT IN (
            'tenant_scoped','platform_owner','licensing_authority','licensing_runtime',
            'auth_lookup','public_inquiry','public_catalog','system_seed'
          ) THEN
            RAISE EXCEPTION 'Unauthorized RLS context mode' USING ERRCODE = '42501';
          END IF;
          IF p_user_uid IS NULL OR pg_catalog.btrim(p_user_uid) = '' THEN
            RAISE EXCEPTION 'RLS context requires non-empty user_uid' USING ERRCODE = '42501';
          END IF;
          IF p_nonce IS NULL OR pg_catalog.length(p_nonce) < 16 OR p_signature IS NULL OR p_signature !~ '^[0-9a-f]{64}$' THEN
            RAISE EXCEPTION 'Malformed RLS context proof' USING ERRCODE = '42501';
          END IF;
          v_now_epoch := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.clock_timestamp()))::bigint;
          IF pg_catalog.abs(v_now_epoch - p_issued_at_epoch) > 60 THEN
            RAISE EXCEPTION 'Expired RLS context proof' USING ERRCODE = '42501';
          END IF;

          SELECT hmac_secret INTO v_secret FROM pg_temp._sec_signing_secrets WHERE id = 1 LIMIT 1;
          v_expected := pg_temp._hmac_sha256_hex(
            v_secret,
            p_mode || '|' || COALESCE(p_tenant_id, '') || '|' || p_user_uid || '|' || p_issued_at_epoch::text || '|' || p_nonce
          );
          IF p_signature <> v_expected THEN
            RAISE EXCEPTION 'Invalid RLS context signature' USING ERRCODE = '42501';
          END IF;

          IF NOT EXISTS (
            SELECT 1 FROM pg_temp._sec_used_nonces
            WHERE nonce = p_nonce AND expires_at >= pg_catalog.clock_timestamp()
          ) THEN
            RAISE EXCEPTION 'RLS context nonce was not claimed or has expired' USING ERRCODE = '42501';
          END IF;

          IF p_tenant_id IS NOT NULL AND pg_catalog.btrim(p_tenant_id) <> '' THEN
            v_tenant_uuid := p_tenant_id::uuid;
          END IF;

          INSERT INTO pg_temp._sec_gatekeeper_locks (backend_pid, tx_id, purpose)
          VALUES (pg_catalog.pg_backend_pid(), pg_catalog.pg_current_xact_id(), 'authorize')
          ON CONFLICT (backend_pid, tx_id) DO UPDATE SET purpose = EXCLUDED.purpose;

          BEGIN
            IF p_mode = 'platform_owner' THEN
              SELECT EXISTS (
                SELECT 1 FROM pg_temp.users u WHERE u.uid = p_user_uid AND u.is_platform_owner = true AND u.status = 'active'
              ) INTO v_ok;
              IF NOT v_ok THEN RAISE EXCEPTION 'DB identity verification failed for platform_owner' USING ERRCODE = '42501'; END IF;
            ELSIF p_mode = 'licensing_authority' THEN
              SELECT EXISTS (
                SELECT 1 FROM pg_temp.users u
                WHERE u.uid = p_user_uid AND u.status = 'active' AND (
                  u.is_platform_owner = true OR EXISTS (
                    SELECT 1 FROM pg_temp.tenant_memberships tm
                    JOIN pg_temp.roles r ON r.id = tm.role_id
                    JOIN pg_temp.tenants t ON t.id = tm.tenant_id
                    WHERE tm.user_uid = u.uid AND tm.status = 'active' AND t.status = 'active'
                      AND t.tenant_type = 'primary' AND t.slug = 'samgrove-primary'
                      AND r.slug IN ('platform_owner', 'licensing_officer')
                  )
                )
              ) INTO v_ok;
              IF NOT v_ok THEN RAISE EXCEPTION 'DB identity verification failed for licensing_authority' USING ERRCODE = '42501'; END IF;
            ELSIF p_mode = 'tenant_scoped' THEN
              SELECT EXISTS (
                SELECT 1 FROM pg_temp.users u
                WHERE u.uid = p_user_uid AND u.status = 'active' AND (
                  (u.is_platform_owner = true AND EXISTS (SELECT 1 FROM pg_temp.tenants t WHERE t.id = v_tenant_uuid))
                  OR EXISTS (
                    SELECT 1 FROM pg_temp.tenant_memberships tm
                    JOIN pg_temp.tenants t ON t.id = tm.tenant_id
                    WHERE tm.user_uid = u.uid AND tm.tenant_id = v_tenant_uuid
                      AND tm.status = 'active' AND t.status <> 'suspended'
                  )
                )
              ) INTO v_ok;
              IF NOT v_ok THEN RAISE EXCEPTION 'DB membership verification failed for tenant_scoped' USING ERRCODE = '42501'; END IF;
            ELSIF p_mode = 'system_seed' THEN
              SELECT pg_catalog.pg_has_role(session_user, 'samgrove_security_owner', 'MEMBER')
                INTO v_ok;
              IF NOT v_ok THEN RAISE EXCEPTION 'DB identity verification failed for system_seed' USING ERRCODE = '42501'; END IF;
            END IF;
          EXCEPTION WHEN OTHERS THEN
            DELETE FROM pg_temp._sec_gatekeeper_locks
            WHERE backend_pid = pg_catalog.pg_backend_pid() AND tx_id = pg_catalog.pg_current_xact_id();
            RAISE;
          END;

          DELETE FROM pg_temp._sec_gatekeeper_locks
          WHERE backend_pid = pg_catalog.pg_backend_pid() AND tx_id = pg_catalog.pg_current_xact_id();

          DELETE FROM pg_temp._sec_tx_contexts WHERE backend_pid = pg_catalog.pg_backend_pid();
          INSERT INTO pg_temp._sec_tx_contexts (backend_pid, tx_id, mode, tenant_id, user_uid, expires_at)
          VALUES (
            pg_catalog.pg_backend_pid(),
            pg_catalog.pg_current_xact_id(),
            p_mode,
            v_tenant_uuid,
            p_user_uid,
            pg_catalog.clock_timestamp() + interval '10 minutes'
          );
        END;
        $$;

        CREATE OR REPLACE FUNCTION pg_temp.sync_authenticated_user(
          p_uid text, p_email text, p_display_name text, p_grant_owner boolean,
          p_issued_at_epoch bigint, p_nonce text, p_signature text
        ) RETURNS TABLE (uid text, email text, display_name text, is_platform_owner boolean, status text)
        LANGUAGE plpgsql AS $$
        #variable_conflict use_column
        DECLARE
          v_secret text;
          v_expected text;
        BEGIN
          SELECT hmac_secret INTO v_secret FROM pg_temp._sec_signing_secrets WHERE id = 1 LIMIT 1;
          v_expected := pg_temp._hmac_sha256_hex(
            v_secret,
            'sync_user|' ||
            pg_catalog.octet_length(pg_catalog.convert_to(p_uid, 'UTF8'))::text || ':' || p_uid || '|' ||
            pg_catalog.octet_length(pg_catalog.convert_to(p_email, 'UTF8'))::text || ':' || p_email || '|' ||
            pg_catalog.octet_length(pg_catalog.convert_to(COALESCE(p_display_name, ''), 'UTF8'))::text || ':' || COALESCE(p_display_name, '') || '|' ||
            CASE WHEN p_grant_owner THEN 'true' ELSE 'false' END || '|' ||
            p_issued_at_epoch::text || '|' || p_nonce
          );
          IF p_signature <> v_expected THEN
            RAISE EXCEPTION 'Invalid user sync signature' USING ERRCODE = '42501';
          END IF;
          INSERT INTO pg_temp._sec_used_nonces (nonce, expires_at)
          VALUES (p_nonce, pg_catalog.clock_timestamp() + interval '120 seconds');

          INSERT INTO pg_temp._sec_gatekeeper_locks (backend_pid, tx_id, purpose)
          VALUES (pg_catalog.pg_backend_pid(), pg_catalog.pg_current_xact_id(), 'sync_user')
          ON CONFLICT (backend_pid, tx_id) DO UPDATE SET purpose = EXCLUDED.purpose;

          BEGIN
            RETURN QUERY
            INSERT INTO pg_temp.users (uid, email, display_name, is_platform_owner)
            VALUES (p_uid, p_email, p_display_name, p_grant_owner)
            ON CONFLICT (uid) DO UPDATE SET
              email = EXCLUDED.email,
              display_name = EXCLUDED.display_name,
              is_platform_owner = CASE WHEN p_grant_owner THEN true ELSE users.is_platform_owner END
            RETURNING users.uid, users.email, users.display_name, users.is_platform_owner, users.status;
          EXCEPTION WHEN OTHERS THEN
            DELETE FROM pg_temp._sec_gatekeeper_locks
            WHERE backend_pid = pg_catalog.pg_backend_pid() AND tx_id = pg_catalog.pg_current_xact_id();
            RAISE;
          END;

          DELETE FROM pg_temp._sec_gatekeeper_locks
          WHERE backend_pid = pg_catalog.pg_backend_pid() AND tx_id = pg_catalog.pg_current_xact_id();
        END;
        $$;

        CREATE OR REPLACE FUNCTION pg_temp.current_mode() RETURNS text LANGUAGE sql STABLE AS $$
          SELECT mode FROM pg_temp._sec_tx_contexts
          WHERE backend_pid = pg_catalog.pg_backend_pid()
            AND tx_id = pg_catalog.pg_current_xact_id_if_assigned()
            AND expires_at > pg_catalog.clock_timestamp()
          LIMIT 1;
        $$;
        CREATE OR REPLACE FUNCTION pg_temp.current_tenant_id() RETURNS uuid LANGUAGE sql STABLE AS $$
          SELECT tenant_id FROM pg_temp._sec_tx_contexts
          WHERE backend_pid = pg_catalog.pg_backend_pid()
            AND tx_id = pg_catalog.pg_current_xact_id_if_assigned()
            AND expires_at > pg_catalog.clock_timestamp()
          LIMIT 1;
        $$;
        CREATE OR REPLACE FUNCTION pg_temp.current_user_uid() RETURNS text LANGUAGE sql STABLE AS $$
          SELECT user_uid FROM pg_temp._sec_tx_contexts
          WHERE backend_pid = pg_catalog.pg_backend_pid()
            AND tx_id = pg_catalog.pg_current_xact_id_if_assigned()
            AND expires_at > pg_catalog.clock_timestamp()
          LIMIT 1;
        $$;
        CREATE OR REPLACE FUNCTION pg_temp._in_gatekeeper(p_purpose text) RETURNS boolean LANGUAGE sql STABLE AS $$
          SELECT EXISTS (
            SELECT 1 FROM pg_temp._sec_gatekeeper_locks
            WHERE backend_pid = pg_catalog.pg_backend_pid()
              AND tx_id = pg_catalog.pg_current_xact_id_if_assigned()
              AND purpose = p_purpose
          );
        $$;
      `);

      // Apply the exact RLS policies from 0001_rls_policies.sql against our pg_temp shadow tables
      await tempClient.query(`
        ALTER TABLE pg_temp.tenants ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.tenants FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenants_select ON pg_temp.tenants FOR SELECT USING (
          pg_temp._in_gatekeeper('authorize')
          OR pg_temp.current_mode() IN ('platform_owner', 'system_seed')
          OR (pg_temp.current_mode() = 'tenant_scoped' AND id = pg_temp.current_tenant_id())
          OR (pg_temp.current_mode() = 'auth_lookup' AND pg_temp.current_user_uid() IS NOT NULL AND (
            slug = 'samgrove-primary'
            OR EXISTS (SELECT 1 FROM pg_temp.tenant_memberships tm WHERE tm.tenant_id = tenants.id AND tm.user_uid = pg_temp.current_user_uid())
          ))
          OR (pg_temp.current_mode() = 'public_inquiry' AND slug = 'samgrove-primary' AND tenant_type = 'primary')
        );
        CREATE POLICY tenants_insert ON pg_temp.tenants FOR INSERT WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'system_seed'));
        CREATE POLICY tenants_update ON pg_temp.tenants FOR UPDATE USING (pg_temp.current_mode() IN ('platform_owner', 'system_seed')) WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'system_seed'));
        CREATE POLICY tenants_delete ON pg_temp.tenants FOR DELETE USING (pg_temp.current_mode() IN ('platform_owner', 'system_seed'));

        ALTER TABLE pg_temp.users ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.users FORCE ROW LEVEL SECURITY;
        CREATE POLICY users_select ON pg_temp.users FOR SELECT USING (
          pg_temp._in_gatekeeper('authorize')
          OR pg_temp._in_gatekeeper('sync_user')
          OR pg_temp.current_mode() IN ('platform_owner', 'system_seed')
          OR (pg_temp.current_mode() IN ('auth_lookup', 'tenant_scoped') AND uid = pg_temp.current_user_uid())
        );
        CREATE POLICY users_insert ON pg_temp.users FOR INSERT WITH CHECK (pg_temp._in_gatekeeper('sync_user') OR pg_temp.current_mode() IN ('platform_owner', 'system_seed'));
        CREATE POLICY users_update ON pg_temp.users FOR UPDATE USING (pg_temp._in_gatekeeper('sync_user') OR pg_temp.current_mode() IN ('platform_owner', 'system_seed')) WITH CHECK (pg_temp._in_gatekeeper('sync_user') OR pg_temp.current_mode() IN ('platform_owner', 'system_seed'));
        CREATE POLICY users_delete ON pg_temp.users FOR DELETE USING (pg_temp.current_mode() IN ('platform_owner', 'system_seed'));

        ALTER TABLE pg_temp.roles ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.roles FORCE ROW LEVEL SECURITY;
        CREATE POLICY roles_select ON pg_temp.roles FOR SELECT USING (pg_temp._in_gatekeeper('authorize') OR pg_temp.current_mode() IN ('platform_owner', 'licensing_authority', 'tenant_scoped', 'auth_lookup', 'system_seed'));
        CREATE POLICY roles_insert ON pg_temp.roles FOR INSERT WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'system_seed'));

        ALTER TABLE pg_temp.tenant_memberships ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.tenant_memberships FORCE ROW LEVEL SECURITY;
        CREATE POLICY tm_select ON pg_temp.tenant_memberships FOR SELECT USING (
          pg_temp._in_gatekeeper('authorize')
          OR pg_temp.current_mode() IN ('platform_owner', 'system_seed')
          OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id())
          OR (pg_temp.current_mode() = 'auth_lookup' AND user_uid = pg_temp.current_user_uid())
        );
        CREATE POLICY tm_insert ON pg_temp.tenant_memberships FOR INSERT WITH CHECK (
          pg_temp.current_mode() IN ('platform_owner', 'system_seed')
          OR (
            pg_temp.current_mode() = 'tenant_scoped'
            AND tenant_id = pg_temp.current_tenant_id()
            AND EXISTS (
              SELECT 1 FROM pg_temp.roles r WHERE r.id = tenant_memberships.role_id AND r.scope = 'tenant'
            )
          )
        );
        CREATE POLICY tm_update ON pg_temp.tenant_memberships FOR UPDATE
          USING (
            pg_temp.current_mode() IN ('platform_owner', 'system_seed')
            OR (
              pg_temp.current_mode() = 'tenant_scoped'
              AND tenant_id = pg_temp.current_tenant_id()
              AND EXISTS (
                SELECT 1 FROM pg_temp.roles r WHERE r.id = tenant_memberships.role_id AND r.scope = 'tenant'
              )
            )
          )
          WITH CHECK (
            pg_temp.current_mode() IN ('platform_owner', 'system_seed')
            OR (
              pg_temp.current_mode() = 'tenant_scoped'
              AND tenant_id = pg_temp.current_tenant_id()
              AND EXISTS (
                SELECT 1 FROM pg_temp.roles r WHERE r.id = tenant_memberships.role_id AND r.scope = 'tenant'
              )
            )
          );
        CREATE POLICY tm_delete ON pg_temp.tenant_memberships FOR DELETE USING (
          pg_temp.current_mode() IN ('platform_owner', 'system_seed')
          OR (
            pg_temp.current_mode() = 'tenant_scoped'
            AND tenant_id = pg_temp.current_tenant_id()
            AND EXISTS (
              SELECT 1 FROM pg_temp.roles r WHERE r.id = tenant_memberships.role_id AND r.scope = 'tenant'
            )
          )
        );

        ALTER TABLE pg_temp.tenant_modules ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.tenant_modules FORCE ROW LEVEL SECURITY;
        CREATE POLICY tmod_select ON pg_temp.tenant_modules FOR SELECT USING (pg_temp.current_mode() IN ('platform_owner', 'system_seed') OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id()));
        CREATE POLICY tmod_insert ON pg_temp.tenant_modules FOR INSERT WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'system_seed') OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id()));
        CREATE POLICY tmod_update ON pg_temp.tenant_modules FOR UPDATE USING (pg_temp.current_mode() IN ('platform_owner', 'system_seed') OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id())) WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'system_seed') OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id()));
        CREATE POLICY tmod_delete ON pg_temp.tenant_modules FOR DELETE USING (pg_temp.current_mode() IN ('platform_owner', 'system_seed') OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id()));

        ALTER TABLE pg_temp.tenant_domains ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.tenant_domains FORCE ROW LEVEL SECURITY;
        CREATE POLICY tdom_select ON pg_temp.tenant_domains FOR SELECT USING (pg_temp.current_mode() IN ('platform_owner', 'system_seed') OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id()));
        CREATE POLICY tdom_insert ON pg_temp.tenant_domains FOR INSERT WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'system_seed') OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id()));
        CREATE POLICY tdom_update ON pg_temp.tenant_domains FOR UPDATE USING (pg_temp.current_mode() IN ('platform_owner', 'system_seed') OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id())) WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'system_seed') OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id()));
        CREATE POLICY tdom_delete ON pg_temp.tenant_domains FOR DELETE USING (pg_temp.current_mode() IN ('platform_owner', 'system_seed') OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id()));

        ALTER TABLE pg_temp.samgrove_inquiries ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.samgrove_inquiries FORCE ROW LEVEL SECURITY;
        CREATE POLICY inq_select ON pg_temp.samgrove_inquiries FOR SELECT USING (pg_temp.current_mode() IN ('platform_owner', 'system_seed') OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id()));
        CREATE POLICY inq_insert ON pg_temp.samgrove_inquiries FOR INSERT WITH CHECK (
          pg_temp.current_mode() IN ('platform_owner', 'system_seed')
          OR (pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id())
          OR (pg_temp.current_mode() = 'public_inquiry' AND EXISTS (SELECT 1 FROM pg_temp.tenants t WHERE t.id = samgrove_inquiries.tenant_id AND t.slug = 'samgrove-primary' AND t.tenant_type = 'primary'))
        );

        ALTER TABLE pg_temp.audit_logs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.audit_logs FORCE ROW LEVEL SECURITY;
        CREATE POLICY al_select ON pg_temp.audit_logs FOR SELECT USING (
          pg_temp.current_mode() IN ('platform_owner', 'system_seed')
          OR (tenant_id IS NOT NULL AND pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id())
          OR (tenant_id IS NULL AND pg_temp.current_mode() IN ('licensing_authority', 'licensing_runtime'))
        );
        CREATE POLICY al_insert ON pg_temp.audit_logs FOR INSERT WITH CHECK (
          pg_temp.current_mode() IN ('platform_owner', 'system_seed')
          OR (tenant_id IS NOT NULL AND pg_temp.current_mode() = 'tenant_scoped' AND tenant_id = pg_temp.current_tenant_id())
          OR (tenant_id IS NULL AND pg_temp.current_mode() IN ('licensing_authority', 'licensing_runtime'))
        );

        ALTER TABLE pg_temp.licensed_companies ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.licensed_companies FORCE ROW LEVEL SECURITY;
        CREATE POLICY lc_select ON pg_temp.licensed_companies FOR SELECT USING (pg_temp.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed') OR (linked_tenant_id IS NOT NULL AND pg_temp.current_mode() = 'tenant_scoped' AND linked_tenant_id = pg_temp.current_tenant_id()));
        CREATE POLICY lc_insert ON pg_temp.licensed_companies FOR INSERT WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));

        ALTER TABLE pg_temp.company_licenses ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.company_licenses FORCE ROW LEVEL SECURITY;
        CREATE POLICY cl_select ON pg_temp.company_licenses FOR SELECT USING (pg_temp.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed') OR (linked_tenant_id IS NOT NULL AND pg_temp.current_mode() = 'tenant_scoped' AND linked_tenant_id = pg_temp.current_tenant_id()));
        CREATE POLICY cl_insert ON pg_temp.company_licenses FOR INSERT WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));

        ALTER TABLE pg_temp.license_entitlements ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.license_entitlements FORCE ROW LEVEL SECURITY;
        CREATE POLICY le_select ON pg_temp.license_entitlements FOR SELECT USING (
          pg_temp.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed')
          OR (pg_temp.current_mode() = 'tenant_scoped' AND EXISTS (
            SELECT 1 FROM pg_temp.company_licenses cl WHERE cl.id = license_entitlements.license_id AND cl.linked_tenant_id = pg_temp.current_tenant_id()
          ))
        );
        CREATE POLICY le_insert ON pg_temp.license_entitlements FOR INSERT WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));

        ALTER TABLE pg_temp.license_installations ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.license_installations FORCE ROW LEVEL SECURITY;
        CREATE POLICY li_select ON pg_temp.license_installations FOR SELECT USING (pg_temp.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
        CREATE POLICY li_insert ON pg_temp.license_installations FOR INSERT WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));

        ALTER TABLE pg_temp.license_history_events ENABLE ROW LEVEL SECURITY;
        ALTER TABLE pg_temp.license_history_events FORCE ROW LEVEL SECURITY;
        CREATE POLICY lhe_select ON pg_temp.license_history_events FOR SELECT USING (pg_temp.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
        CREATE POLICY lhe_insert ON pg_temp.license_history_events FOR INSERT WITH CHECK (pg_temp.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
      `);

      await tempClient.query(`SET search_path TO pg_temp, public`);

      // Exercise the policies as the real non-owner, NOBYPASSRLS application role.
      // The fixture owner (postgres) creates the temp schema/tables; grant only the
      // table/sequence/function privileges needed by this isolated test connection.
      await tempClient.query(`
        DO $grant$
        DECLARE
          v_temp_schema text := pg_catalog.pg_my_temp_schema()::regnamespace::text;
        BEGIN
          EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %s TO samgrove_app_runtime', v_temp_schema);
          EXECUTE pg_catalog.format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %s TO samgrove_app_runtime', v_temp_schema);
          EXECUTE pg_catalog.format('GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA %s TO samgrove_app_runtime', v_temp_schema);
          EXECUTE pg_catalog.format('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %s TO samgrove_app_runtime', v_temp_schema);
        END
        $grant$;
        SET ROLE samgrove_app_runtime;
      `);

      const claimTestNonce = async (signed: {
        nonce: string;
      }): Promise<void> => {
        await tempClient.query(
          'DELETE FROM pg_temp._sec_used_nonces WHERE expires_at < pg_catalog.clock_timestamp()'
        );
        try {
          // This query is intentionally outside the protected transaction: nonce
          // claims must survive a later business-transaction rollback.
          await tempClient.query(
            `INSERT INTO pg_temp._sec_used_nonces (nonce, expires_at)
             VALUES ($1, pg_catalog.clock_timestamp() + interval '120 seconds')`,
            [signed.nonce]
          );
        } catch (error) {
          if (extractPgErrorCode(error) === '23505') {
            const replayError = new Error('Replayed RLS context nonce rejected') as Error & { code: string };
            replayError.code = '42501';
            throw replayError;
          }
          throw error;
        }
      };

      const signedDbOptions = {
        executor: tempDb,
        signedContext: {
          secret: TEST_SIGNING_SECRET,
          authorizeFunction: 'pg_temp.authorize_tx_context',
        },
        claimNonce: claimTestNonce,
      };

      const assertRawQueryRejects = async (
        query: () => Promise<unknown>,
        validator: (error: unknown) => boolean
      ): Promise<void> => {
        await tempClient.query('BEGIN');
        await tempClient.query('SAVEPOINT expected_rls_rejection');
        try {
          await assert.rejects(query, validator);
        } finally {
          await tempClient.query('ROLLBACK TO SAVEPOINT expected_rls_rejection');
          await tempClient.query('ROLLBACK');
        }
      };

      await t.test('PHASE A: Direct set_config() and SET GUC spoofing cannot bypass RLS', async () => {
        // 1) Outside withTenantDb: forge every app.* flag via set_config inside raw transaction
        await tempClient.query('BEGIN');
        await tempClient.query(`
          SELECT
            set_config('app.is_platform_owner', 'true', true),
            set_config('app.is_licensing_authority', 'true', true),
            set_config('app.auth_sync_active', 'true', true),
            set_config('app.public_inquiry_insert', 'true', true),
            set_config('app.current_tenant_id', '${TENANT_B_ID}', true),
            set_config('app.current_user_uid', '${OWNER_UID}', true)
        `);
        const spoofedModules = await tempClient.query(`SELECT count(*)::int AS cnt FROM tenant_modules`);
        const spoofedLicenses = await tempClient.query(`SELECT count(*)::int AS cnt FROM company_licenses`);
        const spoofedUsers = await tempClient.query(`SELECT count(*)::int AS cnt FROM users`);
        assert.equal(Number((spoofedModules.rows[0] as { cnt: number }).cnt), 0);
        assert.equal(Number((spoofedLicenses.rows[0] as { cnt: number }).cnt), 0);
        assert.equal(Number((spoofedUsers.rows[0] as { cnt: number }).cnt), 0);

        await assert.rejects(
          () =>
            tempClient.query(
              `INSERT INTO tenant_domains (tenant_id, hostname, verification_token) VALUES ('${TENANT_B_ID}', 'forged.example.com', 'tok')`
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );
        await tempClient.query('ROLLBACK');

        // 2) Inside legitimate Tenant A session: attempt to escalate by forging app.is_platform_owner = true
        await withTenantDb(
          { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
          async (tx) => {
            await tx.execute(sql`
              SELECT
                set_config('app.is_platform_owner', 'true', true),
                set_config('app.is_licensing_authority', 'true', true),
                set_config('app.current_tenant_id', ${TENANT_B_ID}, true)
            `);
            const visibleModules = await tx.select().from(schema.tenantModules);
            assert.equal(visibleModules.length, 1);
            assert.equal(visibleModules[0].tenantId, TENANT_A_ID);

            const visibleInstalls = await tx.select().from(schema.licenseInstallations);
            assert.equal(visibleInstalls.length, 0);
          },
          signedDbOptions
        );
      });

      await t.test('PHASE A: Rejects forged signatures, expired timestamps, replayed nonces, and DB-truth mismatches', async () => {
        const nowEpoch = Math.floor(Date.now() / 1000);

        // Forged signature
        await assertRawQueryRejects(
          () =>
            tempClient.query(
              `SELECT pg_temp.authorize_tx_context('platform_owner', '', '${OWNER_UID}', ${nowEpoch}::bigint, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '${'a'.repeat(64)}')`
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );

        // Expired timestamp with valid signature
        const expiredParams = resolveSignedTxContextParams(
          { mode: 'platform_owner', userUid: OWNER_UID, isPlatformOwner: true },
          TEST_SIGNING_SECRET,
          nowEpoch - 300,
          'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
        );
        await assertRawQueryRejects(
          () =>
            tempClient.query(
              `SELECT pg_temp.authorize_tx_context($1, $2, $3, $4::bigint, $5, $6)`,
              [
                expiredParams.mode,
                expiredParams.tenantId,
                expiredParams.userUid,
                expiredParams.issuedAtEpoch,
                expiredParams.nonce,
                expiredParams.signature,
              ]
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );

        // Replay nonce attack
        const replayNonce = 'cccccccccccccccccccccccccccccccc';
        await withTenantDb(
          { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
          async (tx) => {
            assert.equal((await tx.select().from(schema.tenantModules)).length, 1);
          },
          {
            executor: tempDb,
            signedContext: {
              secret: TEST_SIGNING_SECRET,
              authorizeFunction: 'pg_temp.authorize_tx_context',
              nonce: replayNonce,
            },
            claimNonce: claimTestNonce,
          }
        );

        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
              async () => {},
              {
                executor: tempDb,
                signedContext: {
                  secret: TEST_SIGNING_SECRET,
                  authorizeFunction: 'pg_temp.authorize_tx_context',
                  nonce: replayNonce,
                },
                claimNonce: claimTestNonce,
              }
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );

        // DB-truth verification blocks Alice from using a validly signed platform_owner/licensing_authority/Tenant-B/suspended context
        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'platform_owner', userUid: ALICE_UID, isPlatformOwner: true },
              async () => {},
              signedDbOptions
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );
        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'licensing_authority', userUid: ALICE_UID, isLicensingOfficer: true },
              async () => {},
              signedDbOptions
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );
        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'tenant_scoped', tenantId: TENANT_B_ID, userUid: ALICE_UID },
              async () => {},
              signedDbOptions
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );
        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'tenant_scoped', tenantId: TENANT_SUSPENDED_ID, userUid: ALICE_UID },
              async () => {},
              signedDbOptions
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );
      });

      await t.test('PHASE B/C: Tenant isolation, Central Licensing boundaries, users write protection, and public inquiry', async () => {
        // Tenant A isolation + Central Licensing hidden
        await withTenantDb(
          { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
          async (tx) => {
            assert.equal((await tx.select().from(schema.tenantModules)).length, 1);
            assert.equal((await tx.select().from(schema.tenantDomains)).length, 1);
            assert.equal((await tx.select().from(schema.companyLicenses)).length, 1);
            assert.equal((await tx.select().from(schema.licenseEntitlements)).length, 1);
            assert.equal((await tx.select().from(schema.licenseInstallations)).length, 0);
            assert.equal((await tx.select().from(schema.licenseHistoryEvents)).length, 0);
            // Users select returns only Alice herself
            const u = await tx.select().from(schema.users);
            assert.equal(u.length, 1);
            assert.equal(u[0].uid, ALICE_UID);
          },
          signedDbOptions
        );

        // Cannot directly promote self in public.users (UPDATE matches 0 rows via USING; INSERT rejects 42501) or mutate roles under tenant_scoped
        await withTenantDb(
          { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
          async (tx) => {
            const updated = await tx
              .update(schema.users)
              .set({ isPlatformOwner: true })
              .where(eq(schema.users.uid, ALICE_UID))
              .returning({ uid: schema.users.uid });
            assert.equal(updated.length, 0);
            const [aliceAfter] = await tx
              .select({ isPlatformOwner: schema.users.isPlatformOwner })
              .from(schema.users)
              .where(eq(schema.users.uid, ALICE_UID));
            assert.equal(aliceAfter?.isPlatformOwner, false);
          },
          signedDbOptions
        );
        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
              async (tx) => {
                await tx.insert(schema.users).values({
                  uid: 'rogue-owner',
                  email: 'rogue@evil.com',
                  isPlatformOwner: true,
                });
              },
              signedDbOptions
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );
        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
              async (tx) => {
                await tx.insert(schema.roles).values({
                  slug: 'rogue_role',
                  name: 'Rogue',
                  scope: 'platform',
                  description: 'Invalid',
                });
              },
              signedDbOptions
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );

        // Licensing authority accesses Central Licensing tables & null-tenant audit logs, but zero tenant rows
        await withTenantDb(
          { mode: 'licensing_authority', userUid: OFFICER_UID, isLicensingOfficer: true },
          async (tx) => {
            assert.equal((await tx.select().from(schema.companyLicenses)).length, 3);
            assert.equal((await tx.select().from(schema.licenseInstallations)).length, 2);
            assert.equal((await tx.select().from(schema.licenseHistoryEvents)).length, 2);
            const logs = await tx.select().from(schema.auditLogs);
            assert.equal(logs.length, 1);
            assert.equal(logs[0].tenantId, null);
            assert.equal((await tx.select().from(schema.tenantModules)).length, 0);
          },
          signedDbOptions
        );

        // Public inquiry writes primary tenant only, reads zero inquiries
        await withTenantDb(
          { mode: 'public_inquiry' },
          async (tx) => {
            await tx.insert(schema.samgroveInquiries).values({
              tenantId: PRIMARY_TENANT_ID,
              fullName: 'Public Lead',
              companyName: 'Lead Co',
              email: 'lead@example.com',
              productSlug: 'bohor',
              message: 'Need Bohor license',
            });
            assert.equal((await tx.select().from(schema.samgroveInquiries)).length, 0);
          },
          signedDbOptions
        );
        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'public_inquiry' },
              async (tx) => {
                await tx.insert(schema.samgroveInquiries).values({
                  tenantId: TENANT_A_ID,
                  fullName: 'Bad',
                  companyName: 'Bad',
                  email: 'bad@example.com',
                  productSlug: 'bohor',
                  message: 'Cross tenant',
                });
              },
              signedDbOptions
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );

        // Signed user sync succeeds via SECURITY DEFINER RPC
        const syncProof = signUserSyncPayload(
          {
            uid: 'new-user-123',
            email: 'new@example.com',
            displayName: 'New User',
            grantOwner: false,
          },
          TEST_SIGNING_SECRET
        );
        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'auth_lookup', userUid: 'new-user-123' },
              async (tx) =>
                tx.execute(sql`
                  SELECT uid
                  FROM pg_temp.sync_authenticated_user(
                    'new-user-123', 'tampered@example.com', 'New User', false,
                    ${syncProof.issuedAtEpoch}::bigint, ${syncProof.nonce}, ${syncProof.signature}
                  )
                `),
              signedDbOptions
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );
        const synced = await withTenantDb(
          { mode: 'auth_lookup', userUid: 'new-user-123' },
          async (tx) =>
            tx.execute(sql`
              SELECT uid, is_platform_owner
              FROM pg_temp.sync_authenticated_user(
                'new-user-123', 'new@example.com', 'New User', false,
                ${syncProof.issuedAtEpoch}::bigint, ${syncProof.nonce}, ${syncProof.signature}
              )
            `),
          signedDbOptions
        );
        assert.equal((synced.rows[0] as { uid: string; is_platform_owner: boolean }).uid, 'new-user-123');
        assert.equal((synced.rows[0] as { uid: string; is_platform_owner: boolean }).is_platform_owner, false);
      });

      await t.test('PHASE C: Pooled XID context never leaks after COMMIT or ROLLBACK & live public schema untouched', async () => {
        await withTenantDb(
          { mode: 'platform_owner', userUid: OWNER_UID, isPlatformOwner: true },
          async (tx) => {
            assert.equal((await tx.select().from(schema.tenantModules)).length, 3);
          },
          signedDbOptions
        );
        // Bare query after COMMIT sees 0 rows
        assert.equal(
          Number(((await tempClient.query(`SELECT count(*)::int AS cnt FROM tenant_modules`)).rows[0] as { cnt: number }).cnt),
          0
        );
        assert.equal(
          (await tempClient.query(`SELECT pg_temp.current_mode() AS mode`)).rows[0].mode,
          null
        );

        await assert.rejects(() =>
          withTenantDb(
            { mode: 'platform_owner', userUid: OWNER_UID, isPlatformOwner: true },
            async () => {
              throw new Error('rollback test');
            },
            signedDbOptions
          )
        );
        assert.equal(
          Number(((await tempClient.query(`SELECT count(*)::int AS cnt FROM tenant_modules`)).rows[0] as { cnt: number }).cnt),
          0
        );

        // The loopback rehearsal database must retain its preflight baseline:
        // exactly the 27 application tables, all with RLS enabled and FORCE RLS set.
        // Temporary adversarial fixtures must never create or alter public objects.
        const pubRes = await tempClient.query(`
          SELECT c.relname AS tablename,
                 c.relrowsecurity AS rowsecurity,
                 c.relforcerowsecurity AS force_rowsecurity
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'public'
            AND c.relkind IN ('r', 'p')
          ORDER BY c.relname
        `);
        assert.equal(pubRes.rows.length, 27);
        assert.deepEqual(
          pubRes.rows.map((r) => (r as { tablename: string }).tablename).sort(),
          [...ALL_27_TABLES].sort()
        );
        assert.equal(
          pubRes.rows.filter((r) => Boolean((r as { rowsecurity: boolean }).rowsecurity)).length,
          27
        );
        assert.equal(
          pubRes.rows.filter((r) => Boolean((r as { force_rowsecurity: boolean }).force_rowsecurity)).length,
          27
        );
      });

      await t.test('PHASE F: Tenant role-scope guard, primary-only licensing officer check, and SELECT-first cold-start safety', async () => {
        // 1) tenant_scoped cannot assign platform_owner (role 1) or licensing_officer (role 3) in tenant_memberships
        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
              async (tx) => {
                await tx.insert(schema.tenantMemberships).values({
                  tenantId: TENANT_A_ID,
                  userUid: BOB_UID,
                  roleId: 3, // licensing_officer (scope='licensing')
                });
              },
              signedDbOptions
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );

        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
              async (tx) => {
                await tx.insert(schema.tenantMemberships).values({
                  tenantId: TENANT_A_ID,
                  userUid: BOB_UID,
                  roleId: 1, // platform_owner (scope='platform')
                });
              },
              signedDbOptions
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );

        // Tenant-scoped role assignment (role 2 = tenant_admin) inside own tenant succeeds
        await withTenantDb(
          { mode: 'tenant_scoped', tenantId: TENANT_A_ID, userUid: ALICE_UID },
          async (tx) => {
            await tx.insert(schema.tenantMemberships).values({
              tenantId: TENANT_A_ID,
              userUid: 'new-user-123',
              roleId: 2,
            });
          },
          signedDbOptions
        );

        // 2) Even if someone directly inserts licensing_officer on an EXTERNAL tenant as platform_owner,
        //    authorize_tx_context('licensing_authority') MUST reject because tenant is not samgrove-primary
        await withTenantDb(
          { mode: 'platform_owner', userUid: OWNER_UID, isPlatformOwner: true },
          async (tx) => {
            await tx.insert(schema.tenantMemberships).values({
              tenantId: TENANT_A_ID,
              userUid: 'new-user-123',
              roleId: 3,
            });
          },
          signedDbOptions
        );

        await assert.rejects(
          () =>
            withTenantDb(
              { mode: 'licensing_authority', userUid: 'new-user-123', isLicensingOfficer: true },
              async () => {},
              signedDbOptions
            ),
          (err) => extractPgErrorCode(err) === '42501'
        );

        // 3) Empirical PostgreSQL integration verification of seedData.ts runSeed():
        //    Sync serial sequences after explicit-id fixture inserts, populate via runSeed(),
        //    then run runSeed() a second time and assert ZERO INSERT/UPDATE queries execute.
        // Temporarily return to the migration/admin login for system_seed authorization.
        await tempClient.query('RESET ROLE');
        await withTenantDb(
          { mode: 'system_seed', isPlatformOwner: true, userUid: 'system-seed' },
          async (tx) => {
            await tx.execute(sql`
              SELECT
                setval(pg_get_serial_sequence('pg_temp.roles', 'id'), (SELECT COALESCE(MAX(id), 1) FROM pg_temp.roles)),
                setval(pg_get_serial_sequence('pg_temp.software_products', 'id'), (SELECT COALESCE(MAX(id), 1) FROM pg_temp.software_products)),
                setval(pg_get_serial_sequence('pg_temp.license_plans', 'id'), (SELECT COALESCE(MAX(id), 1) FROM pg_temp.license_plans))
            `);
          },
          signedDbOptions
        );

        const { runSeed } = await import('../server/seedData.ts');
        // The bootstrap migration path must run as the database admin login, not
        // the application runtime role used by the adversarial tenant tests.
        await tempClient.query('RESET ROLE');
        await runSeed(signedDbOptions);

        const secondRunMutations: string[] = [];
        const rawQuery = tempClient.query.bind(tempClient) as (...args: unknown[]) => unknown;
        (tempClient as unknown as { query: (...args: unknown[]) => unknown }).query = (...args: unknown[]) => {
          const first = args[0];
          const sqlText =
            typeof first === 'string'
              ? first
              : first && typeof first === 'object' && 'text' in first
                ? String((first as { text: unknown }).text)
                : '';
          if (
            /^\s*(insert|update|delete)\b/i.test(sqlText) &&
            !/pg_temp\._sec_used_nonces/i.test(sqlText)
          ) {
            secondRunMutations.push(sqlText.trim().slice(0, 120));
          }
          return rawQuery(...args);
        };
        try {
          await runSeed(signedDbOptions);
        } finally {
          (tempClient as unknown as { query: (...args: unknown[]) => unknown }).query = rawQuery;
        }
        assert.deepEqual(secondRunMutations, []);
        await tempClient.query('SET ROLE samgrove_app_runtime');
      });
    } finally {
      await tempClient.end();
    }
  }
);

after(async () => {
  // No-op hook for clean node:test exit
});
