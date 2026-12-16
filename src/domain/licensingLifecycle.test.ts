import 'dotenv/config';
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import express from 'express';
import { eq, inArray } from 'drizzle-orm';
import { exportJWK, exportPKCS8, generateKeyPair } from 'jose';
import {
  auditLogs,
  companyLicenses,
  licensedCompanies,
  licensingIdempotencyKeys,
  roles,
  platformIdentities,
  softwareProducts,
  tenantMemberships,
  tenants,
  users,
} from '../db/schema.ts';
import {
  canAccessLicensingAuthority,
  type AuthenticatedActor,
} from './tenantContext.ts';
import {
  compareSemver,
  computeValidationHealth,
  evaluateModuleEntitlement,
  evaluateReleaseEligibility,
  extendEntitlementDate,
  isVersionCompatible,
  maskLicenseKey,
  normalizeDomain,
  type LicenseRecordInput,
} from './licensingRules.ts';

let fixtureDb: typeof import('../db/index.ts').db;
let runtimePool: typeof import('../db/index.ts').pool;
let fixturePool: import('pg').Pool;
let dbConnectionsReady = false;
let createApiRouter: typeof import('../server/routes.ts').createApiRouter;
let ensurePlatformSeeded: typeof import('../server/seedData.ts').ensurePlatformSeeded;
let withTenantDb: typeof import('../db/tenantDb.ts').withTenantDb;
let hashLicenseKey: typeof import('../server/licensingSecurity.ts').hashLicenseKey;

const hasAppDbTest =
  process.env.SAMGROVE_RUN_APP_DB_TESTS === 'true' &&
  Boolean(process.env.SAMGROVE_APP_TEST_RUNTIME_DATABASE_URL && process.env.SAMGROVE_APP_TEST_FIXTURE_DATABASE_URL);

// -----------------------------------------------------------------------------
// 1. Pure Domain Logic Tests (No DB / Network)
// -----------------------------------------------------------------------------

test('RBAC helper grants Central Licensing access to platform_owner and licensing_officer only', () => {
  const officer: AuthenticatedActor = {
    uid: 'officer-1',
    email: 'officer@samgrove.com',
    isPlatformOwner: false,
    memberships: [
      {
        tenantId: 'primary-t',
        tenantSlug: 'samgrove-primary',
        tenantType: 'primary',
        tenantStatus: 'active',
        roleSlug: 'licensing_officer',
        status: 'active',
        permissions: ['licensing:read', 'licensing:manage'],
      },
    ],
  };
  const externalAdmin: AuthenticatedActor = {
    uid: 'ext-admin-1',
    email: 'admin@customer.example',
    isPlatformOwner: false,
    memberships: [
      {
        tenantId: 'ext-t',
        tenantSlug: 'customer-co',
        tenantType: 'external',
        tenantStatus: 'active',
        roleSlug: 'tenant_admin',
        status: 'active',
        permissions: ['tenant:read', 'tenant:write', 'modules:manage'],
      },
    ],
  };

  assert.equal(canAccessLicensingAuthority(officer, 'licensing:read'), true);
  assert.equal(canAccessLicensingAuthority(officer, 'licensing:manage'), true);
  assert.equal(canAccessLicensingAuthority(externalAdmin, 'licensing:read'), false);
  assert.equal(canAccessLicensingAuthority(externalAdmin, 'licensing:manage'), false);
});

test('key masking, domain normalization, and semver compatibility rules work accurately', () => {
  const masked = maskLicenseKey('SGLIC-BIKRIBOLT-2026-AABBCCDDEEFF112233445566');
  assert.equal(masked.startsWith('SGLIC-BIKRIBOLT-2026-AABB'), true);
  assert.equal(masked.includes('••••••••'), true);
  assert.equal(masked.endsWith('5566'), true);
  assert.equal(masked.includes('CCDDEEFF11223344'), false);

  assert.equal(normalizeDomain('HTTPS://ERP.PadmaRetail.com:8443/login'), 'erp.padmaretail.com');
  assert.equal(compareSemver('2.1.0', '2.0.9'), 1);
  assert.equal(compareSemver('2.2.0-rc1', '2.2.0') < 0, true);
  assert.equal(isVersionCompatible('2.1.0', '1.9.5'), true);
  assert.equal(isVersionCompatible('1.8.0', '2.0.0'), false);
});

test('module entitlement & release eligibility keep item update windows independent', () => {
  const now = new Date('2026-08-01T00:00:00Z');
  const lic: LicenseRecordInput = {
    licenseKey: 'SGLIC-BIKRIBOLT-2026-UNIT',
    licenseType: 'lifetime',
    status: 'active',
    installationTypeSupport: 'hybrid',
    cloudInstallLimit: 1,
    selfHostedInstallLimit: 1,
    cloudDomainLimit: 1,
    selfHostedDomainLimit: 1,
    branchLimit: 3,
    offlineGraceDays: 30,
    expiresAt: null,
    updatesUntil: new Date('2026-07-01T00:00:00Z'), // base product updates expired
    supportUntil: new Date('2026-07-01T00:00:00Z'),
    entitledModules: ['physical_commerce'],
    entitledAddons: ['ai_copilot_addon'],
  };

  const items = [
    {
      itemKey: 'physical_commerce',
      itemName: 'Physical Commerce',
      itemKind: 'module' as const,
      isCore: false,
      status: 'active' as const,
      purchasedAt: new Date('2025-07-01T00:00:00Z'),
      expiresAt: null,
      updatesUntil: new Date('2026-07-01T00:00:00Z'), // expired
      supportUntil: new Date('2026-07-01T00:00:00Z'),
    },
    {
      itemKey: 'ai_copilot_addon',
      itemName: 'AI Copilot Add-on',
      itemKind: 'addon' as const,
      isCore: false,
      status: 'active' as const,
      purchasedAt: new Date('2026-07-15T00:00:00Z'),
      expiresAt: null,
      updatesUntil: new Date('2027-07-15T00:00:00Z'), // active independently!
      supportUntil: new Date('2027-07-15T00:00:00Z'),
    },
  ];

  // Unpurchased module rejected even if software active
  const unpurchased = evaluateModuleEntitlement(lic, items, 'multi_vendor', { now });
  assert.equal(unpurchased.entitled, false);

  // Earlier module remains expired for updates while later addon is active
  const modEnt = evaluateModuleEntitlement(lic, items, 'physical_commerce', { now });
  assert.equal(modEnt.entitled, true);
  assert.equal(modEnt.updatesActive, false);

  const addonEnt = evaluateModuleEntitlement(lic, items, 'ai_copilot_addon', { now });
  assert.equal(addonEnt.entitled, true);
  assert.equal(addonEnt.updatesActive, true);

  // Release eligibility denies unapproved, expired updates, incompatible, and bad checksum
  const release = {
    version: '2.1.0',
    approvalStatus: 'approved' as const,
    checksumSha256: 'a'.repeat(64),
    minCompatibleVersion: '2.0.0',
  };
  const expiredBaseUpd = evaluateReleaseEligibility(lic, release, '2.0.5', { now });
  assert.equal(expiredBaseUpd.allowed, false);
  assert.equal(expiredBaseUpd.outcome, 'denied_updates_expired');

  const validAddonUpd = evaluateReleaseEligibility(lic, release, '2.0.5', {
    itemUpdatesUntil: items[1].updatesUntil,
    candidateChecksum: 'a'.repeat(64),
    now,
  });
  assert.equal(validAddonUpd.allowed, true);
  assert.equal(validAddonUpd.outcome, 'allowed');

  const badChecksum = evaluateReleaseEligibility(lic, release, '2.0.5', {
    itemUpdatesUntil: items[1].updatesUntil,
    candidateChecksum: 'b'.repeat(64),
    now,
  });
  assert.equal(badChecksum.outcome, 'denied_checksum_mismatch');

  const extended = extendEntitlementDate(new Date('2026-06-01T00:00:00Z'), 12, now);
  assert.equal(extended.getUTCFullYear(), 2027);
  assert.equal(extended.getUTCMonth(), 7); // anchored to `now` (Aug 2026 -> Aug 2027) since prior expired

  const health = computeValidationHealth(lic, 'active', new Date('2026-07-01T00:00:00Z'), now);
  assert.equal(health.health, 'grace_expired');
  assert.equal(health.restrictedReadOnly, true);
});

// -----------------------------------------------------------------------------
// 2. Full End-to-End API + Cloud SQL PostgreSQL Integration Tests
// -----------------------------------------------------------------------------

interface IntegrationContext {
  baseUrl: string;
  server: http.Server;
  txtMap: Map<string, string[][]>;
  tokens: {
    owner: string;
    officer: string;
    tenantAdmin: string;
    tenantViewer: string;
  };
  createdLicenseIds: string[];
  createdCompanyIds: string[];
  createdProductIds: number[];
  createdTenantIds: string[];
  createdUserUids: string[];
  prevEnv: Record<string, string | undefined>;
}

const ctx: IntegrationContext = {
  baseUrl: '',
  server: null as unknown as http.Server,
  txtMap: new Map(),
  tokens: {
    owner: 'tok-owner',
    officer: 'tok-officer',
    tenantAdmin: 'tok-tenant-admin',
    tenantViewer: 'tok-tenant-viewer',
  },
  createdLicenseIds: [],
  createdCompanyIds: [],
  createdProductIds: [],
  createdTenantIds: [],
  createdUserUids: [],
  prevEnv: {},
};

async function apiFetch(
  path: string,
  options: {
    method?: string;
    token?: string;
    body?: unknown;
    headers?: Record<string, string>;
  } = {}
) {
  const headers: Record<string, string> = {
    ...(options.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...(options.token ? { Authorization: `Bearer ${options.token}` } : {}),
    ...(options.headers ?? {}),
  };
  const res = await fetch(`${ctx.baseUrl}/api${path}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, json };
}

before(async () => {
  if (!hasAppDbTest) return;

  const connections = (await import('../db/localTestConnections.ts')).createLocalAppDbTestConnections();
  const previousEnv = new Map<string, string | undefined>();
  for (const key of [...Object.keys(connections.runtimeEnv), 'DATABASE_RUNTIME_URL', 'DATABASE_SSL_CA_PATH', 'DATABASE_URL', 'DATABASE_MIGRATION_URL']) {
    previousEnv.set(key, process.env[key]);
  }
  try {
    Object.assign(process.env, connections.runtimeEnv);
    for (const key of ['DATABASE_RUNTIME_URL', 'DATABASE_SSL_CA_PATH', 'DATABASE_URL', 'DATABASE_MIGRATION_URL']) delete process.env[key];
    const [databaseModule, routesModule, seedModule, securityModule, tenantDbModule] = await Promise.all([
      import('../db/index.ts'),
      import('../server/routes.ts'),
      import('../server/seedData.ts'),
      import('../server/licensingSecurity.ts'),
      import('../db/tenantDb.ts'),
    ]);
    fixtureDb = connections.fixtureDb;
    fixturePool = connections.fixturePool;
    runtimePool = databaseModule.pool;
    dbConnectionsReady = true;
    createApiRouter = routesModule.createApiRouter;
    ensurePlatformSeeded = seedModule.ensurePlatformSeeded;
    withTenantDb = tenantDbModule.withTenantDb;
    hashLicenseKey = securityModule.hashLicenseKey;
  } catch (error) {
    await connections.fixturePool.end();
    throw error;
  } finally {
    for (const [key, value] of previousEnv) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }

  await ensurePlatformSeeded({ executor: fixtureDb });

  ctx.prevEnv = {
    SAMGROVE_LICENSE_KEY_ID: process.env.SAMGROVE_LICENSE_KEY_ID,
    SAMGROVE_LICENSE_TRUSTED_KEYS_JSON: process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON,
    SAMGROVE_LICENSE_PRIVATE_KEY: process.env.SAMGROVE_LICENSE_PRIVATE_KEY,
  };

  // Generate real Ed25519 keypair in-memory for test JWS signing/verification (never committed)
  const pair = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true });
  const privPem = await exportPKCS8(pair.privateKey);
  const pubJwk = await exportJWK(pair.publicKey);
  const testKid = 'samgrove-license-2026-01';
  process.env.SAMGROVE_LICENSE_KEY_ID = testKid;
  process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON = JSON.stringify({
    keys: [
      {
        kty: 'OKP',
        crv: 'Ed25519',
        alg: 'EdDSA',
        use: 'sig',
        kid: testKid,
        x: pubJwk.x,
      },
    ],
  });
  process.env.SAMGROVE_LICENSE_PRIVATE_KEY = privPem;

  // Create deterministic RBAC test users and external tenant in the disposable PostgreSQL test database
  const runSuffix = crypto.randomBytes(3).toString('hex');
  const ownerUid = `test-owner-${runSuffix}`;
  const officerUid = `test-officer-${runSuffix}`;
  const adminUid = `test-admin-${runSuffix}`;
  const viewerUid = `test-viewer-${runSuffix}`;
  ctx.createdUserUids.push(ownerUid, officerUid, adminUid, viewerUid);

  const [primaryTenant] = await fixtureDb
    .select()
    .from(tenants)
    .where(eq(tenants.slug, 'samgrove-primary'))
    .limit(1);
  assert.ok(primaryTenant, 'Primary SAMGROVE tenant must be seeded');

  const [extTenant] = await fixtureDb
    .insert(tenants)
    .values({
      slug: `test-ext-co-${runSuffix}`,
      name: `Test External Co ${runSuffix}`,
      tenantType: 'external',
      status: 'active',
      countryCode: 'BD',
      currency: 'BDT',
      defaultLocale: 'en',
      isolationMode: 'shared_rls',
      contactEmail: `ext-${runSuffix}@example.com`,
      themeConfig: {
        mode: 'dark',
        accentPrimary: '#3B82F6',
        accentSecondary: '#10B981',
        storefrontExperience: 'commerce',
        headerNavigation: [],
      },
    })
    .returning();
  ctx.createdTenantIds.push(extTenant.id);

  // Seed tenant modules for extTenant so PATCH /tenant/modules/:key finds row
  await fixtureDb.execute(
    `INSERT INTO tenant_modules (tenant_id, module_key, enabled, config)
     SELECT '${extTenant.id}', key, default_enabled, '{}'::jsonb FROM platform_modules
     ON CONFLICT DO NOTHING`
  );

  await fixtureDb.insert(users).values([
    { uid: ownerUid, email: `owner-${runSuffix}@samgrove.test`, isPlatformOwner: true, status: 'active' },
    { uid: officerUid, email: `officer-${runSuffix}@samgrove.test`, isPlatformOwner: false, status: 'active' },
    { uid: adminUid, email: `admin-${runSuffix}@ext.test`, isPlatformOwner: false, status: 'active' },
    { uid: viewerUid, email: `viewer-${runSuffix}@ext.test`, isPlatformOwner: false, status: 'active' },
  ]);

  const roleRows = await fixtureDb.select().from(roles);
  const roleMap = new Map(roleRows.map((r) => [r.slug, r.id]));

  await fixtureDb.insert(tenantMemberships).values([
    {
      tenantId: primaryTenant.id,
      userUid: ownerUid,
      roleId: roleMap.get('platform_owner')!,
      status: 'active',
    },
    {
      tenantId: primaryTenant.id,
      userUid: officerUid,
      roleId: roleMap.get('licensing_officer')!,
      status: 'active',
    },
    {
      tenantId: extTenant.id,
      userUid: adminUid,
      roleId: roleMap.get('tenant_admin')!,
      status: 'active',
    },
    {
      tenantId: extTenant.id,
      userUid: viewerUid,
      roleId: roleMap.get('tenant_viewer')!,
      status: 'active',
    },
  ]);

  const tokenIdentityMap: Record<
    string,
    { uid: string; email: string; email_verified: boolean }
  > = {
    [ctx.tokens.owner]: {
      uid: ownerUid,
      email: `owner-${runSuffix}@samgrove.test`,
      email_verified: true,
    },
    [ctx.tokens.officer]: {
      uid: officerUid,
      email: `officer-${runSuffix}@samgrove.test`,
      email_verified: true,
    },
    [ctx.tokens.tenantAdmin]: {
      uid: adminUid,
      email: `admin-${runSuffix}@ext.test`,
      email_verified: true,
    },
    [ctx.tokens.tenantViewer]: {
      uid: viewerUid,
      email: `viewer-${runSuffix}@ext.test`,
      email_verified: true,
    },
  };

  const app = express();
  app.use(express.json());
  app.use(
    '/api',
    createApiRouter({
      verifyIdToken: async (token) => {
        const matched = tokenIdentityMap[token];
        if (!matched) throw new Error('Invalid test token');
        return matched;
      },
      resolveTxt: async (hostname) => {
        const rows = ctx.txtMap.get(hostname.toLowerCase());
        if (!rows) throw new Error(`ENOTFOUND ${hostname}`);
        return rows;
      },
      publicRateLimitMax: 45,
      adminRateLimitMax: 200,
    })
  );

  await new Promise<void>((resolve) => {
    ctx.server = app.listen(0, '127.0.0.1', () => {
      const addr = ctx.server.address();
      if (addr && typeof addr === 'object') {
        ctx.baseUrl = `http://127.0.0.1:${addr.port}`;
      }
      resolve();
    });
  });
});

test('RLS runtime cannot authorize the privileged system_seed mode', { skip: !hasAppDbTest ? 'Requires the disposable local RLS integration database' : false }, async () => {
  await assert.rejects(
    () =>
      withTenantDb(
        { mode: 'system_seed', isPlatformOwner: true, userUid: 'system-seed' },
        async (tx) => tx.select().from(platformIdentities).limit(1)
      ),
    (error: unknown) => {
      let current: unknown = error;
      while (current instanceof Error) {
        if (/DB identity verification failed for system_seed/.test(current.message)) return true;
        current = current.cause;
      }
      return false;
    }
  );
});

after(async () => {
  if (!hasAppDbTest || !dbConnectionsReady) return;
  await new Promise<void>((resolve) => {
    if (ctx.server) ctx.server.close(() => resolve());
    else resolve();
  });

  // Restore env
  for (const [k, v] of Object.entries(ctx.prevEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }

  // Clean up synthetic test records from the disposable PostgreSQL test database
  if (ctx.createdLicenseIds.length > 0) {
    await fixtureDb.delete(companyLicenses).where(inArray(companyLicenses.id, ctx.createdLicenseIds));
  }
  if (ctx.createdCompanyIds.length > 0) {
    await fixtureDb.delete(licensedCompanies).where(inArray(licensedCompanies.id, ctx.createdCompanyIds));
  }
  if (ctx.createdProductIds.length > 0) {
    await fixtureDb.delete(softwareProducts).where(inArray(softwareProducts.id, ctx.createdProductIds));
  }
  if (ctx.createdTenantIds.length > 0) {
    await fixtureDb.delete(tenants).where(inArray(tenants.id, ctx.createdTenantIds));
  }
  if (ctx.createdUserUids.length > 0) {
    await fixtureDb.delete(auditLogs).where(inArray(auditLogs.actorUid, ctx.createdUserUids));
    await fixtureDb.delete(users).where(inArray(users.uid, ctx.createdUserUids));
  }
  await fixtureDb
    .delete(licensingIdempotencyKeys)
    .where(inArray(licensingIdempotencyKeys.idempotencyKey, ['test-idem-lic-1', 'test-idem-lic-2']));

  await fixturePool.end();
  await runtimePool.end();
});

test('E2E Licensing Lifecycle: RBAC, Key Hashing, Installs, DNS TXT, Transfers, Entitlements, Heartbeat & Updates', { skip: !hasAppDbTest ? 'Set SAMGROVE_RUN_APP_DB_TESTS=true with both local runtime and fixture database URLs for a disposable database' : false }, async () => {
  // -------------------------------------------------------------------------
  // 1. Security & RBAC boundaries
  // -------------------------------------------------------------------------
  const unauthOverview = await apiFetch('/licensing/admin/overview');
  assert.equal(unauthOverview.status, 401);

  const tenantAdminOverview = await apiFetch('/licensing/admin/overview', {
    token: ctx.tokens.tenantAdmin,
  });
  assert.equal(tenantAdminOverview.status, 403);

  const tenantViewerOverview = await apiFetch('/licensing/admin/overview', {
    token: ctx.tokens.tenantViewer,
  });
  assert.equal(tenantViewerOverview.status, 403);

  // Licensing Officer can access Central Licensing Authority, but NOT Platform Owner global overview
  const officerPlatformOverview = await apiFetch('/platform/overview', {
    token: ctx.tokens.officer,
  });
  assert.equal(officerPlatformOverview.status, 403);

  const officerOverview = await apiFetch('/licensing/admin/overview', {
    token: ctx.tokens.officer,
  });
  assert.equal(officerOverview.status, 200);
  const products = officerOverview.json.products as Array<{ id: number; slug: string }>;
  const plans = officerOverview.json.plans as Array<{ id: number; slug: string; productId: number }>;
  const bikribolt = products.find((p) => p.slug === 'bikribolt')!;
  const lifetimePlan = plans.find((p) => p.slug === 'bikribolt-lifetime')!;
  assert.ok(bikribolt && lifetimePlan);

  // -------------------------------------------------------------------------
  // 2. Independent Company Registry + Configurable Product Creation
  // -------------------------------------------------------------------------
  const tag = crypto.randomBytes(3).toString('hex').toUpperCase();
  const companyRes = await apiFetch('/licensing/admin/companies', {
    method: 'POST',
    token: ctx.tokens.officer,
    body: {
      companyCode: `TESTCO-${tag}`,
      name: `Test Commercial Ltd ${tag}`,
      legalName: `Test Commercial Private Limited ${tag}`,
      primaryEmail: `ops-${tag.toLowerCase()}@testco.example`,
      countryCode: 'BD',
      billingCurrency: 'BDT',
      linkedTenantId: null, // Independent from platform tenant!
    },
  });
  assert.equal(companyRes.status, 201);
  const companyId = String(companyRes.json.id);
  ctx.createdCompanyIds.push(companyId);

  const customProductRes = await apiFetch('/licensing/admin/products', {
    method: 'POST',
    token: ctx.tokens.owner,
    body: {
      slug: `custom-suite-${tag.toLowerCase()}`,
      name: `Custom Suite ${tag}`,
      tagline: 'Configurable ERP Suite',
      category: 'Enterprise ERP',
      description: 'Configurable future SAMGROVE software suite created in automated test.',
      basePricingBdt: 25000,
      basePricingUsd: 249,
      modules: ['company_org', 'finance_accounting'],
    },
  });
  assert.equal(customProductRes.status, 201);
  ctx.createdProductIds.push(Number(customProductRes.json.id));

  // -------------------------------------------------------------------------
  // 3. Idempotent License Issuance + Secure Hash Storage + One-Time Key
  // -------------------------------------------------------------------------
  const createLicensePayload = {
    companyId,
    companyName: `Test Commercial Ltd ${tag}`,
    companyEmail: `ops-${tag.toLowerCase()}@testco.example`,
    linkedTenantId: ctx.createdTenantIds[0],
    productId: bikribolt.id,
    planId: lifetimePlan.id,
    licenseType: 'lifetime',
    installationTypeSupport: 'hybrid',
    cloudInstallLimit: 1,
    selfHostedInstallLimit: 1,
    cloudDomainLimit: 1,
    selfHostedDomainLimit: 1,
    branchLimit: 2,
    offlineGraceDays: 30,
    updateMonths: 12,
    supportMonths: 12,
    initialBranchCode: 'DHK-01',
    initialBranchName: 'Dhaka HQ',
  };

  const issued = await apiFetch('/licensing/admin/licenses', {
    method: 'POST',
    token: ctx.tokens.officer,
    headers: { 'Idempotency-Key': 'test-idem-lic-1' },
    body: createLicensePayload,
  });
  assert.equal(issued.status, 201);
  const licenseId = String(issued.json.id);
  ctx.createdLicenseIds.push(licenseId);
  const plaintextKey = String(issued.json.issuedPlaintextKey);
  const maskedKey = String(issued.json.licenseKeyMasked);
  assert.ok(plaintextKey.startsWith('SGLIC-BIKRIBOLT-'));
  assert.notEqual(maskedKey, plaintextKey);
  assert.equal('licenseKeyHash' in issued.json, false); // never leak hash

  // Verify DB does NOT store recoverable plaintext key
  const [dbLic] = await fixtureDb
    .select()
    .from(companyLicenses)
    .where(eq(companyLicenses.id, licenseId))
    .limit(1);
  assert.ok(dbLic);
  assert.notEqual(dbLic.licenseKey, plaintextKey);
  assert.equal(dbLic.licenseKeyHash, hashLicenseKey(plaintextKey));

  // Idempotency replay returns identical response; different payload returns 409
  const replayed = await apiFetch('/licensing/admin/licenses', {
    method: 'POST',
    token: ctx.tokens.officer,
    headers: { 'Idempotency-Key': 'test-idem-lic-1' },
    body: createLicensePayload,
  });
  assert.equal(replayed.status, 201);
  assert.equal(replayed.headers.get('x-idempotency-replayed'), 'true');
  assert.equal(replayed.json.id, licenseId);

  const conflictReplay = await apiFetch('/licensing/admin/licenses', {
    method: 'POST',
    token: ctx.tokens.officer,
    headers: { 'Idempotency-Key': 'test-idem-lic-1' },
    body: { ...createLicensePayload, branchLimit: 9 },
  });
  assert.equal(conflictReplay.status, 409);
  assert.equal(conflictReplay.json.code, 'IDEMPOTENCY_CONFLICT');

  // Masked key MUST NOT work as a license secret on /licensing/register
  const maskedAttempt = await apiFetch('/licensing/register', {
    method: 'POST',
    body: {
      licenseKey: maskedKey,
      installationType: 'self_hosted',
      domain: `masked-${tag.toLowerCase()}.example`,
      branchCode: 'DHK-01',
    },
  });
  assert.equal(maskedAttempt.status, 404);

  // -------------------------------------------------------------------------
  // 4. Branch Limit Enforcement
  // -------------------------------------------------------------------------
  const branch2 = await apiFetch(`/licensing/admin/licenses/${licenseId}/branches`, {
    method: 'POST',
    token: ctx.tokens.officer,
    body: { branchCode: 'CTG-01', branchName: 'Chattogram Port Branch', city: 'Chattogram' },
  });
  assert.equal(branch2.status, 201);

  const branch3Over = await apiFetch(`/licensing/admin/licenses/${licenseId}/branches`, {
    method: 'POST',
    token: ctx.tokens.officer,
    body: { branchCode: 'SYL-01', branchName: 'Sylhet Over Limit' },
  });
  assert.equal(branch3Over.status, 403);

  // -------------------------------------------------------------------------
  // 5. Installation Registration, Separate Limits & Cross-License Reuse Block
  // -------------------------------------------------------------------------
  const shReg = await apiFetch('/licensing/register', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationType: 'self_hosted',
      domain: `erp-${tag.toLowerCase()}.example`,
      branchCode: 'DHK-01',
      branchName: 'Dhaka HQ',
      appVersion: '2.0.0',
    },
  });
  assert.equal(shReg.status, 201);
  const shInstall = shReg.json.installation as { id: number; installationUuid: string };
  const shUuid = shInstall.installationUuid;

  // Second self-hosted install exceeds selfHostedInstallLimit=1
  const shOver = await apiFetch('/licensing/register', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationType: 'self_hosted',
      domain: `erp2-${tag.toLowerCase()}.example`,
      branchCode: 'CTG-01',
    },
  });
  assert.equal(shOver.status, 403);

  // Cloud install succeeds because cloudInstallLimit=1 is tracked separately!
  const cloudAct = await apiFetch('/licensing/activate', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationType: 'cloud',
      domain: `cloud-${tag.toLowerCase()}.example`,
      branchCode: 'CTG-01',
      branchName: 'Chattogram Port Branch',
      appVersion: '2.0.0',
    },
  });
  assert.equal(cloudAct.status, 200);
  const cloudUuid = String(cloudAct.json.installationUuid);
  const cloudToken = String(cloudAct.json.token);
  assert.ok(cloudToken.split('.').length === 3);

  // Cross-license installation UUID reuse against seeded license MUST be blocked (409)
  const crossReuse = await apiFetch('/licensing/register', {
    method: 'POST',
    body: {
      licenseKey: 'SGLIC-BIKRIBOLT-2026-PADMA01',
      installationUuid: shUuid,
      installationType: 'self_hosted',
      domain: 'steal-uuid.example',
      branchCode: 'DHK-HQ',
    },
  });
  assert.equal(crossReuse.status, 409);
  assert.equal(crossReuse.json.code, 'INSTALLATION_UUID_CONFLICT');

  // -------------------------------------------------------------------------
  // 6. DNS TXT Ownership Verification & Domain Approval/Removal + Transfers
  // -------------------------------------------------------------------------
  const customDomain = `store-${tag.toLowerCase()}.example`;
  const domReg = await apiFetch('/licensing/domains/register', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      domain: customDomain,
      deploymentType: 'self_hosted',
      installationUuid: shUuid,
    },
  });
  assert.equal(domReg.status, 201);
  const domObj = domReg.json.domain as { id: number; txtRecordName: string; verificationToken: string };

  // DNS fails when TXT record absent
  const dnsFail = await apiFetch(`/licensing/domains/${domObj.id}/verify-dns`, {
    method: 'POST',
    body: { licenseKey: plaintextKey },
  });
  assert.equal(dnsFail.status, 200);
  assert.equal(dnsFail.json.verified, false);

  // Approval without verified DNS fails unless overrideDns=true
  const approveWithoutDns = await apiFetch(`/licensing/admin/domains/${domObj.id}/decision`, {
    method: 'POST',
    token: ctx.tokens.officer,
    body: { decision: 'approved' },
  });
  assert.equal(approveWithoutDns.status, 400);

  // Set TXT record and re-verify + approve
  ctx.txtMap.set(domObj.txtRecordName.toLowerCase(), [[domObj.verificationToken]]);
  const dnsPass = await apiFetch(`/licensing/domains/${domObj.id}/verify-dns`, {
    method: 'POST',
    body: { licenseKey: plaintextKey },
  });
  assert.equal(dnsPass.status, 200);
  assert.equal(dnsPass.json.verified, true);

  const domApproved = await apiFetch(`/licensing/admin/domains/${domObj.id}/decision`, {
    method: 'POST',
    token: ctx.tokens.officer,
    body: { decision: 'approved', reason: 'Verified TXT ownership.' },
  });
  assert.equal(domApproved.status, 200);
  assert.equal(domApproved.json.approvalStatus, 'approved');

  // Domain change via unapproved validate fails; formal transfer approval updates domain cleanly
  const unapprovedDomHeartbeat = await apiFetch('/licensing/heartbeat', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      domain: `moved-${tag.toLowerCase()}.example`,
      productSlug: 'bikribolt',
    },
  });
  assert.equal(unapprovedDomHeartbeat.status, 403);

  const transferReq = await apiFetch('/licensing/transfer-requests', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      requestType: 'domain_change',
      requestedByEmail: `ops-${tag.toLowerCase()}@testco.example`,
      requestedValue: `moved-${tag.toLowerCase()}.example`,
      reason: 'Migrating ERP host to consolidated primary domain.',
    },
  });
  assert.equal(transferReq.status, 201);
  const transferId = Number(transferReq.json.id);

  const transferApprove = await apiFetch(`/licensing/admin/transfers/${transferId}/review`, {
    method: 'POST',
    token: ctx.tokens.officer,
    body: { decision: 'approved' },
  });
  assert.equal(transferApprove.status, 200);

  const approvedNewDomHeartbeat = await apiFetch('/licensing/heartbeat', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      domain: `moved-${tag.toLowerCase()}.example`,
      productSlug: 'bikribolt',
    },
  });
  assert.equal(approvedNewDomHeartbeat.status, 200);
  assert.equal(approvedNewDomHeartbeat.json.valid, true);

  // -------------------------------------------------------------------------
  // 7. Module & Add-on Entitlements + Tenant Server-Side Enforcement
  // -------------------------------------------------------------------------
  // External tenant_admin CANNOT enable unpurchased module (`ai_automation`)
  const blockedToggle = await apiFetch('/tenant/modules/ai_automation', {
    method: 'PATCH',
    token: ctx.tokens.tenantAdmin,
    body: { enabled: true },
  });
  assert.equal(blockedToggle.status, 403);
  assert.equal(blockedToggle.json.code, 'MODULE_NOT_ENTITLED');

  // Unpurchased addon check denied
  const unpurchasedCheck = await apiFetch('/licensing/entitlements/check', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      moduleKey: 'ai_copilot_addon',
    },
  });
  assert.equal(unpurchasedCheck.status, 403);

  // Grant independent entitlement (`ai_copilot_addon` for 24 months) and confirm base product updatesUntil is UNCHANGED!
  const beforeDetail = await apiFetch(`/licensing/admin/licenses/${licenseId}`, {
    token: ctx.tokens.officer,
  });
  const baseBeforeUpdatesUntil = (beforeDetail.json.license as { updatesUntil: string }).updatesUntil;

  const grantAddon = await apiFetch(`/licensing/admin/licenses/${licenseId}/entitlements`, {
    method: 'POST',
    token: ctx.tokens.officer,
    body: {
      itemKey: 'ai_copilot_addon',
      itemName: 'AI Automation Copilot Add-on',
      itemKind: 'addon',
      updateMonths: 24,
      supportMonths: 24,
    },
  });
  assert.equal(grantAddon.status, 201);

  const afterDetail = await apiFetch(`/licensing/admin/licenses/${licenseId}`, {
    token: ctx.tokens.officer,
  });
  const baseAfterUpdatesUntil = (afterDetail.json.license as { updatesUntil: string }).updatesUntil;
  assert.equal(baseAfterUpdatesUntil, baseBeforeUpdatesUntil);

  const addonCheckNow = await apiFetch('/licensing/entitlements/check', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      moduleKey: 'ai_copilot_addon',
    },
  });
  assert.equal(addonCheckNow.status, 200);
  assert.equal(addonCheckNow.json.entitled, true);

  // -------------------------------------------------------------------------
  // 8. Heartbeat/Token Tampering, Product Mismatch & Updates/Checksum Checks
  // -------------------------------------------------------------------------
  const wrongProductHb = await apiFetch('/licensing/validate', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      domain: `moved-${tag.toLowerCase()}.example`,
      productSlug: 'campus-suite',
    },
  });
  assert.equal(wrongProductHb.status, 403);

  // Tampered JWS token rejected
  const tokenParts = cloudToken.split('.');
  const tamperedToken = `${tokenParts[0]}.${tokenParts[1].slice(0, -2)}ZZ.${tokenParts[2]}`;
  const tamperedHb = await apiFetch('/licensing/validate', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: cloudUuid,
      domain: `cloud-${tag.toLowerCase()}.example`,
      productSlug: 'bikribolt',
      token: tamperedToken,
    },
  });
  assert.equal(tamperedHb.status, 403);

  // Verify token via /verify-token returns valid for real token, 400 for tampered
  const verifyGood = await apiFetch('/licensing/verify-token', {
    method: 'POST',
    body: { token: cloudToken },
  });
  assert.equal(verifyGood.status, 200);
  assert.equal(verifyGood.json.valid, true);

  const verifyTampered = await apiFetch('/licensing/verify-token', {
    method: 'POST',
    body: { token: tamperedToken },
  });
  assert.equal(verifyTampered.status, 400);
  assert.equal(verifyTampered.json.valid, false);

  // Software updates check: pending 2.2.0-rc1 denied; bad checksum denied; approved 2.1.0 allowed & reported
  const pendingRelCheck = await apiFetch('/licensing/updates/check', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      currentVersion: '2.0.0',
      targetVersion: '2.2.0-rc1',
    },
  });
  assert.equal(pendingRelCheck.status, 403);
  assert.equal(pendingRelCheck.json.outcome, 'denied_unapproved');

  const badChecksumCheck = await apiFetch('/licensing/updates/check', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      currentVersion: '2.0.0',
      targetVersion: '2.1.0',
      candidateChecksum: 'f'.repeat(64),
    },
  });
  assert.equal(badChecksumCheck.status, 403);
  assert.equal(badChecksumCheck.json.outcome, 'denied_checksum_mismatch');

  const goodChecksum = crypto
    .createHash('sha256')
    .update('samgrove-bikribolt-release-2.1.0')
    .digest('hex');

  const approvedRelCheck = await apiFetch('/licensing/updates/check', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      currentVersion: '2.0.0',
      targetVersion: '2.1.0',
      candidateChecksum: goodChecksum,
    },
  });
  assert.equal(approvedRelCheck.status, 200);
  assert.equal(approvedRelCheck.json.updateAllowed, true);

  const updateReport = await apiFetch('/licensing/updates/report', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      toVersion: '2.1.0',
      checksumSha256: goodChecksum,
    },
  });
  assert.equal(updateReport.status, 200);
  assert.equal(updateReport.json.recorded, true);

  // Expire base updatesUntil in DB and confirm Lifetime usage stays active while updates are denied!
  await fixtureDb
    .update(companyLicenses)
    .set({ updatesUntil: new Date('2020-01-01T00:00:00Z') })
    .where(eq(companyLicenses.id, licenseId));

  const hbLifetimeExpiredUpd = await apiFetch('/licensing/heartbeat', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      domain: `moved-${tag.toLowerCase()}.example`,
      productSlug: 'bikribolt',
    },
  });
  assert.equal(hbLifetimeExpiredUpd.status, 200);
  assert.equal(hbLifetimeExpiredUpd.json.softwareUsageActive, true);
  assert.equal(hbLifetimeExpiredUpd.json.updatesActive, false);

  const deniedUpdAfterExpiry = await apiFetch('/licensing/updates/check', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      currentVersion: '2.1.0',
      targetVersion: '2.1.0',
    },
  });
  assert.equal(deniedUpdAfterExpiry.status, 403);
  assert.equal(deniedUpdAfterExpiry.json.outcome, 'denied_updates_expired');
  assert.equal(deniedUpdAfterExpiry.json.softwareUsageActive, true);

  // -------------------------------------------------------------------------
  // 9. Suspend, Revoke, Reinstate, Installation Revocation & Immutable History
  // -------------------------------------------------------------------------
  const suspendRes = await apiFetch(`/licensing/admin/licenses/${licenseId}/status`, {
    method: 'PATCH',
    token: ctx.tokens.officer,
    body: { status: 'suspended', reason: 'Billing review hold.' },
  });
  assert.equal(suspendRes.status, 200);

  const suspendedHb = await apiFetch('/licensing/heartbeat', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      domain: `moved-${tag.toLowerCase()}.example`,
    },
  });
  assert.equal(suspendedHb.status, 403);
  assert.equal(suspendedHb.json.dataRetentionProtected, true);

  const revokeRes = await apiFetch(`/licensing/admin/licenses/${licenseId}/status`, {
    method: 'PATCH',
    token: ctx.tokens.officer,
    body: { status: 'revoked', reason: 'Key compromised test.' },
  });
  assert.equal(revokeRes.status, 200);

  const reinstateRes = await apiFetch(`/licensing/admin/licenses/${licenseId}/status`, {
    method: 'PATCH',
    token: ctx.tokens.officer,
    body: { status: 'active', reason: 'Reinstated after verification.' },
  });
  assert.equal(reinstateRes.status, 200);

  // Revoke specific installation & verify heartbeat blocked while history records it
  const revokeInst = await apiFetch(`/licensing/admin/installations/${shInstall.id}/status`, {
    method: 'PATCH',
    token: ctx.tokens.officer,
    body: { status: 'revoked', reason: 'Decommissioned old node.' },
  });
  assert.equal(revokeInst.status, 200);

  const revokedInstHb = await apiFetch('/licensing/heartbeat', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: shUuid,
      domain: `moved-${tag.toLowerCase()}.example`,
    },
  });
  assert.equal(revokedInstHb.status, 403);

  const instHist = await apiFetch(`/licensing/admin/installations/${shInstall.id}/history`, {
    token: ctx.tokens.officer,
  });
  assert.equal(instHist.status, 200);
  assert.ok((instHist.json.updateLogs as unknown[]).length >= 1);

  const finalDetail = await apiFetch(`/licensing/admin/licenses/${licenseId}`, {
    token: ctx.tokens.officer,
  });
  const historyEvents = finalDetail.json.history as Array<{ eventType: string }>;
  const eventTypes = new Set(historyEvents.map((e) => e.eventType));
  assert.ok(eventTypes.has('created'));
  assert.ok(eventTypes.has('installation_registered'));
  assert.ok(eventTypes.has('suspended'));
  assert.ok(eventTypes.has('revoked'));
  assert.ok(eventTypes.has('reinstated'));
  assert.ok(eventTypes.has('installation_revoked'));

  // -------------------------------------------------------------------------
  // 10. Renewal Preserves Independent Add-on Dates + Domain Reject/Remove + Other Transfers + License Types
  // -------------------------------------------------------------------------
  const preRenewDetail = await apiFetch(`/licensing/admin/licenses/${licenseId}`, {
    token: ctx.tokens.officer,
  });
  const preRenewAddon = (
    preRenewDetail.json.entitlements as Array<{ itemKey: string; updatesUntil: string }>
  ).find((e) => e.itemKey === 'ai_copilot_addon');
  assert.ok(preRenewAddon);

  const renewRes = await apiFetch(`/licensing/admin/licenses/${licenseId}/renew`, {
    method: 'POST',
    token: ctx.tokens.officer,
    body: {
      extendMonths: 0,
      extendUpdateMonths: 12,
      extendSupportMonths: 12,
      reason: 'Annual coverage extension',
    },
  });
  assert.equal(renewRes.status, 200);

  const postRenewDetail = await apiFetch(`/licensing/admin/licenses/${licenseId}`, {
    token: ctx.tokens.officer,
  });
  const postRenewAddon = (
    postRenewDetail.json.entitlements as Array<{ itemKey: string; updatesUntil: string }>
  ).find((e) => e.itemKey === 'ai_copilot_addon');
  // Independent addon updatesUntil MUST remain untouched by base license renewal!
  assert.equal(postRenewAddon?.updatesUntil, preRenewAddon.updatesUntil);

  // Domain rejection & removal workflow
  const rejectDomain = await apiFetch('/licensing/domains/register', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      domain: `reject-${tag.toLowerCase()}.example`,
      deploymentType: 'cloud',
    },
  });
  assert.equal(rejectDomain.status, 201);
  const rejectDomId = Number((rejectDomain.json.domain as { id: number }).id);

  const rejectedDom = await apiFetch(`/licensing/admin/domains/${rejectDomId}/decision`, {
    method: 'POST',
    token: ctx.tokens.officer,
    body: { decision: 'rejected', reason: 'Unverified third-party domain' },
  });
  assert.equal(rejectedDom.status, 200);
  assert.equal(rejectedDom.json.approvalStatus, 'rejected');

  const removedDom = await apiFetch(`/licensing/admin/domains/${domObj.id}/decision`, {
    method: 'POST',
    token: ctx.tokens.officer,
    body: { decision: 'removed', reason: 'Decommissioned host domain' },
  });
  assert.equal(removedDom.status, 200);
  assert.equal(removedDom.json.approvalStatus, 'removed');

  // Installation transfer & ownership transfer approvals
  const newNodeUuid = crypto.randomUUID();
  const instTransferReq = await apiFetch('/licensing/transfer-requests', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: cloudUuid,
      requestType: 'installation_transfer',
      requestedByEmail: `ops-${tag.toLowerCase()}@testco.example`,
      requestedValue: newNodeUuid,
      reason: 'Migrating cloud worker to new node UUID.',
    },
  });
  assert.equal(instTransferReq.status, 201);
  const instTransferApprove = await apiFetch(
    `/licensing/admin/transfers/${Number(instTransferReq.json.id)}/review`,
    {
      method: 'POST',
      token: ctx.tokens.officer,
      body: { decision: 'approved' },
    }
  );
  assert.equal(instTransferApprove.status, 200);

  const newNodeHb = await apiFetch('/licensing/heartbeat', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      installationUuid: newNodeUuid,
      domain: `cloud-${tag.toLowerCase()}.example`,
      productSlug: 'bikribolt',
    },
  });
  assert.equal(newNodeHb.status, 200);
  assert.equal(newNodeHb.json.valid, true);

  const ownerTransferReq = await apiFetch('/licensing/transfer-requests', {
    method: 'POST',
    body: {
      licenseKey: plaintextKey,
      requestType: 'ownership_transfer',
      requestedByEmail: `ops-${tag.toLowerCase()}@testco.example`,
      requestedValue: `new-owner-${tag.toLowerCase()}@testco.example`,
      reason: 'Corporate entity transfer.',
    },
  });
  assert.equal(ownerTransferReq.status, 201);
  const ownerTransferApprove = await apiFetch(
    `/licensing/admin/transfers/${Number(ownerTransferReq.json.id)}/review`,
    {
      method: 'POST',
      token: ctx.tokens.officer,
      body: { decision: 'approved' },
    }
  );
  assert.equal(ownerTransferApprove.status, 200);

  // Create remaining license types (trial, subscription, annual, custom) + verify expired read-only behavior
  for (const licType of ['trial', 'subscription', 'annual', 'custom'] as const) {
    const planSlug = `bikribolt-${licType}`;
    const matchingPlan = plans.find((p) => p.slug === planSlug)!;
    const res = await apiFetch('/licensing/admin/licenses', {
      method: 'POST',
      token: ctx.tokens.officer,
      body: {
        companyId,
        companyName: `Test Commercial Ltd ${tag}`,
        companyEmail: `ops-${tag.toLowerCase()}@testco.example`,
        productId: bikribolt.id,
        planId: matchingPlan.id,
        licenseType: licType,
        termDays: licType === 'trial' ? 14 : 30,
      },
    });
    assert.equal(res.status, 201);
    ctx.createdLicenseIds.push(String(res.json.id));
    assert.equal(res.json.licenseType, licType);

    if (licType === 'subscription') {
      const subId = String(res.json.id);
      const subKey = String(res.json.issuedPlaintextKey);
      const subReg = await apiFetch('/licensing/register', {
        method: 'POST',
        body: {
          licenseKey: subKey,
          installationType: 'cloud',
          domain: `sub-${tag.toLowerCase()}.example`,
          branchCode: 'HQ',
        },
      });
      assert.equal(subReg.status, 201);
      const subUuid = String((subReg.json.installation as { installationUuid: string }).installationUuid);

      // Force term expiry in DB and verify restricted_grace_expired + dataRetentionProtected=true
      await fixtureDb
        .update(companyLicenses)
        .set({ expiresAt: new Date('2020-01-01T00:00:00Z') })
        .where(eq(companyLicenses.id, subId));

      const expiredSubHb = await apiFetch('/licensing/validate', {
        method: 'POST',
        body: {
          licenseKey: subKey,
          installationUuid: subUuid,
          domain: `sub-${tag.toLowerCase()}.example`,
        },
      });
      assert.equal(expiredSubHb.status, 403);
      assert.equal(expiredSubHb.json.accessMode, 'restricted_grace_expired');
      assert.equal(expiredSubHb.json.restrictedReadOnly, true);
      assert.equal(expiredSubHb.json.dataRetentionProtected, true);
    }
  }

  // -------------------------------------------------------------------------
  // 11. Rate Limiter Enforcement (429 + Retry-After)
  // -------------------------------------------------------------------------
  let hitRateLimit = false;
  for (let i = 0; i < 50; i++) {
    const r = await apiFetch('/licensing/entitlements/check', {
      method: 'POST',
      body: { licenseKey: plaintextKey, moduleKey: 'company_org' },
    });
    if (r.status === 429) {
      hitRateLimit = true;
      assert.equal(r.json.code, 'RATE_LIMITED');
      assert.ok(r.headers.get('retry-after'));
      break;
    }
  }
  assert.equal(hitRateLimit, true);
});
