import 'dotenv/config';
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import express from 'express';
import { eq, inArray } from 'drizzle-orm';
import { roles, tenantMemberships, tenants, users } from '../db/schema.ts';
import {
  isEligibleForOwnerBootstrap,
  normalizeAuthEmail,
  resolveOwnerBootstrapFlag,
} from './ownerBootstrap.ts';

let fixtureDb: typeof import('../db/index.ts').db;
let runtimePool: typeof import('../db/index.ts').pool;
let fixturePool: import('pg').Pool;
let dbConnectionsReady = false;
let createApiRouter: typeof import('../server/routes.ts').createApiRouter;
let ensurePlatformSeeded: typeof import('../server/seedData.ts').ensurePlatformSeeded;

const hasAppDbTest =
  process.env.SAMGROVE_RUN_APP_DB_TESTS === 'true' &&
  Boolean(process.env.SAMGROVE_APP_TEST_RUNTIME_DATABASE_URL && process.env.SAMGROVE_APP_TEST_FIXTURE_DATABASE_URL);

// -----------------------------------------------------------------------------
// 1. Pure Unit Tests for Owner Bootstrap & Normalization Rules
// -----------------------------------------------------------------------------

test('ownerBootstrap rejects unconfigured, empty, or malformed PLATFORM_OWNER_EMAIL', () => {
  assert.equal(normalizeAuthEmail(undefined), null);
  assert.equal(normalizeAuthEmail(''), null);
  assert.equal(normalizeAuthEmail('   '), null);
  assert.equal(normalizeAuthEmail('not-an-email'), null);
  assert.equal(normalizeAuthEmail('user @example.com'), null);
  assert.equal(normalizeAuthEmail('  SuSaMiM.Ss@Gmail.COM '), 'susamim.ss@gmail.com');

  assert.equal(
    isEligibleForOwnerBootstrap({
      configuredOwnerEmail: undefined,
      authenticatedEmail: 'first-user@example.com',
      emailVerified: true,
    }),
    false
  );
  assert.equal(
    isEligibleForOwnerBootstrap({
      configuredOwnerEmail: '',
      authenticatedEmail: 'first-user@example.com',
      emailVerified: true,
    }),
    false
  );
  assert.equal(
    isEligibleForOwnerBootstrap({
      configuredOwnerEmail: 'invalid-owner-config',
      authenticatedEmail: 'invalid-owner-config',
      emailVerified: true,
    }),
    false
  );
});

test('ownerBootstrap enforces decoded.email_verified === true and case-insensitive match', () => {
  assert.equal(
    isEligibleForOwnerBootstrap({
      configuredOwnerEmail: 'Owner@Samgrove.com',
      authenticatedEmail: 'owner@samgrove.com',
      emailVerified: false,
    }),
    false
  );
  assert.equal(
    isEligibleForOwnerBootstrap({
      configuredOwnerEmail: 'Owner@Samgrove.com',
      authenticatedEmail: 'owner@samgrove.com',
      emailVerified: undefined,
    }),
    false
  );
  assert.equal(
    isEligibleForOwnerBootstrap({
      configuredOwnerEmail: '  Owner@Samgrove.COM ',
      authenticatedEmail: '  owner@samgrove.com ',
      emailVerified: true,
    }),
    true
  );
  assert.equal(
    isEligibleForOwnerBootstrap({
      configuredOwnerEmail: 'owner@samgrove.com',
      authenticatedEmail: 'attacker@samgrove.com',
      emailVerified: true,
    }),
    false
  );
});

test('resolveOwnerBootstrapFlag preserves existing legitimate Platform Owners without downgrade', () => {
  assert.equal(
    resolveOwnerBootstrapFlag({
      existingIsPlatformOwner: true,
      configuredOwnerEmail: undefined,
      authenticatedEmail: 'legit-owner@samgrove.com',
      emailVerified: true,
    }),
    true
  );
  assert.equal(
    resolveOwnerBootstrapFlag({
      existingIsPlatformOwner: true,
      configuredOwnerEmail: 'different-email@samgrove.com',
      authenticatedEmail: 'legit-owner@samgrove.com',
      emailVerified: true,
    }),
    true
  );
  assert.equal(
    resolveOwnerBootstrapFlag({
      existingIsPlatformOwner: false,
      configuredOwnerEmail: 'late-owner@samgrove.com',
      authenticatedEmail: 'LATE-OWNER@samgrove.com',
      emailVerified: true,
    }),
    true
  );
  assert.equal(
    resolveOwnerBootstrapFlag({
      existingIsPlatformOwner: false,
      configuredOwnerEmail: 'late-owner@samgrove.com',
      authenticatedEmail: 'late-owner@samgrove.com',
      emailVerified: false,
    }),
    false
  );
});

// -----------------------------------------------------------------------------
// 2. Database + Express API Integration Tests (Real Cloud SQL & Auth Middleware)
// -----------------------------------------------------------------------------

interface TokenIdentity {
  uid: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
}

const state = {
  baseUrl: '',
  server: null as unknown as http.Server,
  prevOwnerEmail: undefined as string | undefined,
  tokenMap: new Map<string, TokenIdentity>(),
  createdUids: [] as string[],
  createdTenantIds: [] as string[],
};

async function callApi(
  path: string,
  options: { method?: string; token?: string; body?: unknown } = {}
) {
  const headers: Record<string, string> = {
    ...(options.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...(options.token ? { Authorization: `Bearer ${options.token}` } : {}),
  };
  const res = await fetch(`${state.baseUrl}/api${path}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  const json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  return { status: res.status, json };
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
    const [databaseModule, routesModule, seedModule] = await Promise.all([
      import('../db/index.ts'),
      import('../server/routes.ts'),
      import('../server/seedData.ts'),
    ]);
    fixtureDb = connections.fixtureDb;
    fixturePool = connections.fixturePool;
    runtimePool = databaseModule.pool;
    dbConnectionsReady = true;
    createApiRouter = routesModule.createApiRouter;
    ensurePlatformSeeded = seedModule.ensurePlatformSeeded;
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
  state.prevOwnerEmail = process.env.PLATFORM_OWNER_EMAIL;

  const app = express();
  app.use(express.json());
  app.use(
    '/api',
    createApiRouter({
      verifyIdToken: async (token) => {
        const entry = state.tokenMap.get(token);
        if (!entry) throw new Error('Invalid test ID token');
        return entry;
      },
    })
  );

  await new Promise<void>((resolve) => {
    state.server = app.listen(0, '127.0.0.1', () => {
      const addr = state.server.address();
      if (addr && typeof addr === 'object') {
        state.baseUrl = `http://127.0.0.1:${addr.port}`;
      }
      resolve();
    });
  });
});

after(async () => {
  if (!hasAppDbTest || !dbConnectionsReady) return;
  await new Promise<void>((resolve) => {
    if (state.server) state.server.close(() => resolve());
    else resolve();
  });

  if (state.prevOwnerEmail === undefined) delete process.env.PLATFORM_OWNER_EMAIL;
  else process.env.PLATFORM_OWNER_EMAIL = state.prevOwnerEmail;

  if (state.createdUids.length > 0) {
    await fixtureDb.delete(tenantMemberships).where(inArray(tenantMemberships.userUid, state.createdUids));
    await fixtureDb.delete(users).where(inArray(users.uid, state.createdUids));
  }
  if (state.createdTenantIds.length > 0) {
    await fixtureDb.delete(tenants).where(inArray(tenants.id, state.createdTenantIds));
  }
  await fixturePool.end();
  await runtimePool.end();
});

test('Platform Owner bootstrap security across empty owners table, unverified emails, late config, escalation attempts, and owner preservation', { skip: !hasAppDbTest ? 'Set SAMGROVE_RUN_APP_DB_TESTS=true with both local runtime and fixture database URLs for a disposable database' : false }, async () => {
  const runId = crypto.randomBytes(4).toString('hex');

  // 1 & 2 & 3. Empty owners table + no PLATFORM_OWNER_EMAIL -> arbitrary first user MUST NOT become owner
  delete process.env.PLATFORM_OWNER_EMAIL;

  const ownersBefore = await fixtureDb
    .select({ uid: users.uid })
    .from(users)
    .where(eq(users.isPlatformOwner, true));

  const firstUserUid = `boot-first-${runId}`;
  state.createdUids.push(firstUserUid);
  const firstUserTok = `tok-first-${runId}`;
  state.tokenMap.set(firstUserTok, {
    uid: firstUserUid,
    email: `arbitrary-first-${runId}@example.com`,
    email_verified: true,
    name: 'First Arbitrary User',
  });

  const firstMe = await callApi('/auth/me', { token: firstUserTok });
  assert.equal(firstMe.status, 200);
  const firstActor = firstMe.json.actor as {
    isPlatformOwner: boolean;
    memberships: unknown[];
  };
  assert.equal(firstActor.isPlatformOwner, false);
  assert.equal(firstActor.memberships.length, 0);

  // If the table started with 0 owners, confirm it still has 0 owners after first arbitrary login
  if (ownersBefore.length === 0) {
    const ownersAfterFirst = await fixtureDb
      .select({ uid: users.uid })
      .from(users)
      .where(eq(users.isPlatformOwner, true));
    assert.equal(ownersAfterFirst.length, 0);
  }

  // Ordinary user must be blocked from platform & licensing admin routes
  assert.equal((await callApi('/platform/overview', { token: firstUserTok })).status, 403);
  assert.equal((await callApi('/licensing/admin/overview', { token: firstUserTok })).status, 403);

  // 4. Correct configured PLATFORM_OWNER_EMAIL, but email_verified = false -> MUST NOT grant owner
  const configuredOwnerEmail = `Susamim.Owner.${runId}@Samgrove.Test`;
  process.env.PLATFORM_OWNER_EMAIL = configuredOwnerEmail;

  const targetOwnerUid = `boot-owner-${runId}`;
  state.createdUids.push(targetOwnerUid);
  const unverifiedTok = `tok-owner-unverified-${runId}`;
  state.tokenMap.set(unverifiedTok, {
    uid: targetOwnerUid,
    email: configuredOwnerEmail.toLowerCase(),
    email_verified: false,
    name: 'Unverified Owner',
  });

  const unverifiedMe = await callApi('/auth/me', { token: unverifiedTok });
  assert.equal(unverifiedMe.status, 200);
  assert.equal((unverifiedMe.json.actor as { isPlatformOwner: boolean }).isPlatformOwner, false);
  assert.equal((await callApi('/platform/overview', { token: unverifiedTok })).status, 403);

  // 5 & 6. Correct verified owner email with mixed case -> MUST grant owner + platform_owner membership
  const verifiedMixedCaseTok = `tok-owner-verified-${runId}`;
  state.tokenMap.set(verifiedMixedCaseTok, {
    uid: targetOwnerUid,
    email: `  ${configuredOwnerEmail.toUpperCase()}  `,
    email_verified: true,
    name: 'Verified Owner',
  });

  const verifiedMe = await callApi('/auth/me', { token: verifiedMixedCaseTok });
  assert.equal(verifiedMe.status, 200);
  const ownerActor = verifiedMe.json.actor as {
    isPlatformOwner: boolean;
    memberships: Array<{ tenantSlug: string; roleSlug: string }>;
  };
  assert.equal(ownerActor.isPlatformOwner, true);
  assert.ok(
    ownerActor.memberships.some(
      (m) => m.tenantSlug === 'samgrove-primary' && m.roleSlug === 'platform_owner'
    )
  );
  assert.equal((await callApi('/platform/overview', { token: verifiedMixedCaseTok })).status, 200);
  assert.equal(
    (await callApi('/licensing/admin/overview', { token: verifiedMixedCaseTok })).status,
    200
  );

  // 7. PLATFORM_OWNER_EMAIL configured AFTER initial user registration ->
  // user registered first without owner privileges, then owner email configured -> next verified login promotes safely
  delete process.env.PLATFORM_OWNER_EMAIL;
  const lateOwnerUid = `boot-late-${runId}`;
  const lateOwnerEmail = `late-owner-${runId}@samgrove.test`;
  state.createdUids.push(lateOwnerUid);
  const lateTok = `tok-late-${runId}`;
  state.tokenMap.set(lateTok, {
    uid: lateOwnerUid,
    email: lateOwnerEmail,
    email_verified: true,
    name: 'Late Configured Owner',
  });

  const initialLateMe = await callApi('/auth/me', { token: lateTok });
  assert.equal((initialLateMe.json.actor as { isPlatformOwner: boolean }).isPlatformOwner, false);

  // Configure PLATFORM_OWNER_EMAIL later (with mixed casing)
  process.env.PLATFORM_OWNER_EMAIL = `  LATE-OWNER-${runId}@SAMGROVE.TEST `;

  // Next unverified attempt with same uid must NOT promote while unverified (though let's keep false check clean)
  const lateUnverifiedTok = `tok-late-unverified-${runId}`;
  state.tokenMap.set(lateUnverifiedTok, {
    uid: `${lateOwnerUid}-unv`,
    email: lateOwnerEmail,
    email_verified: false,
  });
  state.createdUids.push(`${lateOwnerUid}-unv`);
  assert.equal(
    (
      (await callApi('/auth/me', { token: lateUnverifiedTok })).json.actor as {
        isPlatformOwner: boolean;
      }
    ).isPlatformOwner,
    false
  );

  // Next verified login safely promotes lateOwnerUid
  const promotedLateMe = await callApi('/auth/me', { token: lateTok });
  const lateActor = promotedLateMe.json.actor as {
    isPlatformOwner: boolean;
    memberships: Array<{ tenantSlug: string; roleSlug: string }>;
  };
  assert.equal(lateActor.isPlatformOwner, true);
  assert.ok(
    lateActor.memberships.some(
      (m) => m.tenantSlug === 'samgrove-primary' && m.roleSlug === 'platform_owner'
    )
  );

  // 8. Tenant admin attempting privilege escalation via tenant/platform/licensing endpoints
  const [extTenant] = await fixtureDb
    .insert(tenants)
    .values({
      slug: `boot-ext-${runId}`,
      name: `Boot Ext ${runId}`,
      tenantType: 'external',
      status: 'active',
      countryCode: 'BD',
      currency: 'BDT',
      defaultLocale: 'en',
      isolationMode: 'shared_rls',
      contactEmail: `ext-${runId}@example.com`,
      themeConfig: {
        mode: 'dark',
        accentPrimary: '#3B82F6',
        accentSecondary: '#10B981',
        storefrontExperience: 'commerce',
        headerNavigation: [],
      },
    })
    .returning();
  state.createdTenantIds.push(extTenant.id);

  const roleRows = await fixtureDb.select().from(roles);
  const tenantAdminRole = roleRows.find((r) => r.slug === 'tenant_admin');
  assert.ok(tenantAdminRole);

  const tenantAdminUid = `boot-tadmin-${runId}`;
  state.createdUids.push(tenantAdminUid);
  await fixtureDb.insert(users).values({
    uid: tenantAdminUid,
    email: `tadmin-${runId}@ext.test`,
    isPlatformOwner: false,
    status: 'active',
  });
  await fixtureDb.insert(tenantMemberships).values({
    tenantId: extTenant.id,
    userUid: tenantAdminUid,
    roleId: tenantAdminRole.id,
    status: 'active',
  });

  const tAdminTok = `tok-tadmin-${runId}`;
  state.tokenMap.set(tAdminTok, {
    uid: tenantAdminUid,
    email: `tadmin-${runId}@ext.test`,
    email_verified: true,
  });

  // Attempt to pass spoofed fields or hit Platform Owner / Licensing Authority endpoints
  const tAdminMe = await callApi('/auth/me', { token: tAdminTok });
  assert.equal((tAdminMe.json.actor as { isPlatformOwner: boolean }).isPlatformOwner, false);
  assert.equal(
    (
      await callApi('/platform/tenants', {
        method: 'POST',
        token: tAdminTok,
        body: {
          name: 'Escalated',
          slug: `esc-${runId}`,
          contactEmail: 'esc@example.com',
          isPlatformOwner: true,
        },
      })
    ).status,
    403
  );
  assert.equal((await callApi('/platform/overview', { token: tAdminTok })).status, 403);
  assert.equal((await callApi('/licensing/admin/overview', { token: tAdminTok })).status, 403);

  // Confirm DB record remains isPlatformOwner = false
  const [tAdminDb] = await fixtureDb
    .select()
    .from(users)
    .where(eq(users.uid, tenantAdminUid))
    .limit(1);
  assert.equal(tAdminDb.isPlatformOwner, false);

  // Licensing officer has licensing:read/manage, but must NOT get isPlatformOwner or /api/platform/* access
  const officerRole = roleRows.find((r) => r.slug === 'licensing_officer');
  const [primaryTenant] = await fixtureDb
    .select()
    .from(tenants)
    .where(eq(tenants.slug, 'samgrove-primary'))
    .limit(1);
  assert.ok(officerRole && primaryTenant);

  const officerUid = `boot-officer-${runId}`;
  state.createdUids.push(officerUid);
  await fixtureDb.insert(users).values({
    uid: officerUid,
    email: `officer-${runId}@samgrove.test`,
    isPlatformOwner: false,
    status: 'active',
  });
  await fixtureDb.insert(tenantMemberships).values({
    tenantId: primaryTenant.id,
    userUid: officerUid,
    roleId: officerRole.id,
    status: 'active',
  });
  const officerTok = `tok-officer-${runId}`;
  state.tokenMap.set(officerTok, {
    uid: officerUid,
    email: `officer-${runId}@samgrove.test`,
    email_verified: true,
  });

  const officerMe = await callApi('/auth/me', { token: officerTok });
  assert.equal((officerMe.json.actor as { isPlatformOwner: boolean }).isPlatformOwner, false);
  assert.equal((await callApi('/licensing/admin/overview', { token: officerTok })).status, 200);
  assert.equal((await callApi('/platform/overview', { token: officerTok })).status, 403);
  assert.equal(
    (
      await callApi('/platform/tenants', {
        method: 'POST',
        token: officerTok,
        body: { name: 'Esc2', slug: `esc2-${runId}`, contactEmail: 'esc2@example.com' },
      })
    ).status,
    403
  );

  // 9. Existing legitimate Platform Owner preservation when PLATFORM_OWNER_EMAIL is unset or changed
  delete process.env.PLATFORM_OWNER_EMAIL;
  const preservedUnset = await callApi('/auth/me', { token: verifiedMixedCaseTok });
  assert.equal((preservedUnset.json.actor as { isPlatformOwner: boolean }).isPlatformOwner, true);

  process.env.PLATFORM_OWNER_EMAIL = `someone-else-${runId}@samgrove.test`;
  const preservedChanged = await callApi('/auth/me', { token: verifiedMixedCaseTok });
  assert.equal((preservedChanged.json.actor as { isPlatformOwner: boolean }).isPlatformOwner, true);
  assert.equal((await callApi('/platform/overview', { token: verifiedMixedCaseTok })).status, 200);
});
