import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { resolveTenantAccess, type AuthenticatedActor } from './tenantContext.ts';
import {
  checkInstallationCapacity,
  clampOfflineGraceDays,
  evaluateLicenseEntitlement,
  type LicenseRecordInput,
} from './licensingRules.ts';
import { exportJWK, exportPKCS8, exportSPKI, generateKeyPair, importSPKI } from 'jose';
import { COPY, formatCurrency } from './i18n.ts';
import {
  isValidSpkiPemFormat,
  normalizePem,
  PRIMARY_LICENSING_KEY_ID,
  SAMGROVE_2026_01_PUBLIC_KEY_PEM,
  TRUSTED_LICENSING_PUBLIC_KEYS,
} from '../config/trustedLicensingKeys.ts';
import { evaluateOfflineClientClaims } from './licensingClientPolicy.ts';
import { verifyEntitlementTokenWithKeyset } from '../lib/licenseVerifier.ts';
import {
  assertServerSigningAvailable,
  getLicensingAuthorityStatus,
  normalizePrivateKeyPem,
  signEntitlementJws,
  signEntitlementJwsWithKey,
  SigningKeyUnavailableError,
  verifyEntitlementJws,
} from '../server/licensingCrypto.ts';

test('tenant isolation rejects spoofed tenant IDs without active membership', () => {
  const externalAdmin: AuthenticatedActor = {
    uid: 'user-1',
    email: 'admin@tenant-a.example',
    isPlatformOwner: false,
    memberships: [
      {
        tenantId: 'tenant-a-uuid',
        tenantSlug: 'tenant-a',
        tenantType: 'external',
        tenantStatus: 'active',
        roleSlug: 'tenant_admin',
        status: 'active',
        permissions: ['tenant:read', 'tenant:write', 'modules:manage'],
      },
    ],
  };

  const ownAccess = resolveTenantAccess(externalAdmin, 'tenant-a-uuid', 'tenant:write');
  assert.equal(ownAccess.allowed, true);
  assert.equal(ownAccess.effectiveTenantId, 'tenant-a-uuid');

  const crossTenantAttempt = resolveTenantAccess(externalAdmin, 'tenant-b-uuid', 'tenant:read');
  assert.equal(crossTenantAttempt.allowed, false);
  assert.match(crossTenantAttempt.reason ?? '', /Tenant isolation violation/);
});

test('suspended external tenant is denied access even with active membership', () => {
  const actor: AuthenticatedActor = {
    uid: 'user-2',
    email: 'ops@suspended.example',
    isPlatformOwner: false,
    memberships: [
      {
        tenantId: 'tenant-s',
        tenantSlug: 'suspended-co',
        tenantType: 'external',
        tenantStatus: 'suspended',
        roleSlug: 'tenant_admin',
        status: 'active',
        permissions: ['tenant:read'],
      },
    ],
  };

  const res = resolveTenantAccess(actor, 'tenant-s', 'tenant:read');
  assert.equal(res.allowed, false);
  assert.match(res.reason ?? '', /suspended/);
});

test('offline grace window is capped at 30 days and enters restricted mode without data deletion', () => {
  assert.equal(clampOfflineGraceDays(45), 30);
  assert.equal(clampOfflineGraceDays(-5), 0);

  const now = new Date('2026-06-15T00:00:00Z');
  const lastValidWithinGrace = new Date('2026-06-01T00:00:00Z'); // 14 days ago
  const lastValidExpired = new Date('2026-05-01T00:00:00Z'); // 45 days ago

  const lifetimeLicense: LicenseRecordInput = {
    licenseKey: 'SGLIC-BIKRIBOLT-2026-TEST01',
    licenseType: 'lifetime',
    status: 'active',
    installationTypeSupport: 'hybrid',
    cloudInstallLimit: 1,
    selfHostedInstallLimit: 2,
    cloudDomainLimit: 1,
    selfHostedDomainLimit: 2,
    branchLimit: 3,
    offlineGraceDays: 60, // requests 60, must clamp to 30
    expiresAt: null,
    updatesUntil: new Date('2026-06-01T00:00:00Z'), // expired updates
    supportUntil: new Date('2026-12-31T00:00:00Z'), // active support
    entitledModules: ['physical_commerce'],
    entitledAddons: [],
  };

  const validEval = evaluateLicenseEntitlement(lifetimeLicense, lastValidWithinGrace, now);
  assert.equal(validEval.valid, true);
  assert.equal(validEval.accessMode, 'full');
  assert.equal(validEval.effectiveGraceDays, 30);
  assert.equal(validEval.softwareUsageActive, true);
  assert.equal(validEval.updatesActive, false); // lifetime software active, updates independent!
  assert.equal(validEval.supportActive, true);

  const expiredGraceEval = evaluateLicenseEntitlement(lifetimeLicense, lastValidExpired, now);
  assert.equal(expiredGraceEval.valid, false);
  assert.equal(expiredGraceEval.accessMode, 'restricted_grace_expired');
  assert.equal(expiredGraceEval.dataRetentionProtected, true);
});

test('installation capacity enforces separate Cloud vs Self-Hosted limits and requires approval for domain changes', () => {
  const lic: LicenseRecordInput = {
    licenseKey: 'SGLIC-TEST-02',
    licenseType: 'annual',
    status: 'active',
    installationTypeSupport: 'hybrid',
    cloudInstallLimit: 1,
    selfHostedInstallLimit: 1,
    cloudDomainLimit: 1,
    selfHostedDomainLimit: 1,
    branchLimit: 2,
    offlineGraceDays: 30,
    expiresAt: new Date('2027-01-01T00:00:00Z'),
    updatesUntil: new Date('2027-01-01T00:00:00Z'),
    supportUntil: new Date('2027-01-01T00:00:00Z'),
    entitledModules: [],
    entitledAddons: [],
  };

  // Attempting domain change on an existing installation UUID must be blocked for approval
  const domainChange = checkInstallationCapacity(lic, {
    installationUuid: 'uuid-1',
    installationType: 'self_hosted',
    domain: 'new-domain.example',
    branchCode: 'HQ',
    existingInstallations: [
      {
        installationUuid: 'uuid-1',
        installationType: 'self_hosted',
        domain: 'old-domain.example',
        branchCode: 'HQ',
        status: 'active',
      },
    ],
  });
  assert.equal(domainChange.allowed, false);
  assert.match(domainChange.reason ?? '', /approval/);

  // Adding a Cloud install succeeds even when Self-Hosted slot is full (separate limits)
  const cloudInstall = checkInstallationCapacity(lic, {
    installationUuid: 'uuid-2',
    installationType: 'cloud',
    domain: 'cloud.example',
    branchCode: 'BR-02',
    existingInstallations: [
      {
        installationUuid: 'uuid-1',
        installationType: 'self_hosted',
        domain: 'old-domain.example',
        branchCode: 'HQ',
        status: 'active',
      },
    ],
  });
  assert.equal(cloudInstall.allowed, true);
});

test('server refuses to simulate signing when SAMGROVE_LICENSE_PRIVATE_KEY is unavailable', async () => {
  const prevKey = process.env.SAMGROVE_LICENSE_PRIVATE_KEY;
  delete process.env.SAMGROVE_LICENSE_PRIVATE_KEY;

  try {
    await assert.rejects(
      () =>
        signEntitlementJws({
          sub: 'SGLIC-BIKRIBOLT-2026-UNIT',
          jti: crypto.randomUUID(),
          productSlug: 'bikribolt',
          productName: 'BikriBolt',
          companyName: 'Unit Test Org',
          licenseType: 'lifetime',
          installationUuid: crypto.randomUUID(),
          installationType: 'self_hosted',
          domain: 'shop.unit.example',
          branchCode: 'DHK-01',
          limits: {
            cloudInstallLimit: 1,
            selfHostedInstallLimit: 1,
            cloudDomainLimit: 1,
            selfHostedDomainLimit: 1,
            branchLimit: 3,
            offlineGraceDays: 30,
          },
          entitlements: {
            softwareUsage: true,
            modules: ['physical_commerce'],
            addons: [],
            expiresAt: null,
            updatesUntil: null,
            supportUntil: null,
          },
          notice: 'Lifetime grants software usage only.',
        }),
      (err: unknown) =>
        err instanceof SigningKeyUnavailableError &&
        err.code === 'SIGNING_KEY_UNAVAILABLE' &&
        err.keyId === PRIMARY_LICENSING_KEY_ID
    );
  } finally {
    if (prevKey !== undefined) process.env.SAMGROVE_LICENSE_PRIVATE_KEY = prevKey;
  }
});

test('Ed25519 JWS signing with kid samgrove-license-2026-01, tamper rejection, and key rotation', async () => {
  const pair2026 = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
  const pub2026Pem = await exportSPKI(pair2026.publicKey);

  const pairRotated = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
  const pubRotatedPem = await exportSPKI(pairRotated.publicKey);

  const baseClaims = {
    sub: 'SGLIC-BIKRIBOLT-2026-UNIT',
    jti: crypto.randomUUID(),
    productSlug: 'bikribolt',
    productName: 'BikriBolt',
    companyName: 'Unit Test Org',
    licenseType: 'lifetime',
    installationUuid: crypto.randomUUID(),
    installationType: 'self_hosted' as const,
    domain: 'shop.unit.example',
    branchCode: 'DHK-01',
    limits: {
      cloudInstallLimit: 1,
      selfHostedInstallLimit: 1,
      cloudDomainLimit: 1,
      selfHostedDomainLimit: 1,
      branchLimit: 3,
      offlineGraceDays: 30,
    },
    entitlements: {
      softwareUsage: true,
      modules: ['physical_commerce'],
      addons: [],
      expiresAt: null,
      updatesUntil: null,
      supportUntil: null,
    },
    notice: 'Lifetime grants software usage only.',
  };

  const signed2026 = await signEntitlementJwsWithKey(
    baseClaims,
    pair2026.privateKey,
    PRIMARY_LICENSING_KEY_ID
  );
  assert.equal(signed2026.keyId, 'samgrove-license-2026-01');

  const signedRotated = await signEntitlementJwsWithKey(
    { ...baseClaims, jti: crypto.randomUUID() },
    pairRotated.privateKey,
    'samgrove-license-2026-02'
  );

  // Trusted registry with primary key in verify_only mode + rotated active key
  const rotationRegistry = [
    {
      kid: 'samgrove-license-2026-01',
      algorithm: 'EdDSA' as const,
      crv: 'Ed25519' as const,
      format: 'spki-pem' as const,
      status: 'verify_only' as const,
      validFrom: '2026-12-08T00:00:00Z',
      retiredAt: null,
      publicKeyPem: pub2026Pem,
      note: 'Previous active key during rotation window',
    },
    {
      kid: 'samgrove-license-2026-02',
      algorithm: 'EdDSA' as const,
      crv: 'Ed25519' as const,
      format: 'spki-pem' as const,
      status: 'active' as const,
      validFrom: '2027-01-01T00:00:00Z',
      retiredAt: null,
      publicKeyPem: pubRotatedPem,
      note: 'Rotated key',
    },
  ];

  const verified2026 = await verifyEntitlementJws(signed2026.token, rotationRegistry);
  assert.equal(verified2026.protectedHeader.kid, 'samgrove-license-2026-01');
  assert.equal(verified2026.payload.sub, 'SGLIC-BIKRIBOLT-2026-UNIT');

  const verifiedRotated = await verifyEntitlementJws(signedRotated.token, rotationRegistry);
  assert.equal(verifiedRotated.protectedHeader.kid, 'samgrove-license-2026-02');

  // Revoking old key rejects tokens signed by it
  const revokedRegistry = rotationRegistry.map((k) =>
    k.kid === 'samgrove-license-2026-01' ? { ...k, status: 'revoked' as const } : k
  );
  await assert.rejects(
    () => verifyEntitlementJws(signed2026.token, revokedRegistry),
    /revoked/
  );

  // Tamper with payload segment
  const parts = signed2026.token.split('.');
  const tampered = `${parts[0]}.${parts[1].slice(0, -2)}AA.${parts[2]}`;
  await assert.rejects(() => verifyEntitlementJws(tampered, rotationRegistry));
});

test('bilingual localization and multi-currency formatting work for BDT and USD', () => {
  assert.equal(formatCurrency(12000, 'BDT'), '৳12,000');
  assert.equal(formatCurrency(119, 'USD'), '$119');
  assert.ok(COPY.bn.attribution.includes('SAMGROVE'));
  assert.ok(COPY.en.attribution.includes('SR Tech & Communication'));
});

test('configured SAMGROVE 2026-01 SPKI public key parses as Ed25519 OKP and publishes JWKS without private material', async () => {
  assert.equal(isValidSpkiPemFormat(SAMGROVE_2026_01_PUBLIC_KEY_PEM), true);
  assert.equal(
    normalizePem('MCowBQYDK2VwAyEAA6xVxsGj+UwJjTGva74BuRW/betldg7sivtI7riC4nA='),
    SAMGROVE_2026_01_PUBLIC_KEY_PEM
  );
  assert.equal(TRUSTED_LICENSING_PUBLIC_KEYS[0]?.kid, 'samgrove-license-2026-01');
  assert.equal(TRUSTED_LICENSING_PUBLIC_KEYS[0]?.status, 'active');

  const keyObj = await importSPKI(SAMGROVE_2026_01_PUBLIC_KEY_PEM, 'EdDSA');
  const jwk = await exportJWK(keyObj);
  assert.equal(jwk.kty, 'OKP');
  assert.equal(jwk.crv, 'Ed25519');
  assert.equal(jwk.x, 'A6xVxsGj-UwJjTGva74BuRW_betldg7sivtI7riC4nA');
  assert.equal('d' in jwk, false);

  const authorityStatus = await getLicensingAuthorityStatus();
  assert.equal(authorityStatus.activeKeyId, 'samgrove-license-2026-01');
  assert.equal(authorityStatus.verificationConfigured, true);

  assert.ok(authorityStatus.jwks.keys.length >= 1);
  const primaryJwk = authorityStatus.jwks.keys.find(
    (k) => k.kid === 'samgrove-license-2026-01'
  );
  assert.ok(primaryJwk);
  assert.equal(primaryJwk.kty, 'OKP');
  assert.equal(primaryJwk.crv, 'Ed25519');
  assert.equal(primaryJwk.alg, 'EdDSA');
  assert.equal('d' in primaryJwk, false);
});

test('evaluateOfflineClientClaims enforces product, installation UUID, domain lock, 30-day grace cap, and read-only retention', () => {
  const iatSec = Math.floor(new Date('2026-06-01T00:00:00Z').getTime() / 1000);
  const claims = {
    sub: 'SGLIC-BIKRIBOLT-2026-PADMA01',
    jti: 'tok-1',
    iat: iatSec,
    exp: iatSec + 45 * 24 * 60 * 60, // even if exp > 30d, client policy caps offline grace at 30d
    productSlug: 'bikribolt',
    licenseType: 'lifetime',
    installationUuid: '4b18e0e4-2d63-44c2-b505-e42c60c9615b',
    installationType: 'self_hosted' as const,
    domain: 'ERP.PadmaRetail.example',
    branchCode: 'DHK-01',
    limits: { offlineGraceDays: 30, branchLimit: 3 },
    entitlements: {
      softwareUsage: true,
      modules: ['physical_commerce'],
      addons: [],
      expiresAt: null,
      updatesUntil: '2026-06-05T00:00:00Z',
      supportUntil: '2026-12-31T00:00:00Z',
    },
  };

  // Valid within grace (day 10), case-insensitive domain match, independent updates vs support
  const active = evaluateOfflineClientClaims(claims, {
    productSlug: 'bikribolt',
    installationUuid: '4b18e0e4-2d63-44c2-b505-e42c60c9615b',
    domain: 'erp.padmaretail.example',
    now: new Date('2026-06-11T00:00:00Z'),
  });
  assert.equal(active.allowed, true);
  assert.equal(active.accessMode, 'full');
  assert.equal(active.softwareUsageActive, true);
  assert.equal(active.updatesActive, false);
  assert.equal(active.supportActive, true);
  assert.equal(active.remainingOfflineGraceHours, 20 * 24);

  // Wrong product denied
  const wrongProduct = evaluateOfflineClientClaims(claims, {
    productSlug: 'campus-suite',
    installationUuid: '4b18e0e4-2d63-44c2-b505-e42c60c9615b',
    domain: 'erp.padmaretail.example',
    now: new Date('2026-06-11T00:00:00Z'),
  });
  assert.equal(wrongProduct.allowed, false);
  assert.equal(wrongProduct.accessMode, 'denied');

  // Wrong UUID denied
  const wrongUuid = evaluateOfflineClientClaims(claims, {
    productSlug: 'bikribolt',
    installationUuid: '00000000-0000-4000-8000-000000000000',
    domain: 'erp.padmaretail.example',
    now: new Date('2026-06-11T00:00:00Z'),
  });
  assert.equal(wrongUuid.allowed, false);
  assert.equal(wrongUuid.accessMode, 'denied');

  // Wrong domain denied
  const wrongDomain = evaluateOfflineClientClaims(claims, {
    productSlug: 'bikribolt',
    installationUuid: '4b18e0e4-2d63-44c2-b505-e42c60c9615b',
    domain: 'other.example',
    now: new Date('2026-06-11T00:00:00Z'),
  });
  assert.equal(wrongDomain.allowed, false);
  assert.equal(wrongDomain.accessMode, 'denied');

  // Day 35 exceeds capped 30-day offline grace -> restricted read-only mode, data intact
  const graceExpired = evaluateOfflineClientClaims(claims, {
    productSlug: 'bikribolt',
    installationUuid: '4b18e0e4-2d63-44c2-b505-e42c60c9615b',
    domain: 'erp.padmaretail.example',
    now: new Date('2026-07-06T00:00:00Z'),
  });
  assert.equal(graceExpired.allowed, false);
  assert.equal(graceExpired.accessMode, 'restricted_grace_expired');
  assert.equal(graceExpired.dataRetentionProtected, true);
});

test('SAMGROVE_LICENSE_TRUSTED_KEYS_JSON accepts exact JWKS Ed25519 structure, rejects private key material, and enforces matching key ID', async () => {
  const prevKeyId = process.env.SAMGROVE_LICENSE_KEY_ID;
  const prevTrusted = process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON;
  const prevPriv = process.env.SAMGROVE_LICENSE_PRIVATE_KEY;

  try {
    delete process.env.SAMGROVE_LICENSE_PRIVATE_KEY;
    process.env.SAMGROVE_LICENSE_KEY_ID = 'samgrove-license-2026-01';
    process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON = JSON.stringify({
      keys: [
        {
          kty: 'OKP',
          crv: 'Ed25519',
          alg: 'EdDSA',
          use: 'sig',
          kid: 'samgrove-license-2026-01',
          x: 'A6xVxsGj-UwJjTGva74BuRW_betldg7sivtI7riC4nA',
        },
        // Malicious/accidental entry containing private material "d" must be rejected
        {
          kty: 'OKP',
          crv: 'Ed25519',
          alg: 'EdDSA',
          use: 'sig',
          kid: 'leaked-private-key',
          x: 'A6xVxsGj-UwJjTGva74BuRW_betldg7sivtI7riC4nA',
          d: 'FAKE_PRIVATE_MATERIAL_MUST_NEVER_LOAD',
        },
      ],
    });

    const status = await getLicensingAuthorityStatus();
    assert.equal(status.activeKeyId, 'samgrove-license-2026-01');
    assert.equal(status.keyIdMatchesActiveKey, true);
    assert.equal(status.verificationConfigured, true);
    assert.equal(status.trustedKeysConfigErrors.length, 1);
    assert.match(status.trustedKeysConfigErrors[0], /private key material/i);

    assert.equal(
      status.trustedKeys.some((k) => k.kid === 'leaked-private-key'),
      false
    );
    assert.deepEqual(status.jwks, {
      keys: [
        {
          kty: 'OKP',
          crv: 'Ed25519',
          alg: 'EdDSA',
          use: 'sig',
          kid: 'samgrove-license-2026-01',
          x: 'A6xVxsGj-UwJjTGva74BuRW_betldg7sivtI7riC4nA',
        },
      ],
    });

    // Active key ID mismatch must disable verification match and block signing
    process.env.SAMGROVE_LICENSE_KEY_ID = 'samgrove-license-unmatched';
    const mismatched = await getLicensingAuthorityStatus();
    assert.equal(mismatched.activeKeyId, 'samgrove-license-unmatched');
    assert.equal(mismatched.keyIdMatchesActiveKey, false);
    assert.equal(mismatched.verificationConfigured, false);
  } finally {
    if (prevKeyId === undefined) delete process.env.SAMGROVE_LICENSE_KEY_ID;
    else process.env.SAMGROVE_LICENSE_KEY_ID = prevKeyId;
    if (prevTrusted === undefined) delete process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON;
    else process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON = prevTrusted;
    if (prevPriv === undefined) delete process.env.SAMGROVE_LICENSE_PRIVATE_KEY;
    else process.env.SAMGROVE_LICENSE_PRIVATE_KEY = prevPriv;
  }
});

test('real JWS signing, JWKS publication, and client/server verification work end-to-end with matching Ed25519 key pair', async () => {
  const prevKeyId = process.env.SAMGROVE_LICENSE_KEY_ID;
  const prevTrusted = process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON;
  const prevPriv = process.env.SAMGROVE_LICENSE_PRIVATE_KEY;

  try {
    const pair = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true });
    const privPem = await exportPKCS8(pair.privateKey);
    const pubJwk = await exportJWK(pair.publicKey);
    const testKid = 'samgrove-license-2026-e2e';

    const otherPair = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true });
    const otherPrivPem = await exportPKCS8(otherPair.privateKey);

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

    const status = await getLicensingAuthorityStatus();
    assert.equal(status.signingAvailable, true);
    assert.equal(status.keyIdMatchesActiveKey, true);
    assert.equal(status.verificationConfigured, true);

    const publishedJwk = status.jwks.keys.find((k) => k.kid === testKid);
    assert.deepEqual(publishedJwk, {
      kty: 'OKP',
      crv: 'Ed25519',
      alg: 'EdDSA',
      use: 'sig',
      kid: testKid,
      x: pubJwk.x,
    });
    assert.equal('d' in (publishedJwk as unknown as Record<string, unknown>), false);

    const ready = await assertServerSigningAvailable();
    assert.equal(ready.keyId, testKid);

    const signed = await signEntitlementJws({
      sub: 'SGLIC-BIKRIBOLT-2026-PADMA01',
      jti: crypto.randomUUID(),
      productSlug: 'bikribolt',
      productName: 'BikriBolt',
      companyName: 'Padma Retail Ltd.',
      licenseType: 'lifetime',
      installationUuid: '4b18e0e4-2d63-44c2-b505-e42c60c9615b',
      installationType: 'self_hosted',
      domain: 'erp.padmaretail.example',
      branchCode: 'DHK-HQ',
      limits: {
        cloudInstallLimit: 1,
        selfHostedInstallLimit: 2,
        cloudDomainLimit: 1,
        selfHostedDomainLimit: 2,
        branchLimit: 5,
        offlineGraceDays: 30,
      },
      entitlements: {
        softwareUsage: true,
        modules: ['physical_commerce'],
        addons: [],
        expiresAt: null,
        updatesUntil: '2027-01-01T00:00:00Z',
        supportUntil: '2027-01-01T00:00:00Z',
      },
      notice: 'Lifetime grants software usage only.',
    });
    assert.equal(signed.keyId, testKid);

    // Server verification against env JWKS registry
    const serverVerified = await verifyEntitlementJws(signed.token);
    assert.equal(serverVerified.protectedHeader.kid, testKid);
    assert.equal(serverVerified.payload.sub, 'SGLIC-BIKRIBOLT-2026-PADMA01');

    // Client WebCrypto verification against trustedKeys (JWK path)
    const clientVerified = await verifyEntitlementTokenWithKeyset(
      signed.token,
      status.trustedKeys
    );
    assert.equal(clientVerified.valid, true);
    assert.equal(clientVerified.verifiedByKid, testKid);
    assert.equal(clientVerified.payload?.sub, 'SGLIC-BIKRIBOLT-2026-PADMA01');

    // Mismatched private key must be rejected before signing
    process.env.SAMGROVE_LICENSE_PRIVATE_KEY = otherPrivPem;
    await assert.rejects(
      () => assertServerSigningAvailable(),
      (err: unknown) =>
        err instanceof SigningKeyUnavailableError &&
        /does not match the trusted public key/.test(err.message)
    );
  } finally {
    if (prevKeyId === undefined) delete process.env.SAMGROVE_LICENSE_KEY_ID;
    else process.env.SAMGROVE_LICENSE_KEY_ID = prevKeyId;
    if (prevTrusted === undefined) delete process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON;
    else process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON = prevTrusted;
    if (prevPriv === undefined) delete process.env.SAMGROVE_LICENSE_PRIVATE_KEY;
    else process.env.SAMGROVE_LICENSE_PRIVATE_KEY = prevPriv;
  }
});

test('space-collapsed PKCS8/SPKI PEM secrets align cleanly and verify_only/revoked keys cannot sign', async () => {
  const prevKeyId = process.env.SAMGROVE_LICENSE_KEY_ID;
  const prevTrusted = process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON;
  const prevPriv = process.env.SAMGROVE_LICENSE_PRIVATE_KEY;

  try {
    const pair = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true });
    const privPem = await exportPKCS8(pair.privateKey);
    const pubJwk = await exportJWK(pair.publicKey);
    const testKid = 'samgrove-license-2026-space-pem';

    // Simulate secret UI flattening PEM newlines into spaces + wrapping quotes
    const collapsedPriv = `"${privPem.trim().replace(/\n+/g, ' ')}"`;
    const normalizedPriv = normalizePrivateKeyPem(collapsedPriv);
    assert.ok(normalizedPriv.startsWith('-----BEGIN PRIVATE KEY-----\n'));
    assert.ok(normalizedPriv.endsWith('\n-----END PRIVATE KEY-----'));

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
    process.env.SAMGROVE_LICENSE_PRIVATE_KEY = collapsedPriv;

    const status = await getLicensingAuthorityStatus();
    assert.equal(status.signingAvailable, true);
    assert.equal(status.keyIdMatchesActiveKey, true);

    // verify_only or revoked key must refuse signing
    process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON = JSON.stringify({
      keys: [
        {
          kty: 'OKP',
          crv: 'Ed25519',
          alg: 'EdDSA',
          use: 'sig',
          kid: testKid,
          x: pubJwk.x,
          status: 'verify_only',
        },
      ],
    });
    await assert.rejects(
      () => assertServerSigningAvailable(),
      (err: unknown) =>
        err instanceof SigningKeyUnavailableError && /verify_only/.test(err.message)
    );
  } finally {
    if (prevKeyId === undefined) delete process.env.SAMGROVE_LICENSE_KEY_ID;
    else process.env.SAMGROVE_LICENSE_KEY_ID = prevKeyId;
    if (prevTrusted === undefined) delete process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON;
    else process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON = prevTrusted;
    if (prevPriv === undefined) delete process.env.SAMGROVE_LICENSE_PRIVATE_KEY;
    else process.env.SAMGROVE_LICENSE_PRIVATE_KEY = prevPriv;
  }
});



