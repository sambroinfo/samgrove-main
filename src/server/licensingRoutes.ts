import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import type { NextFunction, Request, Response, Router } from 'express';
import { and, desc, eq } from 'drizzle-orm';
import { z } from 'zod';
import { withTenantDb } from '../db/index.ts';
import {
  companyBranches,
  companyLicenses,
  installationUpdateLogs,
  licenseDomains,
  licenseEntitlements,
  licenseHistoryEvents,
  licenseInstallations,
  licensePlans,
  licenseTransferRequests,
  licenseValidationLogs,
  licensedCompanies,
  productModulesCatalog,
  softwareProducts,
  softwareReleases,
} from '../db/schema.ts';
import {
  checkInstallationCapacity,
  clampOfflineGraceDays,
  computeValidationHealth,
  evaluateLicenseEntitlement,
  evaluateReleaseEligibility,
  extendEntitlementDate,
  normalizeDomain,
  type InstallationType,
  type LicenseRecordInput,
  type LicenseStatus,
  type LicenseType,
} from '../domain/licensingRules.ts';
import { requireLicensingAdmin, type AuthRequest } from './authMiddleware.ts';
import { checkModuleEntitlementForLicense } from './entitlementGuard.ts';
import {
  assertServerSigningAvailable,
  getLicensingAuthorityStatus,
  signEntitlementJws,
  SigningKeyUnavailableError,
  verifyEntitlementJws,
} from './licensingCrypto.ts';
import {
  createRateLimiter,
  executeIdempotent,
  findLicenseByKeyOrHash,
  findLicenseForTokenInspection,
  generateDnsVerificationToken,
  generateSecureLicenseKey,
  recordLicenseHistory,
  recordLicensingAudit,
  sanitizeLicenseRecord,
} from './licensingSecurity.ts';

export type ResolveTxtFn = (hostname: string) => Promise<string[][]>;

interface LicensingRouteDeps {
  requireAuthMiddleware: (req: AuthRequest, res: Response, next: NextFunction) => Promise<void> | void;
  resolveTxt?: ResolveTxtFn;
  publicRateLimitMax?: number;
  adminRateLimitMax?: number;
}

function toLicenseRuleInput(lic: typeof companyLicenses.$inferSelect): LicenseRecordInput {
  return {
    licenseKey: lic.licenseKey,
    licenseType: lic.licenseType as LicenseType,
    status: lic.status as LicenseStatus,
    installationTypeSupport: lic.installationTypeSupport as 'cloud' | 'self_hosted' | 'hybrid',
    cloudInstallLimit: lic.cloudInstallLimit,
    selfHostedInstallLimit: lic.selfHostedInstallLimit,
    cloudDomainLimit: lic.cloudDomainLimit,
    selfHostedDomainLimit: lic.selfHostedDomainLimit,
    branchLimit: lic.branchLimit,
    offlineGraceDays: lic.offlineGraceDays,
    expiresAt: lic.expiresAt,
    updatesUntil: lic.updatesUntil,
    supportUntil: lic.supportUntil,
    entitledModules: lic.entitledModules,
    entitledAddons: lic.entitledAddons,
  };
}

export function registerLicensingRoutes(apiRouter: Router, deps: LicensingRouteDeps) {
  const resolveTxtFn: ResolveTxtFn = deps.resolveTxt ?? ((host) => dns.resolveTxt(host));
  const auth = deps.requireAuthMiddleware;

  const publicLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: deps.publicRateLimitMax ?? 90,
    keyPrefix: 'lic_public',
  });
  const adminLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: deps.adminRateLimitMax ?? 180,
    keyPrefix: 'lic_admin',
  });

  // --------------------------------------------------------------------------
  // PUBLIC CRYPTOGRAPHY, JWKS & SAMPLE VERIFICATION
  // --------------------------------------------------------------------------

  apiRouter.get('/licensing/public-key', async (_req: Request, res: Response) => {
    try {
      const authority = await getLicensingAuthorityStatus();
      const activeKey = authority.trustedKeys.find(
        (k) => k.kid === authority.activeKeyId && k.status === 'active'
      );
      const { sampleLic, sampleInst } = await withTenantDb(
        { mode: 'licensing_runtime' },
        async (db) => {
          const [lic] = await db
            .select()
            .from(companyLicenses)
            .where(eq(companyLicenses.licenseKey, 'SGLIC-BIKRIBOLT-2026-PADMA01'))
            .limit(1);
          const [inst] = lic
            ? await db
                .select()
                .from(licenseInstallations)
                .where(eq(licenseInstallations.licenseId, lic.id))
                .limit(1)
            : [];
          return { sampleLic: lic, sampleInst: inst };
        }
      );

      res.json({
        algorithm: 'EdDSA (Ed25519)',
        issuer: authority.issuer,
        audience: authority.audience,
        keyId: authority.activeKeyId,
        activeKeyId: authority.activeKeyId,
        signingAvailable: authority.signingAvailable,
        signingReason: authority.signingReason,
        verificationConfigured: authority.verificationConfigured,
        keyIdMatchesActiveKey: authority.keyIdMatchesActiveKey,
        trustedKeysConfigErrors: authority.trustedKeysConfigErrors,
        publicKeyPem: activeKey?.publicKeyPem ?? '',
        trustedKeys: authority.trustedKeys,
        jwks: authority.jwks,
        sampleInstallation: sampleInst
          ? {
              licenseKey: sampleLic.licenseKey,
              installationUuid: sampleInst.installationUuid,
              domain: sampleInst.domain,
              branchCode: sampleInst.branchCode,
            }
          : null,
        policy: {
          maxOfflineGraceDays: 30,
          lifetimeRule:
            'Lifetime license grants perpetual software usage only. Updates and support remain separate entitlements.',
          transferApproval:
            'Domain changes, ownership changes, and installation transfers require SAMGROVE Owner/Admin approval.',
        },
      });
    } catch (error) {
      console.error('Failed to retrieve public key:', error);
      res.status(500).json({ error: 'Unable to retrieve licensing public key.' });
    }
  });

  apiRouter.get('/licensing/jwks.json', async (_req: Request, res: Response) => {
    try {
      const authority = await getLicensingAuthorityStatus();
      res.setHeader('Cache-Control', 'public, max-age=300');
      res.json(authority.jwks);
    } catch (error) {
      console.error('Failed to retrieve licensing JWKS:', error);
      res.status(500).json({ error: 'Unable to retrieve licensing JWKS.' });
    }
  });

  apiRouter.get('/licensing/sample-token', async (_req: Request, res: Response) => {
    try {
      const sampleData = await withTenantDb({ mode: 'licensing_runtime' }, async (db) => {
        const [sample] = await db
          .select()
          .from(companyLicenses)
          .where(eq(companyLicenses.licenseKey, 'SGLIC-BIKRIBOLT-2026-PADMA01'))
          .limit(1);
        if (!sample) {
          return null;
        }
        const [product] = await db
          .select()
          .from(softwareProducts)
          .where(eq(softwareProducts.id, sample.productId))
          .limit(1);
        const [install] = await db
          .select()
          .from(licenseInstallations)
          .where(eq(licenseInstallations.licenseId, sample.id))
          .limit(1);
        return { sample, product, install };
      });
      if (!sampleData) {
        res.status(404).json({ error: 'Sample license not found.' });
        return;
      }
      const { sample, product, install } = sampleData;

      const signed = await signEntitlementJws({
        sub: sample.licenseKey,
        jti: crypto.randomUUID(),
        productSlug: product?.slug ?? 'bikribolt',
        productName: product?.name ?? 'BikriBolt',
        companyName: sample.companyName,
        licenseType: sample.licenseType,
        installationUuid: install?.installationUuid ?? crypto.randomUUID(),
        installationType: (install?.installationType as InstallationType) ?? 'self_hosted',
        domain: install?.domain ?? 'erp.padmaretail.example',
        branchCode: install?.branchCode ?? 'DHK-HQ',
        limits: {
          cloudInstallLimit: sample.cloudInstallLimit,
          selfHostedInstallLimit: sample.selfHostedInstallLimit,
          cloudDomainLimit: sample.cloudDomainLimit,
          selfHostedDomainLimit: sample.selfHostedDomainLimit,
          branchLimit: sample.branchLimit,
          offlineGraceDays: clampOfflineGraceDays(sample.offlineGraceDays),
        },
        entitlements: {
          softwareUsage: true,
          modules: sample.entitledModules,
          addons: sample.entitledAddons,
          expiresAt: sample.expiresAt ? sample.expiresAt.toISOString() : null,
          updatesUntil: sample.updatesUntil ? sample.updatesUntil.toISOString() : null,
          supportUntil: sample.supportUntil ? sample.supportUntil.toISOString() : null,
        },
        notice:
          'Lifetime license grants lifetime software usage only; updates and support remain independent entitlements.',
      });

      res.json(signed);
    } catch (error) {
      if (error instanceof SigningKeyUnavailableError) {
        res.status(503).json({
          error: error.message,
          code: error.code,
          keyId: error.keyId,
          signingAvailable: false,
        });
        return;
      }
      console.error('Failed to mint sample JWS token:', error);
      res.status(500).json({ error: 'Unable to mint sample entitlement token.' });
    }
  });

  // --------------------------------------------------------------------------
  // INSTALLATION REGISTRATION & ACTIVATION
  // --------------------------------------------------------------------------

  const registerInstallSchema = z.object({
    licenseKey: z.string().trim().min(6).max(120),
    installationUuid: z.string().uuid().optional(),
    installationType: z.enum(['cloud', 'self_hosted']),
    domain: z.string().trim().min(3).max(255),
    branchCode: z.string().trim().min(2).max(40).default('HQ'),
    branchName: z.string().trim().min(2).max(120).default('Headquarters'),
    appVersion: z.string().trim().min(1).max(40).default('1.0.0'),
    environmentLabel: z.string().trim().min(2).max(40).default('production'),
  });

  apiRouter.post('/licensing/register', publicLimiter, async (req: Request, res: Response) => {
    const parsed = registerInstallSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid registration payload.', issues: parsed.error.issues });
      return;
    }

    const installationUuid = parsed.data.installationUuid ?? crypto.randomUUID();
    const normalizedDomain = normalizeDomain(parsed.data.domain);
    const branchCodeUpper = parsed.data.branchCode.trim().toUpperCase();

    try {
      await withTenantDb({ mode: 'licensing_runtime' }, async (db) => {
      const lic = await findLicenseByKeyOrHash(parsed.data.licenseKey);
      if (!lic) {
        res.status(404).json({ error: 'License key not found.' });
        return;
      }

      // Block cross-license installation UUID reuse across unrelated licenses
      const [existingAny] = await db
        .select()
        .from(licenseInstallations)
        .where(eq(licenseInstallations.installationUuid, installationUuid))
        .limit(1);

      if (existingAny && existingAny.licenseId !== lic.id) {
        await db.insert(licenseValidationLogs).values({
          licenseId: lic.id,
          installationUuid,
          eventType: 'register',
          outcome: 'denied',
          ipAddress: req.ip,
          details: {
            reason: 'Cross-license installation UUID reuse blocked.',
            conflictingLicenseId: existingAny.licenseId,
          },
        });
        res.status(409).json({
          error:
            'Unauthorized license reuse blocked: installation UUID is already bound to another license.',
          code: 'INSTALLATION_UUID_CONFLICT',
        });
        return;
      }

      const existingInstalls = await db
        .select()
        .from(licenseInstallations)
        .where(eq(licenseInstallations.licenseId, lic.id));

      const capacity = checkInstallationCapacity(toLicenseRuleInput(lic), {
        installationUuid,
        installationType: parsed.data.installationType,
        domain: normalizedDomain,
        branchCode: branchCodeUpper,
        existingInstallations: existingInstalls.map((i) => ({
          installationUuid: i.installationUuid,
          installationType: i.installationType as InstallationType,
          domain: i.domain,
          branchCode: i.branchCode,
          status: i.status as 'active' | 'pending_transfer' | 'revoked',
        })),
      });

      if (!capacity.allowed) {
        await db.insert(licenseValidationLogs).values({
          licenseId: lic.id,
          installationUuid,
          eventType: 'register',
          outcome: 'denied',
          ipAddress: req.ip,
          details: {
            reason: capacity.reason,
            domain: normalizedDomain,
            branchCode: branchCodeUpper,
            installationType: parsed.data.installationType,
          },
        });
        res.status(403).json({ error: capacity.reason });
        return;
      }

      // Check/create branch entry within branchLimit
      const branches = await db
        .select()
        .from(companyBranches)
        .where(eq(companyBranches.licenseId, lic.id));
      const branchExists = branches.some((b) => b.branchCode.toUpperCase() === branchCodeUpper);
      if (!branchExists) {
        if (branches.filter((b) => b.status === 'active').length >= lic.branchLimit) {
          res.status(403).json({
            error: `Authorized branch limit (${lic.branchLimit}) reached.`,
          });
          return;
        }
        await db
          .insert(companyBranches)
          .values({
            licenseId: lic.id,
            companyId: lic.companyId,
            branchCode: branchCodeUpper,
            branchName: parsed.data.branchName,
            countryCode: 'BD',
            status: 'active',
          })
          .onConflictDoNothing();
      }

      let record: typeof licenseInstallations.$inferSelect;
      if (existingAny) {
        const [updated] = await db
          .update(licenseInstallations)
          .set({
            appVersion: parsed.data.appVersion,
            environmentLabel: parsed.data.environmentLabel,
            lastValidatedAt: new Date(),
          })
          .where(eq(licenseInstallations.id, existingAny.id))
          .returning();
        record = updated;
      } else {
        const [inserted] = await db
          .insert(licenseInstallations)
          .values({
            licenseId: lic.id,
            installationUuid,
            installationType: parsed.data.installationType,
            domain: normalizedDomain,
            domainVerified: false,
            branchCode: branchCodeUpper,
            branchName: parsed.data.branchName,
            appVersion: parsed.data.appVersion,
            environmentLabel: parsed.data.environmentLabel,
            status: 'active',
            lastValidatedAt: new Date(),
          })
          .returning();
        record = inserted;

        await recordLicenseHistory({
          licenseId: lic.id,
          eventType: 'installation_registered',
          actorEmail: lic.companyEmail,
          newState: {
            installationUuid,
            installationType: parsed.data.installationType,
            domain: normalizedDomain,
            branchCode: branchCodeUpper,
            appVersion: parsed.data.appVersion,
          },
          reason: `Registered ${parsed.data.installationType} installation (${parsed.data.environmentLabel}).`,
        });
      }

      await db.insert(licenseValidationLogs).values({
        licenseId: lic.id,
        installationUuid,
        eventType: 'register',
        outcome: 'allowed',
        ipAddress: req.ip,
        details: {
          domain: normalizedDomain,
          branchCode: branchCodeUpper,
          installationType: parsed.data.installationType,
          appVersion: parsed.data.appVersion,
        },
      });

      res.status(existingAny ? 200 : 201).json({
        registered: true,
        installation: record,
      });
      });
    } catch (error) {
      console.error('Installation registration error:', error);
      res.status(500).json({ error: 'Unable to register installation.' });
    }
  });

  const activateSchema = z.object({
    licenseKey: z.string().trim().min(6).max(120),
    installationUuid: z.string().uuid().optional(),
    installationType: z.enum(['cloud', 'self_hosted']),
    domain: z.string().trim().min(3).max(255),
    branchCode: z.string().trim().min(2).max(40).default('HQ'),
    branchName: z.string().trim().min(2).max(120).default('Headquarters'),
    appVersion: z.string().trim().min(1).max(40).default('1.0.0'),
  });

  apiRouter.post('/licensing/activate', publicLimiter, async (req: Request, res: Response) => {
    const parsed = activateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid activation payload.', issues: parsed.error.issues });
      return;
    }

    const { licenseKey, installationType, branchCode, branchName, appVersion } = parsed.data;
    const installationUuid = parsed.data.installationUuid ?? crypto.randomUUID();
    const domain = normalizeDomain(parsed.data.domain);
    const branchCodeUpper = branchCode.trim().toUpperCase();

    try {
      await assertServerSigningAvailable();

      await withTenantDb({ mode: 'licensing_runtime' }, async (db) => {
      const lic = await findLicenseByKeyOrHash(licenseKey);
      if (!lic) {
        res.status(404).json({ error: 'License key not found.' });
        return;
      }

      // Block cross-license reuse of installation UUID
      const [existingAny] = await db
        .select()
        .from(licenseInstallations)
        .where(eq(licenseInstallations.installationUuid, installationUuid))
        .limit(1);

      if (existingAny && existingAny.licenseId !== lic.id) {
        res.status(409).json({
          error:
            'Unauthorized license reuse blocked: installation UUID belongs to a different license.',
          code: 'INSTALLATION_UUID_CONFLICT',
        });
        return;
      }

      const existingInstalls = await db
        .select()
        .from(licenseInstallations)
        .where(eq(licenseInstallations.licenseId, lic.id));

      const capacity = checkInstallationCapacity(toLicenseRuleInput(lic), {
        installationUuid,
        installationType,
        domain,
        branchCode: branchCodeUpper,
        existingInstallations: existingInstalls.map((i) => ({
          installationUuid: i.installationUuid,
          installationType: i.installationType as InstallationType,
          domain: i.domain,
          branchCode: i.branchCode,
          status: i.status as 'active' | 'pending_transfer' | 'revoked',
        })),
      });

      if (!capacity.allowed) {
        await db.insert(licenseValidationLogs).values({
          licenseId: lic.id,
          installationUuid,
          eventType: 'activate',
          outcome: 'denied',
          ipAddress: req.ip,
          details: { reason: capacity.reason, domain, branchCode: branchCodeUpper, installationType },
        });
        res.status(403).json({ error: capacity.reason });
        return;
      }

      const [product] = await db
        .select()
        .from(softwareProducts)
        .where(eq(softwareProducts.id, lic.productId))
        .limit(1);

      const tokenId = crypto.randomUUID();
      const signed = await signEntitlementJws({
        sub: lic.licenseKeyMasked ?? lic.licenseKey,
        jti: tokenId,
        productSlug: product?.slug ?? 'unknown',
        productName: product?.name ?? 'SAMGROVE Product',
        companyName: lic.companyName,
        licenseType: lic.licenseType,
        installationUuid,
        installationType,
        domain,
        branchCode: branchCodeUpper,
        limits: {
          cloudInstallLimit: lic.cloudInstallLimit,
          selfHostedInstallLimit: lic.selfHostedInstallLimit,
          cloudDomainLimit: lic.cloudDomainLimit,
          selfHostedDomainLimit: lic.selfHostedDomainLimit,
          branchLimit: lic.branchLimit,
          offlineGraceDays: clampOfflineGraceDays(lic.offlineGraceDays),
        },
        entitlements: {
          softwareUsage: true,
          modules: lic.entitledModules,
          addons: lic.entitledAddons,
          expiresAt: lic.expiresAt ? lic.expiresAt.toISOString() : null,
          updatesUntil: lic.updatesUntil ? lic.updatesUntil.toISOString() : null,
          supportUntil: lic.supportUntil ? lic.supportUntil.toISOString() : null,
        },
        notice:
          'Lifetime license grants lifetime software usage only; updates and support remain separate entitlements.',
      });

      const already = existingInstalls.find((i) => i.installationUuid === installationUuid);
      if (already) {
        await db
          .update(licenseInstallations)
          .set({ lastValidatedAt: new Date(), lastTokenId: tokenId, appVersion })
          .where(eq(licenseInstallations.id, already.id));
      } else {
        await db.insert(licenseInstallations).values({
          licenseId: lic.id,
          installationUuid,
          installationType,
          domain,
          domainVerified: false,
          branchCode: branchCodeUpper,
          branchName,
          appVersion,
          status: 'active',
          lastValidatedAt: new Date(),
          lastTokenId: tokenId,
        });
        await db
          .insert(companyBranches)
          .values({
            licenseId: lic.id,
            companyId: lic.companyId,
            branchCode: branchCodeUpper,
            branchName,
            countryCode: 'BD',
            status: 'active',
          })
          .onConflictDoNothing();
        await recordLicenseHistory({
          licenseId: lic.id,
          eventType: 'activated',
          actorEmail: lic.companyEmail,
          newState: { installationUuid, domain, branchCode: branchCodeUpper, installationType },
          reason: 'Installation activated via licensing API.',
        });
      }

      await db.insert(licenseValidationLogs).values({
        licenseId: lic.id,
        installationUuid,
        eventType: 'activate',
        outcome: 'allowed',
        ipAddress: req.ip,
        details: { domain, branchCode: branchCodeUpper, installationType, tokenId },
      });

      res.json({
        activated: true,
        installationUuid,
        token: signed.token,
        tokenId: signed.tokenId,
        keyId: signed.keyId,
        expiresAtIso: signed.expiresAtIso,
      });
      });
    } catch (error) {
      if (error instanceof SigningKeyUnavailableError) {
        res.status(503).json({
          error: error.message,
          code: error.code,
          keyId: error.keyId,
          signingAvailable: false,
        });
        return;
      }
      console.error('License activation error:', error);
      res.status(500).json({ error: 'Activation failed due to internal error.' });
    }
  });

  // --------------------------------------------------------------------------
  // HEARTBEAT & ONLINE VALIDATION (/validate + /heartbeat alias)
  // --------------------------------------------------------------------------

  const validateInstallSchema = z.object({
    licenseKey: z.string().trim().min(6).max(120),
    installationUuid: z.string().uuid(),
    domain: z.string().trim().min(3).max(255),
    productSlug: z.string().trim().min(2).max(80).optional(),
    appVersion: z.string().trim().min(1).max(40).optional(),
    token: z.string().trim().min(20).max(8000).optional(),
    refreshToken: z.boolean().default(false),
  });

  async function handleHeartbeatValidation(req: Request, res: Response) {
    const parsed = validateInstallSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid validation payload.', issues: parsed.error.issues });
      return;
    }

    const { licenseKey, installationUuid, productSlug, appVersion, token, refreshToken } =
      parsed.data;
    const domain = normalizeDomain(parsed.data.domain);

    try {
      await withTenantDb({ mode: 'licensing_runtime' }, async (db) => {
      const lic = await findLicenseByKeyOrHash(licenseKey);
      if (!lic) {
        res.status(404).json({ error: 'License key not found.' });
        return;
      }

      const [product] = await db
        .select()
        .from(softwareProducts)
        .where(eq(softwareProducts.id, lic.productId))
        .limit(1);

      if (productSlug && product && product.slug.toLowerCase() !== productSlug.toLowerCase()) {
        await db.insert(licenseValidationLogs).values({
          licenseId: lic.id,
          installationUuid,
          eventType: 'validate',
          outcome: 'denied',
          ipAddress: req.ip,
          details: {
            reason: 'Product mismatch.',
            expectedProduct: product.slug,
            providedProduct: productSlug,
          },
        });
        res.status(403).json({
          valid: false,
          accessMode: 'denied',
          error: `Product mismatch: license belongs to "${product.slug}", not "${productSlug}".`,
          dataRetentionProtected: true,
        });
        return;
      }

      const [install] = await db
        .select()
        .from(licenseInstallations)
        .where(
          and(
            eq(licenseInstallations.licenseId, lic.id),
            eq(licenseInstallations.installationUuid, installationUuid)
          )
        )
        .limit(1);

      if (!install) {
        await db.insert(licenseValidationLogs).values({
          licenseId: lic.id,
          installationUuid,
          eventType: 'validate',
          outcome: 'denied',
          ipAddress: req.ip,
          details: { reason: 'Installation UUID is not registered for this license.', domain },
        });
        res.status(404).json({ error: 'Installation UUID is not registered for this license.' });
        return;
      }

      if (install.status === 'revoked') {
        await db.insert(licenseValidationLogs).values({
          licenseId: lic.id,
          installationUuid,
          eventType: 'validate',
          outcome: 'denied',
          ipAddress: req.ip,
          details: { reason: 'Installation has been revoked.', domain },
        });
        res.status(403).json({
          valid: false,
          accessMode: 'denied',
          error: 'This installation has been revoked by the Central Licensing Authority.',
          dataRetentionProtected: true,
        });
        return;
      }

      if (install.domain.toLowerCase() !== domain) {
        await db.insert(licenseValidationLogs).values({
          licenseId: lic.id,
          installationUuid,
          eventType: 'validate',
          outcome: 'denied',
          ipAddress: req.ip,
          details: {
            reason: 'Domain mismatch without approved transfer.',
            registeredDomain: install.domain,
            requestedDomain: domain,
          },
        });
        res.status(403).json({
          valid: false,
          accessMode: 'denied',
          error: `Domain mismatch ("${domain}" != "${install.domain}"). Domain changes require SAMGROVE Owner/Admin approval.`,
          dataRetentionProtected: true,
        });
        return;
      }

      // Optional presented JWS verification if installation submits its cached offline token
      if (token) {
        try {
          const verified = await verifyEntitlementJws(token);
          if (verified.payload.installationUuid !== installationUuid) {
            throw new Error('Presented token installationUuid does not match.');
          }
          if (String(verified.payload.domain ?? '').toLowerCase() !== domain) {
            throw new Error('Presented token domain does not match.');
          }
          if (
            product &&
            String(verified.payload.productSlug ?? '').toLowerCase() !== product.slug.toLowerCase()
          ) {
            throw new Error('Presented token product does not match.');
          }
        } catch (tokErr) {
          const msg = tokErr instanceof Error ? tokErr.message : 'Invalid JWS token.';
          await db.insert(licenseValidationLogs).values({
            licenseId: lic.id,
            installationUuid,
            eventType: 'validate',
            outcome: 'denied',
            ipAddress: req.ip,
            details: { reason: `Token check failed: ${msg}`, domain },
          });
          res.status(403).json({
            valid: false,
            accessMode: 'denied',
            error: msg,
            dataRetentionProtected: true,
          });
          return;
        }
      }

      const now = new Date();
      const evaluation = evaluateLicenseEntitlement(toLicenseRuleInput(lic), now, now);

      if (!evaluation.valid) {
        await db.insert(licenseValidationLogs).values({
          licenseId: lic.id,
          installationUuid,
          eventType: 'validate',
          outcome:
            evaluation.accessMode === 'restricted_grace_expired' ? 'grace_restricted' : 'denied',
          ipAddress: req.ip,
          details: { reason: evaluation.reason, domain },
        });
        res.status(403).json({
          ...evaluation,
          restrictedReadOnly: evaluation.accessMode === 'restricted_grace_expired',
          dataRetentionProtected: true,
        });
        return;
      }

      let refreshedToken: {
        token: string;
        tokenId: string;
        keyId: string;
        expiresAtIso: string;
      } | null = null;
      let signingWarning: string | null = null;

      if (refreshToken) {
        try {
          refreshedToken = await signEntitlementJws({
            sub: lic.licenseKeyMasked ?? lic.licenseKey,
            jti: crypto.randomUUID(),
            productSlug: product?.slug ?? 'samgrove',
            productName: product?.name ?? 'SAMGROVE Software',
            companyName: lic.companyName,
            licenseType: lic.licenseType,
            installationUuid: install.installationUuid,
            installationType: install.installationType as InstallationType,
            domain: install.domain,
            branchCode: install.branchCode,
            limits: {
              cloudInstallLimit: lic.cloudInstallLimit,
              selfHostedInstallLimit: lic.selfHostedInstallLimit,
              cloudDomainLimit: lic.cloudDomainLimit,
              selfHostedDomainLimit: lic.selfHostedDomainLimit,
              branchLimit: lic.branchLimit,
              offlineGraceDays: clampOfflineGraceDays(lic.offlineGraceDays),
            },
            entitlements: {
              softwareUsage: true,
              modules: lic.entitledModules,
              addons: lic.entitledAddons,
              expiresAt: lic.expiresAt ? lic.expiresAt.toISOString() : null,
              updatesUntil: lic.updatesUntil ? lic.updatesUntil.toISOString() : null,
              supportUntil: lic.supportUntil ? lic.supportUntil.toISOString() : null,
            },
            notice:
              'Lifetime license grants lifetime software usage only; updates and support remain separate entitlements.',
          });
        } catch (signErr) {
          if (signErr instanceof SigningKeyUnavailableError) {
            signingWarning = signErr.message;
          } else {
            throw signErr;
          }
        }
      }

      await db
        .update(licenseInstallations)
        .set({
          lastValidatedAt: now,
          ...(appVersion ? { appVersion } : {}),
          ...(refreshedToken ? { lastTokenId: refreshedToken.tokenId } : {}),
        })
        .where(eq(licenseInstallations.id, install.id));

      const entitlementRows = await db
        .select()
        .from(licenseEntitlements)
        .where(eq(licenseEntitlements.licenseId, lic.id));

      await db.insert(licenseValidationLogs).values({
        licenseId: lic.id,
        installationUuid,
        eventType: refreshedToken ? 'refresh' : 'validate',
        outcome: 'allowed',
        ipAddress: req.ip,
        details: { domain, tokenRefreshed: Boolean(refreshedToken), appVersion },
      });

      res.json({
        ...evaluation,
        installationUuid: install.installationUuid,
        domain: install.domain,
        branchCode: install.branchCode,
        appVersion: appVersion ?? install.appVersion,
        entitlementScope: {
          modules: lic.entitledModules,
          addons: lic.entitledAddons,
          items: entitlementRows,
        },
        tokenRefreshed: Boolean(refreshedToken),
        token: refreshedToken?.token ?? null,
        keyId: refreshedToken?.keyId ?? null,
        expiresAtIso: refreshedToken?.expiresAtIso ?? null,
        ...(signingWarning
          ? { signingAvailable: false, signingCode: 'SIGNING_KEY_UNAVAILABLE', signingWarning }
          : {}),
      });
      });
    } catch (error) {
      console.error('Online validation error:', error);
      res.status(500).json({ error: 'Unable to validate license online.' });
    }
  }

  apiRouter.post('/licensing/validate', publicLimiter, handleHeartbeatValidation);
  apiRouter.post('/licensing/heartbeat', publicLimiter, handleHeartbeatValidation);

  apiRouter.post('/licensing/verify-token', publicLimiter, async (req: Request, res: Response) => {
    const parsed = z.object({ token: z.string().trim().min(20).max(8000) }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Valid JWS compact token is required.' });
      return;
    }

    try {
      const verified = await verifyEntitlementJws(parsed.data.token);
      const licenseKey = String(verified.payload.sub ?? '');
      const installationUuid = String(verified.payload.installationUuid ?? '');

      const lic = licenseKey
        ? await withTenantDb({ mode: 'licensing_runtime' }, () =>
            findLicenseForTokenInspection(licenseKey)
          )
        : null;

      res.json({
        valid: true,
        protectedHeader: verified.protectedHeader,
        payload: verified.payload,
        centralStatus: lic
          ? {
              found: true,
              status: lic.status,
              revokedOrSuspended: lic.status === 'revoked' || lic.status === 'suspended',
              installationUuid,
            }
          : { found: false },
      });
    } catch (error) {
      res.status(400).json({
        valid: false,
        error: error instanceof Error ? error.message : 'JWS verification failed.',
      });
    }
  });

  // --------------------------------------------------------------------------
  // RUNTIME ENTITLEMENTS & SOFTWARE UPDATES CHECKS
  // --------------------------------------------------------------------------

  apiRouter.post('/licensing/entitlements/check', publicLimiter, async (req: Request, res: Response) => {
    const parsed = z
      .object({
        licenseKey: z.string().trim().min(6).max(120),
        installationUuid: z.string().uuid().optional(),
        moduleKey: z.string().trim().min(2).max(80),
      })
      .safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid entitlement check payload.', issues: parsed.error.issues });
      return;
    }

    try {
      await withTenantDb({ mode: 'licensing_runtime' }, async (db) => {
      const lic = await findLicenseByKeyOrHash(parsed.data.licenseKey);
      if (!lic) {
        res.status(404).json({ entitled: false, error: 'License key not found.' });
        return;
      }
      if (parsed.data.installationUuid) {
        const [install] = await db
          .select()
          .from(licenseInstallations)
          .where(
            and(
              eq(licenseInstallations.licenseId, lic.id),
              eq(licenseInstallations.installationUuid, parsed.data.installationUuid)
            )
          )
          .limit(1);
        if (!install || install.status === 'revoked') {
          res.status(403).json({
            entitled: false,
            code: 'INSTALLATION_REVOKED_OR_UNREGISTERED',
            reason: 'Installation is not active under this license.',
          });
          return;
        }
      }

      const check = await checkModuleEntitlementForLicense(lic.id, parsed.data.moduleKey);
      if (!check.allowed) {
        res.status(403).json({
          entitled: false,
          code: 'MODULE_NOT_ENTITLED',
          moduleKey: parsed.data.moduleKey,
          reason: check.reason,
        });
        return;
      }

      res.json({
        entitled: true,
        moduleKey: parsed.data.moduleKey,
        itemKind: check.itemKind,
        updatesActive: check.updatesActive,
        supportActive: check.supportActive,
        reason: check.reason,
      });
      });
    } catch (error) {
      console.error('Entitlement check failed:', error);
      res.status(500).json({ error: 'Unable to check module entitlement.' });
    }
  });

  apiRouter.post('/licensing/updates/check', publicLimiter, async (req: Request, res: Response) => {
    const parsed = z
      .object({
        licenseKey: z.string().trim().min(6).max(120),
        installationUuid: z.string().uuid(),
        currentVersion: z.string().trim().min(1).max(40),
        targetVersion: z.string().trim().min(1).max(40).optional(),
        itemKey: z.string().trim().min(2).max(80).optional(),
        candidateChecksum: z.string().trim().min(16).max(128).optional(),
      })
      .safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid update check payload.', issues: parsed.error.issues });
      return;
    }

    try {
      await withTenantDb({ mode: 'licensing_runtime' }, async (db) => {
      const lic = await findLicenseByKeyOrHash(parsed.data.licenseKey);
      if (!lic) {
        res.status(404).json({ error: 'License key not found.' });
        return;
      }

      const [install] = await db
        .select()
        .from(licenseInstallations)
        .where(
          and(
            eq(licenseInstallations.licenseId, lic.id),
            eq(licenseInstallations.installationUuid, parsed.data.installationUuid)
          )
        )
        .limit(1);
      if (!install) {
        res.status(404).json({ error: 'Installation UUID is not registered for this license.' });
        return;
      }

      const releases = await db
        .select()
        .from(softwareReleases)
        .where(eq(softwareReleases.productId, lic.productId))
        .orderBy(desc(softwareReleases.createdAt));

      const targetRelease = parsed.data.targetVersion
        ? releases.find((r) => r.version === parsed.data.targetVersion)
        : releases.find((r) => r.approvalStatus === 'approved') ?? releases[0];

      if (!targetRelease) {
        res.status(404).json({ error: 'No matching software release found for this product.' });
        return;
      }

      let itemUpdatesUntil: Date | null | undefined = lic.updatesUntil;
      if (parsed.data.itemKey) {
        const [entItem] = await db
          .select()
          .from(licenseEntitlements)
          .where(
            and(
              eq(licenseEntitlements.licenseId, lic.id),
              eq(licenseEntitlements.itemKey, parsed.data.itemKey)
            )
          )
          .limit(1);
        if (!entItem) {
          res.status(403).json({
            updateAllowed: false,
            outcome: 'denied_not_entitled',
            reason: `Entitlement item "${parsed.data.itemKey}" is not purchased on this license.`,
          });
          return;
        }
        itemUpdatesUntil = entItem.updatesUntil;
      }

      const decision = evaluateReleaseEligibility(
        toLicenseRuleInput(lic),
        {
          version: targetRelease.version,
          approvalStatus: targetRelease.approvalStatus as 'pending' | 'approved' | 'yanked',
          checksumSha256: targetRelease.checksumSha256,
          minCompatibleVersion: targetRelease.minCompatibleVersion,
        },
        parsed.data.currentVersion,
        {
          itemUpdatesUntil,
          candidateChecksum: parsed.data.candidateChecksum,
        }
      );

      await db.insert(installationUpdateLogs).values({
        licenseId: lic.id,
        installationId: install.id,
        releaseId: targetRelease.id,
        fromVersion: parsed.data.currentVersion,
        toVersion: targetRelease.version,
        checksumVerified:
          Boolean(parsed.data.candidateChecksum) && decision.outcome !== 'denied_checksum_mismatch',
        outcome: decision.outcome,
        details: {
          reason: decision.reason,
          itemKey: parsed.data.itemKey ?? 'base-product',
          updatesUntil: itemUpdatesUntil ? itemUpdatesUntil.toISOString() : null,
        },
      });

      if (!decision.allowed) {
        res.status(403).json({
          updateAllowed: false,
          outcome: decision.outcome,
          reason: decision.reason,
          releaseVersion: targetRelease.version,
          approvalStatus: targetRelease.approvalStatus,
          softwareUsageActive: lic.status === 'active',
          dataRetentionProtected: true,
        });
        return;
      }

      res.json({
        updateAllowed: true,
        outcome: decision.outcome,
        reason: decision.reason,
        release: {
          id: targetRelease.id,
          version: targetRelease.version,
          channel: targetRelease.channel,
          checksumSha256: targetRelease.checksumSha256,
          minCompatibleVersion: targetRelease.minCompatibleVersion,
          releaseNotes: targetRelease.releaseNotes,
        },
      });
      });
    } catch (error) {
      console.error('Update check failed:', error);
      res.status(500).json({ error: 'Unable to check software update eligibility.' });
    }
  });

  apiRouter.post('/licensing/updates/report', publicLimiter, async (req: Request, res: Response) => {
    const parsed = z
      .object({
        licenseKey: z.string().trim().min(6).max(120),
        installationUuid: z.string().uuid(),
        toVersion: z.string().trim().min(1).max(40),
        checksumSha256: z.string().trim().min(16).max(128),
      })
      .safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid update report payload.', issues: parsed.error.issues });
      return;
    }

    try {
      await withTenantDb({ mode: 'licensing_runtime' }, async (db) => {
      const lic = await findLicenseByKeyOrHash(parsed.data.licenseKey);
      if (!lic) {
        res.status(404).json({ error: 'License key not found.' });
        return;
      }
      const [install] = await db
        .select()
        .from(licenseInstallations)
        .where(
          and(
            eq(licenseInstallations.licenseId, lic.id),
            eq(licenseInstallations.installationUuid, parsed.data.installationUuid)
          )
        )
        .limit(1);
      if (!install) {
        res.status(404).json({ error: 'Installation UUID not found.' });
        return;
      }

      const [release] = await db
        .select()
        .from(softwareReleases)
        .where(
          and(
            eq(softwareReleases.productId, lic.productId),
            eq(softwareReleases.version, parsed.data.toVersion)
          )
        )
        .limit(1);

      const checksumVerified = Boolean(
        release &&
          release.approvalStatus === 'approved' &&
          release.checksumSha256.toLowerCase() === parsed.data.checksumSha256.toLowerCase()
      );

      if (!checksumVerified) {
        await db.insert(installationUpdateLogs).values({
          licenseId: lic.id,
          installationId: install.id,
          releaseId: release?.id ?? null,
          fromVersion: install.appVersion,
          toVersion: parsed.data.toVersion,
          checksumVerified: false,
          outcome: 'denied_checksum_mismatch',
          details: { reason: 'Reported checksum does not match approved release.' },
        });
        res.status(400).json({ error: 'Checksum or release approval verification failed.' });
        return;
      }

      const previousVersion = install.appVersion;
      await db
        .update(licenseInstallations)
        .set({ appVersion: parsed.data.toVersion, lastValidatedAt: new Date() })
        .where(eq(licenseInstallations.id, install.id));

      const [logRow] = await db
        .insert(installationUpdateLogs)
        .values({
          licenseId: lic.id,
          installationId: install.id,
          releaseId: release.id,
          fromVersion: previousVersion,
          toVersion: parsed.data.toVersion,
          checksumVerified: true,
          outcome: 'installed',
          details: { checksumSha256: release.checksumSha256 },
        })
        .returning();

      await recordLicenseHistory({
        licenseId: lic.id,
        eventType: 'installation_updated',
        actorEmail: lic.companyEmail,
        previousState: { installationUuid: install.installationUuid, appVersion: previousVersion },
        newState: { installationUuid: install.installationUuid, appVersion: parsed.data.toVersion },
        reason: `Installation upgraded from ${previousVersion} to ${parsed.data.toVersion}.`,
      });

      res.json({ recorded: true, log: logRow });
      });
    } catch (error) {
      console.error('Update report failed:', error);
      res.status(500).json({ error: 'Unable to record update completion.' });
    }
  });

  // --------------------------------------------------------------------------
  // DOMAIN VERIFICATION (DNS TXT) & TRANSFER REQUESTS
  // --------------------------------------------------------------------------

  apiRouter.post('/licensing/domains/register', publicLimiter, async (req: Request, res: Response) => {
    const parsed = z
      .object({
        licenseKey: z.string().trim().min(6).max(120),
        domain: z.string().trim().min(3).max(255),
        deploymentType: z.enum(['cloud', 'self_hosted']).default('self_hosted'),
        installationUuid: z.string().uuid().optional(),
      })
      .safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid domain registration payload.', issues: parsed.error.issues });
      return;
    }

    const domain = normalizeDomain(parsed.data.domain);
    try {
      await withTenantDb({ mode: 'licensing_runtime' }, async (db) => {
      const lic = await findLicenseByKeyOrHash(parsed.data.licenseKey);
      if (!lic) {
        res.status(404).json({ error: 'License key not found.' });
        return;
      }

      const existingDomains = await db
        .select()
        .from(licenseDomains)
        .where(eq(licenseDomains.licenseId, lic.id));

      const activeTypeCount = existingDomains.filter(
        (d) =>
          d.deploymentType === parsed.data.deploymentType &&
          d.approvalStatus !== 'rejected' &&
          d.approvalStatus !== 'removed'
      ).length;
      const limit =
        parsed.data.deploymentType === 'cloud' ? lic.cloudDomainLimit : lic.selfHostedDomainLimit;

      const duplicate = existingDomains.find((d) => d.domain.toLowerCase() === domain);
      if (duplicate && duplicate.approvalStatus !== 'removed' && duplicate.approvalStatus !== 'rejected') {
        res.status(409).json({ error: `Domain "${domain}" is already registered on this license.` });
        return;
      }

      if (activeTypeCount >= limit) {
        res.status(403).json({
          error: `${parsed.data.deploymentType} domain limit (${limit}) reached for this license.`,
        });
        return;
      }

      let installationId: number | null = null;
      if (parsed.data.installationUuid) {
        const [inst] = await db
          .select()
          .from(licenseInstallations)
          .where(
            and(
              eq(licenseInstallations.licenseId, lic.id),
              eq(licenseInstallations.installationUuid, parsed.data.installationUuid)
            )
          )
          .limit(1);
        if (!inst) {
          res.status(404).json({ error: 'Installation UUID not found under this license.' });
          return;
        }
        installationId = inst.id;
      }

      const token = generateDnsVerificationToken();
      const txtRecordName = `_samgrove-verify.${domain}`;

      const [created] = duplicate
        ? await db
            .update(licenseDomains)
            .set({
              installationId,
              deploymentType: parsed.data.deploymentType,
              txtRecordName,
              verificationToken: token,
              verificationStatus: 'pending',
              approvalStatus: 'pending',
              removedAt: null,
            })
            .where(eq(licenseDomains.id, duplicate.id))
            .returning()
        : await db
            .insert(licenseDomains)
            .values({
              licenseId: lic.id,
              installationId,
              domain,
              deploymentType: parsed.data.deploymentType,
              txtRecordName,
              verificationToken: token,
              verificationStatus: 'pending',
              approvalStatus: 'pending',
            })
            .returning();

      await recordLicenseHistory({
        licenseId: lic.id,
        eventType: 'domain_registered',
        actorEmail: lic.companyEmail,
        newState: { domain, deploymentType: parsed.data.deploymentType, txtRecordName },
        reason: 'Domain registered; awaiting DNS TXT ownership check and SAMGROVE approval.',
      });

      res.status(201).json({
        domain: created,
        dnsInstructions: {
          recordType: 'TXT',
          host: txtRecordName,
          value: token,
        },
      });
      });
    } catch (error) {
      console.error('Domain register error:', error);
      res.status(500).json({ error: 'Unable to register domain.' });
    }
  });

  async function verifyDomainDnsCheck(
    domainId: number,
    options: { requireMatchingLicenseKey?: string; actor?: AuthRequest['actor'] }
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    const txContext = options.actor
      ? {
          mode: 'licensing_authority' as const,
          userUid: options.actor.uid,
          isPlatformOwner: options.actor.isPlatformOwner,
          isLicensingOfficer: true,
        }
      : { mode: 'licensing_runtime' as const };

    const domainRow = await withTenantDb(txContext, async (db) => {
      const [row] = await db
        .select()
        .from(licenseDomains)
        .where(eq(licenseDomains.id, domainId))
        .limit(1);
      if (!row) {
        return { error: { status: 404, body: { error: 'Domain record not found.' } } };
      }

      if (options.requireMatchingLicenseKey) {
        const lic = await findLicenseByKeyOrHash(options.requireMatchingLicenseKey);
        if (!lic || lic.id !== row.licenseId) {
          return {
            error: {
              status: 403,
              body: { error: 'License key does not own this domain record.' },
            },
          };
        }
      }

      return { row };
    });

    if ('error' in domainRow && domainRow.error) {
      return domainRow.error;
    }

    const row = domainRow.row!;
    let verified = false;
    let lookupNote = '';
    const hostsToCheck = [row.txtRecordName, row.domain];

    for (const host of hostsToCheck) {
      try {
        const records = await resolveTxtFn(host);
        const flat = records.flat();
        if (flat.some((entry) => entry.includes(row.verificationToken))) {
          verified = true;
          lookupNote = `DNS TXT ownership token verified on ${host}.`;
          break;
        }
        lookupNote = `DNS TXT records found on ${host}, but token "${row.verificationToken}" was missing.`;
      } catch (err) {
        lookupNote =
          err instanceof Error
            ? `DNS TXT lookup failed on ${host}: ${err.message}`
            : `DNS TXT lookup failed on ${host}.`;
      }
    }

    const updated = await withTenantDb(txContext, async (db) => {
      const now = new Date();
      const [saved] = await db
        .update(licenseDomains)
        .set({
          verificationStatus: verified ? 'verified' : 'failed',
          lastCheckedAt: now,
          ...(verified ? { verifiedAt: now } : {}),
        })
        .where(eq(licenseDomains.id, row.id))
        .returning();

      if (verified && row.installationId && row.approvalStatus === 'approved') {
        await db
          .update(licenseInstallations)
          .set({ domainVerified: true })
          .where(eq(licenseInstallations.id, row.installationId));
      }

      await recordLicenseHistory({
        licenseId: row.licenseId,
        eventType: verified ? 'domain_dns_verified' : 'domain_dns_failed',
        actorUid: options.actor?.uid ?? null,
        actorEmail: options.actor?.email ?? null,
        newState: { domain: row.domain, verified, lookupNote },
        reason: lookupNote,
      });

      return saved;
    });

    return { status: 200, body: { domain: updated, verified, lookupNote } };
  }

  apiRouter.post('/licensing/domains/:id/verify-dns', publicLimiter, async (req: Request, res: Response) => {
    const id = Number(req.params.id);
    const parsed = z.object({ licenseKey: z.string().trim().min(6).max(120) }).safeParse(req.body);
    if (!Number.isInteger(id) || !parsed.success) {
      res.status(400).json({ error: 'Valid domain ID and owning licenseKey are required.' });
      return;
    }

    try {
      const result = await verifyDomainDnsCheck(id, {
        requireMatchingLicenseKey: parsed.data.licenseKey,
      });
      res.status(result.status).json(result.body);
    } catch (error) {
      console.error('DNS verification error:', error);
      res.status(500).json({ error: 'Unable to perform DNS verification check.' });
    }
  });

  const clientTransferSchema = z.object({
    licenseKey: z.string().trim().min(6).max(120),
    installationUuid: z.string().uuid().optional(),
    requestType: z.enum(['domain_change', 'ownership_transfer', 'installation_transfer']),
    requestedByEmail: z.string().trim().email(),
    requestedValue: z.string().trim().min(3).max(255),
    reason: z.string().trim().min(5).max(500),
  });

  apiRouter.post('/licensing/transfer-requests', publicLimiter, async (req: Request, res: Response) => {
    const parsed = clientTransferSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid transfer request payload.', issues: parsed.error.issues });
      return;
    }

    try {
      await withTenantDb({ mode: 'licensing_runtime' }, async (db) => {
      const lic = await findLicenseByKeyOrHash(parsed.data.licenseKey);
      if (!lic) {
        res.status(404).json({ error: 'License key not found.' });
        return;
      }

      let installRecord: typeof licenseInstallations.$inferSelect | undefined;
      if (parsed.data.installationUuid) {
        const [found] = await db
          .select()
          .from(licenseInstallations)
          .where(
            and(
              eq(licenseInstallations.licenseId, lic.id),
              eq(licenseInstallations.installationUuid, parsed.data.installationUuid)
            )
          )
          .limit(1);
        if (!found) {
          res.status(404).json({ error: 'Installation UUID not found under this license.' });
          return;
        }
        installRecord = found;
      }

      const currentValue =
        parsed.data.requestType === 'domain_change'
          ? installRecord?.domain ?? 'unassigned'
          : parsed.data.requestType === 'ownership_transfer'
            ? lic.companyEmail
            : installRecord?.installationUuid ?? 'license-level';

      const requestedValue =
        parsed.data.requestType === 'domain_change'
          ? normalizeDomain(parsed.data.requestedValue)
          : parsed.data.requestedValue.trim();

      const [created] = await db
        .insert(licenseTransferRequests)
        .values({
          licenseId: lic.id,
          installationId: installRecord?.id ?? null,
          requestType: parsed.data.requestType,
          requestedByEmail: parsed.data.requestedByEmail,
          currentValue,
          requestedValue,
          reason: parsed.data.reason,
          status: 'pending',
        })
        .returning();

      await db.insert(licenseValidationLogs).values({
        licenseId: lic.id,
        installationUuid: parsed.data.installationUuid ?? 'license-level',
        eventType: 'transfer_requested',
        outcome: 'allowed',
        ipAddress: req.ip,
        details: {
          transferRequestId: created.id,
          requestType: created.requestType,
          currentValue,
          requestedValue,
        },
      });

      await recordLicenseHistory({
        licenseId: lic.id,
        eventType: 'transfer_requested',
        actorEmail: parsed.data.requestedByEmail,
        newState: {
          requestType: created.requestType,
          currentValue,
          requestedValue,
        },
        reason: parsed.data.reason,
      });

      res.status(201).json({
        id: created.id,
        status: created.status,
        message: 'Transfer request submitted and queued for SAMGROVE Owner/Admin approval.',
      });
      });
    } catch (error) {
      console.error('Transfer request error:', error);
      res.status(500).json({ error: 'Unable to submit transfer request.' });
    }
  });

  // --------------------------------------------------------------------------
  // CENTRAL LICENSING AUTHORITY ADMIN CONSOLE (/api/licensing/admin/*)
  // Accessible to platform_owner OR licensing_officer RBAC roles
  // --------------------------------------------------------------------------

  apiRouter.get(
    '/licensing/admin/overview',
    auth,
    requireLicensingAdmin('licensing:read'),
    async (req: AuthRequest, res: Response) => {
      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        const now = new Date();
        const products = await db.select().from(softwareProducts).orderBy(softwareProducts.sortOrder);
        const plans = await db.select().from(licensePlans);
        const companies = await db.select().from(licensedCompanies).orderBy(licensedCompanies.name);
        const rawLicenses = await db
          .select()
          .from(companyLicenses)
          .orderBy(desc(companyLicenses.issuedAt));
        const licenses = rawLicenses.map(sanitizeLicenseRecord);
        const licenseMap = new Map(licenses.map((l) => [l.id, l]));

        const branches = await db.select().from(companyBranches).orderBy(companyBranches.branchCode);
        const rawInstalls = await db
          .select()
          .from(licenseInstallations)
          .orderBy(desc(licenseInstallations.createdAt));

        const installations = rawInstalls.map((inst) => {
          const lic = licenseMap.get(inst.licenseId);
          const health = lic
            ? computeValidationHealth(
                {
                  status: lic.status as LicenseStatus,
                  licenseType: lic.licenseType as LicenseType,
                  expiresAt: lic.expiresAt,
                  offlineGraceDays: lic.offlineGraceDays,
                },
                inst.status as 'active' | 'pending_transfer' | 'revoked',
                inst.lastValidatedAt,
                now
              )
            : null;
          return { ...inst, validationHealth: health };
        });

        const domains = await db.select().from(licenseDomains).orderBy(desc(licenseDomains.createdAt));
        const moduleCatalog = await db.select().from(productModulesCatalog);
        const entitlements = await db.select().from(licenseEntitlements);
        const transfers = await db
          .select()
          .from(licenseTransferRequests)
          .orderBy(desc(licenseTransferRequests.createdAt));
        const releases = await db
          .select()
          .from(softwareReleases)
          .orderBy(desc(softwareReleases.createdAt));
        const updateLogs = await db
          .select()
          .from(installationUpdateLogs)
          .orderBy(desc(installationUpdateLogs.createdAt))
          .limit(50);
        const historyEvents = await db
          .select()
          .from(licenseHistoryEvents)
          .orderBy(desc(licenseHistoryEvents.createdAt))
          .limit(100);
        const logs = await db
          .select()
          .from(licenseValidationLogs)
          .orderBy(desc(licenseValidationLogs.createdAt))
          .limit(60);

        const summaryReport = {
          totalLicenses: licenses.length,
          activeLicenses: licenses.filter((l) => l.status === 'active').length,
          suspendedLicenses: licenses.filter((l) => l.status === 'suspended').length,
          revokedLicenses: licenses.filter((l) => l.status === 'revoked').length,
          totalCompanies: companies.length,
          totalBranches: branches.length,
          totalInstallations: installations.length,
          cloudInstallations: installations.filter((i) => i.installationType === 'cloud').length,
          selfHostedInstallations: installations.filter((i) => i.installationType === 'self_hosted').length,
          offlineWarningInstalls: installations.filter(
            (i) => i.validationHealth?.health === 'grace_warning'
          ).length,
          offlineExpiredInstalls: installations.filter(
            (i) => i.validationHealth?.health === 'grace_expired'
          ).length,
          pendingTransfers: transfers.filter((t) => t.status === 'pending').length,
          pendingDomainApprovals: domains.filter((d) => d.approvalStatus === 'pending').length,
          pendingReleases: releases.filter((r) => r.approvalStatus === 'pending').length,
        };

        res.json({
          products,
          plans,
          companies,
          licenses,
          branches,
          installations,
          domains,
          moduleCatalog,
          entitlements,
          transfers,
          releases,
          updateLogs,
          historyEvents,
          logs,
          summaryReport,
        });
          }
        );
      } catch (error) {
        console.error('Licensing overview failed:', error);
        res.status(500).json({ error: 'Unable to load licensing authority overview.' });
      }
    }
  );

  // Company Registry
  apiRouter.get(
    '/licensing/admin/companies',
    auth,
    requireLicensingAdmin('licensing:read'),
    async (req: AuthRequest, res: Response) => {
      try {
        const companies = await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => db.select().from(licensedCompanies).orderBy(licensedCompanies.name)
        );
        res.json({ companies });
      } catch (error) {
        console.error('Load licensed companies failed:', error);
        res.status(500).json({ error: 'Unable to load licensed companies.' });
      }
    }
  );

  apiRouter.post(
    '/licensing/admin/companies',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const parsed = z
        .object({
          companyCode: z
            .string()
            .trim()
            .min(2)
            .max(40)
            .regex(/^[A-Za-z0-9_-]+$/),
          name: z.string().trim().min(2).max(160),
          legalName: z.string().trim().max(200).optional(),
          primaryEmail: z.string().trim().email(),
          phone: z.string().trim().max(40).optional(),
          countryCode: z.string().trim().min(2).max(4).default('BD'),
          billingCurrency: z.enum(['BDT', 'USD']).default('BDT'),
          linkedTenantId: z.string().uuid().nullable().optional(),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid company registration payload.', issues: parsed.error.issues });
        return;
      }

      try {
        const created = await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
            const [row] = await db
              .insert(licensedCompanies)
              .values({
                ...parsed.data,
                companyCode: parsed.data.companyCode.toUpperCase(),
                linkedTenantId: parsed.data.linkedTenantId ?? null,
              })
              .returning();

            await recordLicensingAudit({
              actorUid: req.actor?.uid,
              actorEmail: req.actor?.email,
              action: 'licensing.company.registered',
              resourceType: 'licensed_company',
              resourceId: row.id,
              metadata: { companyCode: row.companyCode, name: row.name },
            });
            return row;
          }
        );
        res.status(201).json(created);
      } catch (error) {
        console.error('Create licensed company error:', error);
        res.status(400).json({ error: 'Unable to register company (code may already exist).' });
      }
    }
  );

  // Configurable Product Catalog Creation
  apiRouter.post(
    '/licensing/admin/products',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const parsed = z
        .object({
          slug: z
            .string()
            .trim()
            .min(2)
            .max(60)
            .regex(/^[a-z0-9-]+$/),
          name: z.string().trim().min(2).max(120),
          tagline: z.string().trim().min(2).max(160),
          taglineBn: z.string().trim().min(2).max(160).default('সফটওয়্যার সলিউশন'),
          category: z.string().trim().min(2).max(80),
          description: z.string().trim().min(10).max(1200),
          descriptionBn: z.string().trim().min(2).max(1200).default('স্যামগ্রোভ সফটওয়্যার প্রোডাক্ট।'),
          basePricingBdt: z.number().int().min(0).default(15000),
          basePricingUsd: z.number().int().min(0).default(149),
          modules: z.array(z.string().trim()).default(['company_org']),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid product payload.', issues: parsed.error.issues });
        return;
      }

      try {
        const product = await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        const [product] = await db
          .insert(softwareProducts)
          .values({
            ...parsed.data,
            status: 'active',
            supportedDeploymentTypes: ['cloud', 'self_hosted'],
            features: ['Configurable SAMGROVE software suite'],
            sortOrder: 99,
          })
          .returning();

        await db.insert(licensePlans).values([
          {
            productId: product.id,
            slug: `${product.slug}-trial`,
            name: `${product.name} 14-Day Trial`,
            licenseType: 'trial',
            cloudInstallLimit: 1,
            selfHostedInstallLimit: 0,
            cloudDomainLimit: 1,
            selfHostedDomainLimit: 0,
            branchLimit: 1,
            offlineGraceDays: 7,
            updateEntitlementMonths: 1,
            supportEntitlementMonths: 1,
            priceBdt: 0,
            priceUsd: 0,
            includedModules: product.modules,
          },
          {
            productId: product.id,
            slug: `${product.slug}-annual`,
            name: `${product.name} Annual Hybrid`,
            licenseType: 'annual',
            cloudInstallLimit: 1,
            selfHostedInstallLimit: 1,
            cloudDomainLimit: 1,
            selfHostedDomainLimit: 1,
            branchLimit: 5,
            offlineGraceDays: 30,
            updateEntitlementMonths: 12,
            supportEntitlementMonths: 12,
            priceBdt: product.basePricingBdt * 10,
            priceUsd: product.basePricingUsd * 10,
            includedModules: product.modules,
          },
          {
            productId: product.id,
            slug: `${product.slug}-lifetime`,
            name: `${product.name} Lifetime Core`,
            licenseType: 'lifetime',
            cloudInstallLimit: 1,
            selfHostedInstallLimit: 2,
            cloudDomainLimit: 1,
            selfHostedDomainLimit: 2,
            branchLimit: 10,
            offlineGraceDays: 30,
            updateEntitlementMonths: 12,
            supportEntitlementMonths: 12,
            priceBdt: product.basePricingBdt * 28,
            priceUsd: product.basePricingUsd * 28,
            includedModules: product.modules,
          },
        ]);

        await db.insert(productModulesCatalog).values({
          productId: product.id,
          moduleKey: 'company_org',
          name: `${product.name} Core Workspace`,
          kind: 'core',
          description: 'Core organization & access foundation.',
          priceBdt: 0,
          priceUsd: 0,
          defaultUpdateMonths: 12,
        });

        await recordLicensingAudit({
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          action: 'licensing.product.created',
          resourceType: 'software_product',
          resourceId: String(product.id),
          metadata: { slug: product.slug, name: product.name },
        });
        return product;
          }
        );
        res.status(201).json(product);
      } catch (error) {
        console.error('Create product error:', error);
        res.status(400).json({ error: 'Unable to create product (slug may already exist).' });
      }
    }
  );

  // License Creation / Issuance (with Idempotency + Hashed Key Storage + One-Time Key Return)
  const issueLicenseSchema = z.object({
    companyId: z.string().uuid().optional(),
    companyName: z.string().trim().min(2).max(160),
    companyEmail: z.string().trim().email(),
    linkedTenantId: z.string().uuid().nullable().optional(),
    productId: z.number().int().positive(),
    planId: z.number().int().positive(),
    licenseType: z.enum(['trial', 'subscription', 'annual', 'lifetime', 'custom']).optional(),
    installationTypeSupport: z.enum(['cloud', 'self_hosted', 'hybrid']).default('hybrid'),
    cloudInstallLimit: z.number().int().min(0).max(100).default(1),
    selfHostedInstallLimit: z.number().int().min(0).max(100).default(1),
    cloudDomainLimit: z.number().int().min(0).max(100).default(1),
    selfHostedDomainLimit: z.number().int().min(0).max(100).default(1),
    branchLimit: z.number().int().min(1).max(500).default(3),
    offlineGraceDays: z.number().int().min(1).max(30).default(30),
    termDays: z.number().int().min(1).max(3650).optional(),
    updateMonths: z.number().int().min(0).max(120).optional(),
    supportMonths: z.number().int().min(0).max(120).optional(),
    initialBranchCode: z.string().trim().min(2).max(40).default('HQ'),
    initialBranchName: z.string().trim().min(2).max(120).default('Headquarters'),
    notes: z.string().max(500).optional(),
  });

  apiRouter.post(
    '/licensing/admin/licenses',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const parsed = issueLicenseSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid license issuance data.', issues: parsed.error.issues });
        return;
      }

      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        await executeIdempotent(req, res, 'licensing:create', async () => {
          const [product] = await db
            .select()
            .from(softwareProducts)
            .where(eq(softwareProducts.id, parsed.data.productId))
            .limit(1);
          const [plan] = await db
            .select()
            .from(licensePlans)
            .where(eq(licensePlans.id, parsed.data.planId))
            .limit(1);

          if (!product || !plan) {
            return { statusCode: 404, body: { error: 'Selected product or license plan not found.' } };
          }

          // Resolve or register licensed company independently of platform tenants
          let companyId = parsed.data.companyId ?? null;
          if (!companyId) {
            const generatedCode = `${parsed.data.companyName
              .toUpperCase()
              .replace(/[^A-Z0-9]/g, '')
              .slice(0, 8)}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
            const [companyRow] = await db
              .insert(licensedCompanies)
              .values({
                companyCode: generatedCode,
                name: parsed.data.companyName,
                primaryEmail: parsed.data.companyEmail,
                linkedTenantId: parsed.data.linkedTenantId ?? null,
                status: 'active',
              })
              .returning();
            companyId = companyRow.id;
          }

          const { plaintextKey, keyHash, keyMasked } = generateSecureLicenseKey(product.slug);
          const licenseType = parsed.data.licenseType ?? (plan.licenseType as LicenseType);
          const now = new Date();
          const defaultDays =
            licenseType === 'trial'
              ? 14
              : licenseType === 'subscription'
                ? 30
                : 365;
          const expiresAt =
            licenseType === 'lifetime'
              ? null
              : new Date(now.getTime() + (parsed.data.termDays ?? defaultDays) * 24 * 60 * 60 * 1000);

          const updMonths = parsed.data.updateMonths ?? plan.updateEntitlementMonths;
          const supMonths = parsed.data.supportMonths ?? plan.supportEntitlementMonths;
          const updatesUntil = updMonths > 0 ? extendEntitlementDate(null, updMonths, now) : null;
          const supportUntil = supMonths > 0 ? extendEntitlementDate(null, supMonths, now) : null;

          // Store masked key in license_key and SHA-256 hash in license_key_hash so plaintext secret is never persisted
          const [created] = await db
            .insert(companyLicenses)
            .values({
              licenseKey: keyMasked,
              licenseKeyHash: keyHash,
              licenseKeyMasked: keyMasked,
              companyId,
              companyName: parsed.data.companyName,
              companyEmail: parsed.data.companyEmail,
              linkedTenantId: parsed.data.linkedTenantId ?? null,
              productId: product.id,
              planId: plan.id,
              licenseType,
              status: 'active',
              installationTypeSupport: parsed.data.installationTypeSupport,
              cloudInstallLimit: parsed.data.cloudInstallLimit,
              selfHostedInstallLimit: parsed.data.selfHostedInstallLimit,
              cloudDomainLimit: parsed.data.cloudDomainLimit,
              selfHostedDomainLimit: parsed.data.selfHostedDomainLimit,
              branchLimit: parsed.data.branchLimit,
              offlineGraceDays: clampOfflineGraceDays(parsed.data.offlineGraceDays),
              expiresAt,
              updatesUntil,
              supportUntil,
              entitledModules: plan.includedModules,
              entitledAddons: [],
              notes: parsed.data.notes ?? null,
            })
            .returning();

          await db
            .insert(companyBranches)
            .values({
              licenseId: created.id,
              companyId,
              branchCode: parsed.data.initialBranchCode.toUpperCase(),
              branchName: parsed.data.initialBranchName,
              countryCode: 'BD',
              status: 'active',
            })
            .onConflictDoNothing();

          await db.insert(licenseEntitlements).values([
            {
              licenseId: created.id,
              itemKey: product.slug,
              itemName: product.name,
              itemKind: 'product',
              isCore: true,
              status: 'active',
              expiresAt,
              updatesUntil,
              supportUntil,
              grantedByUid: req.actor?.uid ?? null,
            },
            ...plan.includedModules.map((modKey) => ({
              licenseId: created.id,
              itemKey: modKey,
              itemName: modKey.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()),
              itemKind: 'module',
              isCore: modKey === 'company_org',
              status: 'active',
              expiresAt,
              updatesUntil,
              supportUntil,
              grantedByUid: req.actor?.uid ?? null,
            })),
          ]);

          await recordLicenseHistory({
            licenseId: created.id,
            eventType: 'created',
            actorUid: req.actor?.uid,
            actorEmail: req.actor?.email,
            newState: {
              licenseKeyMasked: keyMasked,
              companyName: created.companyName,
              productSlug: product.slug,
              licenseType,
              branchLimit: created.branchLimit,
            },
            reason: parsed.data.notes ?? 'License issued by SAMGROVE Central Licensing Authority.',
          });

          await recordLicensingAudit({
            actorUid: req.actor?.uid,
            actorEmail: req.actor?.email,
            action: 'license.issued',
            resourceType: 'company_license',
            resourceId: created.id,
            metadata: { licenseKeyMasked: keyMasked, product: product.slug, type: licenseType },
          });

          return {
            statusCode: 201,
            body: {
              ...sanitizeLicenseRecord(created),
              issuedPlaintextKey: plaintextKey,
              secretStorageNotice:
                'This plaintext license key is shown once. SAMGROVE stores only its SHA-256 hash and masked identifier.',
            },
          };
        });
          }
        );
      } catch (error) {
        console.error('Issue license failed:', error);
        res.status(500).json({ error: 'Unable to issue license.' });
      }
    }
  );

  // License Details + History
  apiRouter.get(
    '/licensing/admin/licenses/:id',
    auth,
    requireLicensingAdmin('licensing:read'),
    async (req: AuthRequest, res: Response) => {
      const id = String(req.params.id);
      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        const [lic] = await db.select().from(companyLicenses).where(eq(companyLicenses.id, id)).limit(1);
        if (!lic) {
          res.status(404).json({ error: 'License not found.' });
          return;
        }
        const [branches, installs, domains, entitlements, history, logs, transfers, updateLogs] =
          await Promise.all([
            db.select().from(companyBranches).where(eq(companyBranches.licenseId, id)),
            db.select().from(licenseInstallations).where(eq(licenseInstallations.licenseId, id)),
            db.select().from(licenseDomains).where(eq(licenseDomains.licenseId, id)),
            db.select().from(licenseEntitlements).where(eq(licenseEntitlements.licenseId, id)),
            db
              .select()
              .from(licenseHistoryEvents)
              .where(eq(licenseHistoryEvents.licenseId, id))
              .orderBy(desc(licenseHistoryEvents.createdAt)),
            db
              .select()
              .from(licenseValidationLogs)
              .where(eq(licenseValidationLogs.licenseId, id))
              .orderBy(desc(licenseValidationLogs.createdAt))
              .limit(50),
            db.select().from(licenseTransferRequests).where(eq(licenseTransferRequests.licenseId, id)),
            db.select().from(installationUpdateLogs).where(eq(installationUpdateLogs.licenseId, id)),
          ]);

        res.json({
          license: sanitizeLicenseRecord(lic),
          branches,
          installations: installs,
          domains,
          entitlements,
          history,
          logs,
          transfers,
          updateLogs,
        });
          }
        );
      } catch (error) {
        console.error('License detail error:', error);
        res.status(500).json({ error: 'Unable to fetch license details.' });
      }
    }
  );

  // License Renewal
  apiRouter.post(
    '/licensing/admin/licenses/:id/renew',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const id = String(req.params.id);
      const parsed = z
        .object({
          extendMonths: z.number().int().min(0).max(120).default(12),
          extendUpdateMonths: z.number().int().min(0).max(120).default(12),
          extendSupportMonths: z.number().int().min(0).max(120).default(12),
          reason: z.string().trim().min(3).max(400).default('Scheduled license / coverage renewal'),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid renewal payload.', issues: parsed.error.issues });
        return;
      }

      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        await executeIdempotent(req, res, `licensing:renew:${id}`, async () => {
          const [existing] = await db
            .select()
            .from(companyLicenses)
            .where(eq(companyLicenses.id, id))
            .limit(1);
          if (!existing) {
            return { statusCode: 404, body: { error: 'License not found.' } };
          }
          if (existing.status === 'revoked') {
            return {
              statusCode: 400,
              body: { error: 'Revoked licenses must be reinstated before renewal.' },
            };
          }

          const now = new Date();
          const newExpiresAt =
            existing.licenseType === 'lifetime'
              ? null
              : parsed.data.extendMonths > 0
                ? extendEntitlementDate(existing.expiresAt, parsed.data.extendMonths, now)
                : existing.expiresAt;
          const newUpdatesUntil =
            parsed.data.extendUpdateMonths > 0
              ? extendEntitlementDate(existing.updatesUntil, parsed.data.extendUpdateMonths, now)
              : existing.updatesUntil;
          const newSupportUntil =
            parsed.data.extendSupportMonths > 0
              ? extendEntitlementDate(existing.supportUntil, parsed.data.extendSupportMonths, now)
              : existing.supportUntil;

          const nextStatus = existing.status === 'expired' ? 'active' : existing.status;

          const [updated] = await db
            .update(companyLicenses)
            .set({
              status: nextStatus,
              expiresAt: newExpiresAt,
              updatesUntil: newUpdatesUntil,
              supportUntil: newSupportUntil,
              lastRenewedAt: now,
            })
            .where(eq(companyLicenses.id, id))
            .returning();

          // Update ONLY base product entitlement's update/support coverage; keep separate module/addon purchases untouched!
          const [product] = await db
            .select()
            .from(softwareProducts)
            .where(eq(softwareProducts.id, existing.productId))
            .limit(1);
          if (product) {
            await db
              .update(licenseEntitlements)
              .set({
                expiresAt: newExpiresAt,
                updatesUntil: newUpdatesUntil,
                supportUntil: newSupportUntil,
              })
              .where(
                and(
                  eq(licenseEntitlements.licenseId, id),
                  eq(licenseEntitlements.itemKind, 'product'),
                  eq(licenseEntitlements.itemKey, product.slug)
                )
              );
          }

          await recordLicenseHistory({
            licenseId: id,
            eventType: 'renewed',
            actorUid: req.actor?.uid,
            actorEmail: req.actor?.email,
            previousState: {
              status: existing.status,
              expiresAt: existing.expiresAt?.toISOString() ?? null,
              updatesUntil: existing.updatesUntil?.toISOString() ?? null,
              supportUntil: existing.supportUntil?.toISOString() ?? null,
            },
            newState: {
              status: nextStatus,
              expiresAt: newExpiresAt?.toISOString() ?? null,
              updatesUntil: newUpdatesUntil?.toISOString() ?? null,
              supportUntil: newSupportUntil?.toISOString() ?? null,
            },
            reason: parsed.data.reason,
          });

          await recordLicensingAudit({
            actorUid: req.actor?.uid,
            actorEmail: req.actor?.email,
            action: 'license.renewed',
            resourceType: 'company_license',
            resourceId: id,
            metadata: {
              extendMonths: parsed.data.extendMonths,
              extendUpdateMonths: parsed.data.extendUpdateMonths,
              extendSupportMonths: parsed.data.extendSupportMonths,
            },
          });

          return { statusCode: 200, body: { license: sanitizeLicenseRecord(updated) } };
        });
          }
        );
      } catch (error) {
        console.error('License renewal error:', error);
        res.status(500).json({ error: 'Unable to renew license.' });
      }
    }
  );

  // Suspend / Revoke / Reinstate License
  apiRouter.patch(
    '/licensing/admin/licenses/:id/status',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const id = String(req.params.id);
      const parsed = z
        .object({
          status: z.enum(['active', 'suspended', 'revoked']),
          reason: z.string().trim().min(3).max(400).optional(),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid status payload.' });
        return;
      }

      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        const [existing] = await db
          .select()
          .from(companyLicenses)
          .where(eq(companyLicenses.id, id))
          .limit(1);
        if (!existing) {
          res.status(404).json({ error: 'License not found.' });
          return;
        }

        const now = new Date();
        const reason =
          parsed.data.reason ?? `Status changed to ${parsed.data.status} by Licensing Authority.`;
        const patch: Record<string, unknown> = { status: parsed.data.status };

        if (parsed.data.status === 'suspended') {
          patch.suspendedAt = now;
          patch.suspendedReason = reason;
        } else if (parsed.data.status === 'revoked') {
          patch.revokedAt = now;
          patch.revokedReason = reason;
        } else if (parsed.data.status === 'active') {
          patch.suspendedAt = null;
          patch.suspendedReason = null;
          patch.revokedAt = null;
          patch.revokedReason = null;
        }

        const [updated] = await db
          .update(companyLicenses)
          .set(patch)
          .where(eq(companyLicenses.id, id))
          .returning();

        const eventType =
          parsed.data.status === 'active'
            ? 'reinstated'
            : parsed.data.status === 'suspended'
              ? 'suspended'
              : 'revoked';

        await recordLicenseHistory({
          licenseId: id,
          eventType,
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          previousState: { status: existing.status },
          newState: { status: parsed.data.status },
          reason,
        });

        await recordLicensingAudit({
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          action: `license.status.${eventType}`,
          resourceType: 'company_license',
          resourceId: updated.id,
          metadata: { licenseKey: updated.licenseKey, reason },
        });

        res.json(sanitizeLicenseRecord(updated));
          }
        );
      } catch (error) {
        console.error('License status update error:', error);
        res.status(500).json({ error: 'Failed to update license status.' });
      }
    }
  );

  // Add Branch under License (Enforcing branchLimit)
  apiRouter.post(
    '/licensing/admin/licenses/:id/branches',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const id = String(req.params.id);
      const parsed = z
        .object({
          branchCode: z.string().trim().min(2).max(40),
          branchName: z.string().trim().min(2).max(120),
          city: z.string().trim().max(80).optional(),
          countryCode: z.string().trim().min(2).max(4).default('BD'),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid branch payload.', issues: parsed.error.issues });
        return;
      }

      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        const [lic] = await db.select().from(companyLicenses).where(eq(companyLicenses.id, id)).limit(1);
        if (!lic) {
          res.status(404).json({ error: 'License not found.' });
          return;
        }
        const existing = await db
          .select()
          .from(companyBranches)
          .where(eq(companyBranches.licenseId, id));
        if (existing.filter((b) => b.status === 'active').length >= lic.branchLimit) {
          res.status(403).json({
            error: `Branch allocation limit (${lic.branchLimit}) reached for this license.`,
          });
          return;
        }

        const [created] = await db
          .insert(companyBranches)
          .values({
            licenseId: id,
            companyId: lic.companyId,
            branchCode: parsed.data.branchCode.toUpperCase(),
            branchName: parsed.data.branchName,
            city: parsed.data.city ?? null,
            countryCode: parsed.data.countryCode,
            status: 'active',
          })
          .returning();

        await recordLicenseHistory({
          licenseId: id,
          eventType: 'branch_added',
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          newState: { branchCode: created.branchCode, branchName: created.branchName },
          reason: `Added authorized branch ${created.branchCode}.`,
        });

        res.status(201).json(created);
          }
        );
      } catch (error) {
        console.error('Add branch error:', error);
        res.status(400).json({ error: 'Unable to add branch (branch code may already exist).' });
      }
    }
  );

  // Module / Add-on Purchase & Independent Update Entitlement Grants
  apiRouter.post(
    '/licensing/admin/licenses/:id/entitlements',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const id = String(req.params.id);
      const parsed = z
        .object({
          itemKey: z.string().trim().min(2).max(80),
          itemName: z.string().trim().min(2).max(160).optional(),
          itemKind: z.enum(['module', 'addon']),
          updateMonths: z.number().int().min(0).max(120).default(12),
          supportMonths: z.number().int().min(0).max(120).default(12),
          expiresAt: z.string().datetime().nullable().optional(),
          notes: z.string().max(400).optional(),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid entitlement payload.', issues: parsed.error.issues });
        return;
      }

      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        await executeIdempotent(req, res, `licensing:entitlement:${id}`, async () => {
          const [lic] = await db
            .select()
            .from(companyLicenses)
            .where(eq(companyLicenses.id, id))
            .limit(1);
          if (!lic) {
            return { statusCode: 404, body: { error: 'License not found.' } };
          }

          const key = parsed.data.itemKey.trim();
          const now = new Date();

          const [existingItem] = await db
            .select()
            .from(licenseEntitlements)
            .where(
              and(
                eq(licenseEntitlements.licenseId, id),
                eq(licenseEntitlements.itemKind, parsed.data.itemKind),
                eq(licenseEntitlements.itemKey, key)
              )
            )
            .limit(1);

          // Important Rule: Extending or purchasing this item MUST NOT reset or alter earlier entitlement periods on other items!
          const nextUpdatesUntil =
            parsed.data.updateMonths > 0
              ? extendEntitlementDate(existingItem?.updatesUntil ?? null, parsed.data.updateMonths, now)
              : existingItem?.updatesUntil ?? null;
          const nextSupportUntil =
            parsed.data.supportMonths > 0
              ? extendEntitlementDate(existingItem?.supportUntil ?? null, parsed.data.supportMonths, now)
              : existingItem?.supportUntil ?? null;

          const itemName =
            parsed.data.itemName ??
            existingItem?.itemName ??
            key.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());

          const itemExpiresAt =
            parsed.data.expiresAt === undefined
              ? existingItem?.expiresAt ?? null
              : parsed.data.expiresAt
                ? new Date(parsed.data.expiresAt)
                : null;

          const [savedItem] = existingItem
            ? await db
                .update(licenseEntitlements)
                .set({
                  status: 'active',
                  expiresAt: itemExpiresAt,
                  updatesUntil: nextUpdatesUntil,
                  supportUntil: nextSupportUntil,
                  notes: parsed.data.notes ?? existingItem.notes,
                })
                .where(eq(licenseEntitlements.id, existingItem.id))
                .returning()
            : await db
                .insert(licenseEntitlements)
                .values({
                  licenseId: id,
                  itemKey: key,
                  itemName,
                  itemKind: parsed.data.itemKind,
                  isCore: false,
                  status: 'active',
                  purchasedAt: now,
                  expiresAt: itemExpiresAt,
                  updatesUntil: nextUpdatesUntil,
                  supportUntil: nextSupportUntil,
                  grantedByUid: req.actor?.uid ?? null,
                  notes: parsed.data.notes ?? null,
                })
                .returning();

          // Sync array summaries on companyLicenses without altering license.updatesUntil or other entitlements
          const nextModules =
            parsed.data.itemKind === 'module' && !lic.entitledModules.includes(key)
              ? [...lic.entitledModules, key]
              : lic.entitledModules;
          const nextAddons =
            parsed.data.itemKind === 'addon' && !lic.entitledAddons.includes(key)
              ? [...lic.entitledAddons, key]
              : lic.entitledAddons;

          await db
            .update(companyLicenses)
            .set({ entitledModules: nextModules, entitledAddons: nextAddons })
            .where(eq(companyLicenses.id, id));

          await recordLicenseHistory({
            licenseId: id,
            eventType: existingItem ? 'entitlement_extended' : 'entitlement_added',
            actorUid: req.actor?.uid,
            actorEmail: req.actor?.email,
            previousState: existingItem
              ? {
                  itemKey: key,
                  updatesUntil: existingItem.updatesUntil?.toISOString() ?? null,
                  supportUntil: existingItem.supportUntil?.toISOString() ?? null,
                }
              : {},
            newState: {
              itemKey: key,
              itemKind: parsed.data.itemKind,
              updatesUntil: nextUpdatesUntil?.toISOString() ?? null,
              supportUntil: nextSupportUntil?.toISOString() ?? null,
            },
            reason:
              parsed.data.notes ??
              `Independent ${parsed.data.itemKind} entitlement (${key}) configured.`,
          });

          await recordLicensingAudit({
            actorUid: req.actor?.uid,
            actorEmail: req.actor?.email,
            action: existingItem ? 'license.entitlement.extended' : 'license.entitlement.added',
            resourceType: 'license_entitlement',
            resourceId: String(savedItem.id),
            metadata: { licenseId: id, itemKey: key, itemKind: parsed.data.itemKind },
          });

          return { statusCode: existingItem ? 200 : 201, body: { entitlement: savedItem } };
        });
          }
        );
      } catch (error) {
        console.error('Grant entitlement error:', error);
        res.status(500).json({ error: 'Unable to save module/add-on entitlement.' });
      }
    }
  );

  // Installation Revocation / Reinstatement & History
  apiRouter.patch(
    '/licensing/admin/installations/:id/status',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const installId = Number(req.params.id);
      const parsed = z
        .object({
          status: z.enum(['active', 'revoked']),
          reason: z.string().trim().min(3).max(400).optional(),
        })
        .safeParse(req.body);
      if (!Number.isInteger(installId) || !parsed.success) {
        res.status(400).json({ error: 'Invalid installation status request.' });
        return;
      }

      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        const [existing] = await db
          .select()
          .from(licenseInstallations)
          .where(eq(licenseInstallations.id, installId))
          .limit(1);
        if (!existing) {
          res.status(404).json({ error: 'Installation not found.' });
          return;
        }

        const reason =
          parsed.data.reason ?? `Installation marked ${parsed.data.status} by Licensing Authority.`;
        const [updated] = await db
          .update(licenseInstallations)
          .set({
            status: parsed.data.status,
            revokedAt: parsed.data.status === 'revoked' ? new Date() : null,
            revokedReason: parsed.data.status === 'revoked' ? reason : null,
          })
          .where(eq(licenseInstallations.id, installId))
          .returning();

        await recordLicenseHistory({
          licenseId: existing.licenseId,
          eventType:
            parsed.data.status === 'revoked' ? 'installation_revoked' : 'installation_reinstated',
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          previousState: { installationUuid: existing.installationUuid, status: existing.status },
          newState: { installationUuid: existing.installationUuid, status: parsed.data.status },
          reason,
        });

        await recordLicensingAudit({
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          action: `installation.${parsed.data.status}`,
          resourceType: 'license_installation',
          resourceId: String(installId),
          metadata: { installationUuid: existing.installationUuid, reason },
        });

        res.json(updated);
          }
        );
      } catch (error) {
        console.error('Update installation status failed:', error);
        res.status(500).json({ error: 'Unable to update installation status.' });
      }
    }
  );

  apiRouter.get(
    '/licensing/admin/installations/:id/history',
    auth,
    requireLicensingAdmin('licensing:read'),
    async (req: AuthRequest, res: Response) => {
      const installId = Number(req.params.id);
      if (!Number.isInteger(installId)) {
        res.status(400).json({ error: 'Invalid installation ID.' });
        return;
      }
      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
      const [install] = await db
        .select()
        .from(licenseInstallations)
        .where(eq(licenseInstallations.id, installId))
        .limit(1);
      if (!install) {
        res.status(404).json({ error: 'Installation not found.' });
        return;
      }
      const [validationLogs, updateLogs] = await Promise.all([
        db
          .select()
          .from(licenseValidationLogs)
          .where(eq(licenseValidationLogs.installationUuid, install.installationUuid))
          .orderBy(desc(licenseValidationLogs.createdAt))
          .limit(50),
        db
          .select()
          .from(installationUpdateLogs)
          .where(eq(installationUpdateLogs.installationId, install.id))
          .orderBy(desc(installationUpdateLogs.createdAt)),
      ]);
      res.json({ installation: install, validationLogs, updateLogs });
          }
        );
      } catch (error) {
        console.error('Installation history lookup failed:', error);
        res.status(500).json({ error: 'Unable to load installation history.' });
      }
    }
  );

  // Admin Domain DNS Check & Approval/Rejection/Removal
  apiRouter.post(
    '/licensing/admin/domains/:id/verify-dns',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const id = Number(req.params.id);
      if (!Number.isInteger(id)) {
        res.status(400).json({ error: 'Invalid domain ID.' });
        return;
      }
      try {
        const result = await verifyDomainDnsCheck(id, { actor: req.actor });
        res.status(result.status).json(result.body);
      } catch (error) {
        console.error('Admin DNS verification error:', error);
        res.status(500).json({ error: 'Unable to check DNS TXT record.' });
      }
    }
  );

  apiRouter.post(
    '/licensing/admin/domains/:id/decision',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const id = Number(req.params.id);
      const parsed = z
        .object({
          decision: z.enum(['approved', 'rejected', 'removed']),
          overrideDns: z.boolean().default(false),
          reason: z.string().trim().max(400).optional(),
        })
        .safeParse(req.body);
      if (!Number.isInteger(id) || !parsed.success) {
        res.status(400).json({ error: 'Invalid domain decision request.' });
        return;
      }

      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        const [domainRow] = await db
          .select()
          .from(licenseDomains)
          .where(eq(licenseDomains.id, id))
          .limit(1);
        if (!domainRow) {
          res.status(404).json({ error: 'Domain record not found.' });
          return;
        }

        if (
          parsed.data.decision === 'approved' &&
          domainRow.verificationStatus !== 'verified' &&
          !parsed.data.overrideDns
        ) {
          res.status(400).json({
            error:
              'DNS TXT ownership verification has not succeeded yet. Run Verify DNS TXT before approving.',
          });
          return;
        }

        const now = new Date();
        const [updated] = await db
          .update(licenseDomains)
          .set({
            approvalStatus: parsed.data.decision,
            ...(parsed.data.decision === 'approved'
              ? { approvedByUid: req.actor?.uid ?? null, approvedAt: now }
              : {}),
            ...(parsed.data.decision === 'removed'
              ? { verificationStatus: 'removed', removedAt: now }
              : {}),
          })
          .where(eq(licenseDomains.id, id))
          .returning();

        if (domainRow.installationId && parsed.data.decision === 'approved') {
          await db
            .update(licenseInstallations)
            .set({ domainVerified: domainRow.verificationStatus === 'verified' })
            .where(eq(licenseInstallations.id, domainRow.installationId));
        }

        await recordLicenseHistory({
          licenseId: domainRow.licenseId,
          eventType: `domain_${parsed.data.decision}`,
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          previousState: { approvalStatus: domainRow.approvalStatus },
          newState: {
            domain: domainRow.domain,
            approvalStatus: parsed.data.decision,
            overrideDns: parsed.data.overrideDns,
          },
          reason: parsed.data.reason ?? `Domain ${parsed.data.decision} by Licensing Authority.`,
        });

        await recordLicensingAudit({
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          action: `licensing.domain.${parsed.data.decision}`,
          resourceType: 'license_domain',
          resourceId: String(domainRow.id),
          metadata: { domain: domainRow.domain, decision: parsed.data.decision },
        });

        res.json(updated);
          }
        );
      } catch (error) {
        console.error('Domain decision failed:', error);
        res.status(500).json({ error: 'Unable to apply domain decision.' });
      }
    }
  );

  // Release Registry & Approval
  apiRouter.get(
    '/licensing/admin/releases',
    auth,
    requireLicensingAdmin('licensing:read'),
    async (req: AuthRequest, res: Response) => {
      try {
        const releases = await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => db.select().from(softwareReleases).orderBy(desc(softwareReleases.createdAt))
        );
        res.json({ releases });
      } catch (error) {
        console.error('List releases failed:', error);
        res.status(500).json({ error: 'Unable to load software releases.' });
      }
    }
  );

  apiRouter.post(
    '/licensing/admin/releases',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const parsed = z
        .object({
          productId: z.number().int().positive(),
          version: z.string().trim().min(1).max(40),
          channel: z.enum(['stable', 'lts', 'hotfix']).default('stable'),
          checksumSha256: z
            .string()
            .trim()
            .regex(/^[a-fA-F0-9]{64}$/, 'Checksum must be a valid 64-char SHA-256 hex digest.'),
          minCompatibleVersion: z.string().trim().min(1).max(40).default('1.0.0'),
          releaseNotes: z.string().trim().min(5).max(1000),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid release payload.', issues: parsed.error.issues });
        return;
      }

      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        await executeIdempotent(req, res, 'licensing:release:create', async () => {
          const [created] = await db
            .insert(softwareReleases)
            .values({
              ...parsed.data,
              checksumSha256: parsed.data.checksumSha256.toLowerCase(),
              approvalStatus: 'pending',
            })
            .returning();

          await recordLicensingAudit({
            actorUid: req.actor?.uid,
            actorEmail: req.actor?.email,
            action: 'licensing.release.published_pending',
            resourceType: 'software_release',
            resourceId: String(created.id),
            metadata: { productId: created.productId, version: created.version },
          });

          return { statusCode: 201, body: { release: created } };
        });
          }
        );
      } catch (error) {
        console.error('Create release error:', error);
        res.status(400).json({ error: 'Unable to publish release (version may already exist).' });
      }
    }
  );

  apiRouter.post(
    '/licensing/admin/releases/:id/approve',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const id = Number(req.params.id);
      const parsed = z
        .object({ approvalStatus: z.enum(['approved', 'yanked']) })
        .safeParse(req.body);
      if (!Number.isInteger(id) || !parsed.success) {
        res.status(400).json({ error: 'Invalid release approval payload.' });
        return;
      }

      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        const [updated] = await db
          .update(softwareReleases)
          .set({
            approvalStatus: parsed.data.approvalStatus,
            approvedByUid: req.actor?.uid ?? null,
            approvedAt: new Date(),
          })
          .where(eq(softwareReleases.id, id))
          .returning();
        if (!updated) {
          res.status(404).json({ error: 'Release not found.' });
          return;
        }

        await recordLicensingAudit({
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          action: `licensing.release.${parsed.data.approvalStatus}`,
          resourceType: 'software_release',
          resourceId: String(id),
          metadata: { version: updated.version, productId: updated.productId },
        });

        res.json(updated);
          }
        );
      } catch (error) {
        console.error('Release approval failed:', error);
        res.status(500).json({ error: 'Unable to update release approval.' });
      }
    }
  );

  // Manual JWS Token Minting (Admin)
  apiRouter.post(
    '/licensing/admin/licenses/:id/issue-token',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const id = String(req.params.id);
      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        const [lic] = await db
          .select()
          .from(companyLicenses)
          .where(eq(companyLicenses.id, id))
          .limit(1);
        if (!lic) {
          res.status(404).json({ error: 'License not found.' });
          return;
        }

        const evalResult = evaluateLicenseEntitlement(toLicenseRuleInput(lic), new Date());
        if (!evalResult.valid) {
          res.status(403).json({ error: evalResult.reason });
          return;
        }

        const [product] = await db
          .select()
          .from(softwareProducts)
          .where(eq(softwareProducts.id, lic.productId))
          .limit(1);
        const [install] = await db
          .select()
          .from(licenseInstallations)
          .where(eq(licenseInstallations.licenseId, lic.id))
          .limit(1);

        const signed = await signEntitlementJws({
          sub: lic.licenseKeyMasked ?? lic.licenseKey,
          jti: crypto.randomUUID(),
          productSlug: product?.slug ?? 'samgrove',
          productName: product?.name ?? 'SAMGROVE Software',
          companyName: lic.companyName,
          licenseType: lic.licenseType,
          installationUuid: install?.installationUuid ?? crypto.randomUUID(),
          installationType: (install?.installationType as InstallationType) ?? 'cloud',
          domain: install?.domain ?? 'unassigned.local',
          branchCode: install?.branchCode ?? 'HQ',
          limits: {
            cloudInstallLimit: lic.cloudInstallLimit,
            selfHostedInstallLimit: lic.selfHostedInstallLimit,
            cloudDomainLimit: lic.cloudDomainLimit,
            selfHostedDomainLimit: lic.selfHostedDomainLimit,
            branchLimit: lic.branchLimit,
            offlineGraceDays: clampOfflineGraceDays(lic.offlineGraceDays),
          },
          entitlements: {
            softwareUsage: true,
            modules: lic.entitledModules,
            addons: lic.entitledAddons,
            expiresAt: lic.expiresAt ? lic.expiresAt.toISOString() : null,
            updatesUntil: lic.updatesUntil ? lic.updatesUntil.toISOString() : null,
            supportUntil: lic.supportUntil ? lic.supportUntil.toISOString() : null,
          },
          notice:
            'Lifetime license grants lifetime software usage only; updates and support remain separate entitlements.',
        });

        await recordLicenseHistory({
          licenseId: lic.id,
          eventType: 'token_minted',
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          newState: { tokenId: signed.tokenId, keyId: signed.keyId },
          reason: 'Signed Ed25519 entitlement token issued by Central Licensing Authority.',
        });

        res.json(signed);
          }
        );
      } catch (error) {
        if (error instanceof SigningKeyUnavailableError) {
          res.status(503).json({
            error: error.message,
            code: error.code,
            keyId: error.keyId,
            signingAvailable: false,
          });
          return;
        }
        console.error('Issue token error:', error);
        res.status(500).json({ error: 'Unable to mint JWS entitlement token.' });
      }
    }
  );

  // Transfer Review (Applies domain_change, installation_transfer, and ownership_transfer)
  apiRouter.post(
    '/licensing/admin/transfers/:id/review',
    auth,
    requireLicensingAdmin('licensing:manage'),
    adminLimiter,
    async (req: AuthRequest, res: Response) => {
      const id = Number(req.params.id);
      const parsed = z.object({ decision: z.enum(['approved', 'rejected']) }).safeParse(req.body);
      if (!Number.isInteger(id) || !parsed.success) {
        res.status(400).json({ error: 'Invalid transfer review request.' });
        return;
      }

      try {
        await withTenantDb(
          {
            mode: 'licensing_authority',
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
            isLicensingOfficer: true,
          },
          async (db) => {
        const [transfer] = await db
          .select()
          .from(licenseTransferRequests)
          .where(eq(licenseTransferRequests.id, id))
          .limit(1);
        if (!transfer) {
          res.status(404).json({ error: 'Transfer request not found.' });
          return;
        }
        if (transfer.status !== 'pending') {
          res.status(409).json({ error: `Transfer request has already been ${transfer.status}.` });
          return;
        }

        const [updated] = await db
          .update(licenseTransferRequests)
          .set({
            status: parsed.data.decision,
            reviewedByUid: req.actor?.uid,
            reviewedAt: new Date(),
          })
          .where(eq(licenseTransferRequests.id, id))
          .returning();

        if (parsed.data.decision === 'approved') {
          if (transfer.requestType === 'domain_change' && transfer.installationId) {
            await db
              .update(licenseInstallations)
              .set({ domain: normalizeDomain(transfer.requestedValue), domainVerified: false })
              .where(eq(licenseInstallations.id, transfer.installationId));
          } else if (transfer.requestType === 'installation_transfer' && transfer.installationId) {
            await db
              .update(licenseInstallations)
              .set({
                installationUuid: transfer.requestedValue,
                lastValidatedAt: new Date(),
              })
              .where(eq(licenseInstallations.id, transfer.installationId));
          } else if (transfer.requestType === 'ownership_transfer') {
            await db
              .update(companyLicenses)
              .set({ companyEmail: transfer.requestedValue })
              .where(eq(companyLicenses.id, transfer.licenseId));
          }
        }

        await db.insert(licenseValidationLogs).values({
          licenseId: transfer.licenseId,
          installationUuid: String(transfer.installationId ?? 'license-level'),
          eventType: `transfer_${parsed.data.decision}`,
          outcome: parsed.data.decision === 'approved' ? 'allowed' : 'denied',
          ipAddress: req.ip,
          details: { requestType: transfer.requestType, requestedValue: transfer.requestedValue },
        });

        await recordLicenseHistory({
          licenseId: transfer.licenseId,
          eventType: `transfer_${parsed.data.decision}`,
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          previousState: { value: transfer.currentValue },
          newState: { requestType: transfer.requestType, value: transfer.requestedValue },
          reason: `Transfer request #${transfer.id} ${parsed.data.decision}.`,
        });

        await recordLicensingAudit({
          actorUid: req.actor?.uid,
          actorEmail: req.actor?.email,
          action: `licensing.transfer.${parsed.data.decision}`,
          resourceType: 'license_transfer_request',
          resourceId: String(transfer.id),
          metadata: {
            licenseId: transfer.licenseId,
            requestType: transfer.requestType,
            requestedValue: transfer.requestedValue,
          },
        });

        res.json(updated);
          }
        );
      } catch (error) {
        console.error('Transfer review error:', error);
        res.status(500).json({ error: 'Failed to process transfer decision.' });
      }
    }
  );
}
