import type { NextFunction, Request, Response } from 'express';
import { eq } from 'drizzle-orm';
import { getDb, isInsideTenantDbTransaction, withTenantDb } from '../db/index.ts';
import {
  companyLicenses,
  licenseEntitlements,
  platformModules,
  productModulesCatalog,
} from '../db/schema.ts';
import {
  evaluateModuleEntitlement,
  type InstallationType,
  type LicenseRecordInput,
  type LicenseStatus,
  type LicenseType,
} from '../domain/licensingRules.ts';

export interface ModuleCheckResult {
  allowed: boolean;
  reason: string;
  licenseId?: string;
  itemKind: 'core' | 'module' | 'addon' | 'unknown';
  updatesActive: boolean;
  supportActive: boolean;
}

export async function checkModuleEntitlementForLicense(
  licenseId: string,
  moduleKey: string,
  now: Date = new Date()
): Promise<ModuleCheckResult> {
  const db = getDb();
  const [lic] = await db
    .select()
    .from(companyLicenses)
    .where(eq(companyLicenses.id, licenseId))
    .limit(1);

  if (!lic) {
    return {
      allowed: false,
      reason: 'License not found.',
      itemKind: 'unknown',
      updatesActive: false,
      supportActive: false,
    };
  }

  const [catalogMod] = await db
    .select()
    .from(productModulesCatalog)
    .where(eq(productModulesCatalog.productId, lic.productId))
    .then((rows) => rows.filter((r) => r.moduleKey.toLowerCase() === moduleKey.trim().toLowerCase()));

  const [platformMod] = await db
    .select()
    .from(platformModules)
    .where(eq(platformModules.key, moduleKey.trim()))
    .limit(1);

  const entRows = await db
    .select()
    .from(licenseEntitlements)
    .where(eq(licenseEntitlements.licenseId, lic.id));

  const licenseInput: LicenseRecordInput = {
    licenseKey: lic.licenseKey,
    licenseType: lic.licenseType as LicenseType,
    status: lic.status as LicenseStatus,
    installationTypeSupport: lic.installationTypeSupport as InstallationType | 'hybrid',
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

  const decision = evaluateModuleEntitlement(
    licenseInput,
    entRows.map((e) => ({
      itemKey: e.itemKey,
      itemName: e.itemName,
      itemKind: e.itemKind as 'product' | 'module' | 'addon',
      isCore: e.isCore,
      status: e.status as 'active' | 'revoked' | 'expired',
      purchasedAt: e.purchasedAt,
      expiresAt: e.expiresAt,
      updatesUntil: e.updatesUntil,
      supportUntil: e.supportUntil,
    })),
    moduleKey,
    {
      isCoreModule: Boolean(platformMod?.isCore || catalogMod?.kind === 'core'),
      now,
    }
  );

  return {
    allowed: decision.entitled,
    reason: decision.reason,
    licenseId: lic.id,
    itemKind: decision.itemKind,
    updatesActive: decision.updatesActive,
    supportActive: decision.supportActive,
  };
}

export async function checkModuleEntitlementForTenant(
  tenantId: string,
  moduleKey: string,
  now: Date = new Date()
): Promise<ModuleCheckResult> {
  const db = getDb();
  const [platformMod] = await db
    .select()
    .from(platformModules)
    .where(eq(platformModules.key, moduleKey.trim()))
    .limit(1);

  if (platformMod?.isCore) {
    return {
      allowed: true,
      reason: 'Core platform module is included by default.',
      itemKind: 'core',
      updatesActive: true,
      supportActive: true,
    };
  }

  const linkedLicenses = await db
    .select()
    .from(companyLicenses)
    .where(eq(companyLicenses.linkedTenantId, tenantId));

  if (linkedLicenses.length === 0) {
    return {
      allowed: false,
      reason: `No active SAMGROVE license linked to this tenant covers module "${moduleKey}".`,
      itemKind: 'unknown',
      updatesActive: false,
      supportActive: false,
    };
  }

  let lastReason = `Module "${moduleKey}" is not purchased on any active license linked to this tenant.`;
  for (const lic of linkedLicenses) {
    const check = await checkModuleEntitlementForLicense(lic.id, moduleKey, now);
    if (check.allowed) {
      return check;
    }
    lastReason = check.reason;
  }

  return {
    allowed: false,
    reason: lastReason,
    itemKind: 'unknown',
    updatesActive: false,
    supportActive: false,
  };
}

/**
 * Reusable server-side guard for APIs, controllers, and background jobs.
 * Prevents any tenant admin or unpurchased runtime from executing gated module behavior.
 */
export function requireLicensedModule(moduleKey: string) {
  return async (
    req: Request & {
      actor?: { uid?: string; isPlatformOwner?: boolean };
      tenantContext?: { tenantId: string };
      licenseId?: string;
    },
    res: Response,
    next: NextFunction
  ) => {
    try {
      const licenseId =
        req.licenseId ||
        (typeof req.headers['x-license-id'] === 'string' ? req.headers['x-license-id'] : undefined);

      if (licenseId) {
        const result = isInsideTenantDbTransaction()
          ? await checkModuleEntitlementForLicense(licenseId, moduleKey)
          : await withTenantDb({ mode: 'licensing_runtime' }, () =>
              checkModuleEntitlementForLicense(licenseId, moduleKey)
            );
        if (!result.allowed) {
          res.status(403).json({
            error: result.reason,
            code: 'MODULE_NOT_ENTITLED',
            moduleKey,
          });
          return;
        }
        next();
        return;
      }

      if (req.tenantContext?.tenantId) {
        const tenantId = req.tenantContext.tenantId;
        const userUid = req.actor?.uid?.trim();
        if (!userUid && !isInsideTenantDbTransaction()) {
          res.status(401).json({ error: 'Authentication required for tenant entitlement check.' });
          return;
        }
        const result = isInsideTenantDbTransaction()
          ? await checkModuleEntitlementForTenant(tenantId, moduleKey)
          : await withTenantDb(
              {
                mode: 'tenant_scoped',
                tenantId,
                userUid: userUid!,
                isPlatformOwner: Boolean(req.actor?.isPlatformOwner),
              },
              () => checkModuleEntitlementForTenant(tenantId, moduleKey)
            );
        if (!result.allowed) {
          res.status(403).json({
            error: result.reason,
            code: 'MODULE_NOT_ENTITLED',
            moduleKey,
          });
          return;
        }
        next();
        return;
      }

      res.status(403).json({
        error: `Module "${moduleKey}" requires an active license or tenant context.`,
        code: 'MODULE_NOT_ENTITLED',
      });
    } catch (error) {
      console.error('Module entitlement guard error:', error);
      res.status(500).json({ error: 'Unable to verify module entitlement.' });
    }
  };
}
