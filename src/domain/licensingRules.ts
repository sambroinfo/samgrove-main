export type LicenseType = 'trial' | 'subscription' | 'annual' | 'lifetime' | 'custom';
export type LicenseStatus = 'active' | 'suspended' | 'revoked' | 'expired';
export type InstallationType = 'cloud' | 'self_hosted';

export const MAX_OFFLINE_GRACE_DAYS = 30;

export interface LicenseRecordInput {
  licenseKey: string;
  licenseType: LicenseType;
  status: LicenseStatus;
  installationTypeSupport: 'cloud' | 'self_hosted' | 'hybrid';
  cloudInstallLimit: number;
  selfHostedInstallLimit: number;
  cloudDomainLimit: number;
  selfHostedDomainLimit: number;
  branchLimit: number;
  offlineGraceDays: number;
  expiresAt: Date | null;
  updatesUntil: Date | null;
  supportUntil: Date | null;
  entitledModules: string[];
  entitledAddons: string[];
}

export interface InstallationAttemptInput {
  installationUuid: string;
  installationType: InstallationType;
  domain: string;
  branchCode: string;
  existingInstallations: Array<{
    installationUuid: string;
    installationType: InstallationType;
    domain: string;
    branchCode: string;
    status: 'active' | 'pending_transfer' | 'revoked';
  }>;
}

export interface EntitlementEvaluation {
  valid: boolean;
  accessMode: 'full' | 'restricted_grace_expired' | 'denied';
  reason: string;
  softwareUsageActive: boolean;
  updatesActive: boolean;
  supportActive: boolean;
  effectiveGraceDays: number;
  graceExpiresAt: string | null;
  dataRetentionProtected: boolean;
}

export function clampOfflineGraceDays(requestedDays: number): number {
  if (!Number.isFinite(requestedDays) || requestedDays <= 0) return 0;
  return Math.min(Math.floor(requestedDays), MAX_OFFLINE_GRACE_DAYS);
}

export function checkInstallationCapacity(
  license: LicenseRecordInput,
  attempt: InstallationAttemptInput
): { allowed: boolean; reason?: string } {
  if (license.status !== 'active') {
    return { allowed: false, reason: `License is ${license.status}.` };
  }

  if (
    license.installationTypeSupport !== 'hybrid' &&
    license.installationTypeSupport !== attempt.installationType
  ) {
    return {
      allowed: false,
      reason: `License permits ${license.installationTypeSupport} installations only, not ${attempt.installationType}.`,
    };
  }

  const activeInstalls = attempt.existingInstallations.filter((i) => i.status === 'active');
  const alreadyRegistered = activeInstalls.find(
    (i) => i.installationUuid === attempt.installationUuid
  );

  // Domain changes on an existing installation UUID require formal SAMGROVE approval
  if (alreadyRegistered) {
    if (alreadyRegistered.domain.toLowerCase() !== attempt.domain.toLowerCase()) {
      return {
        allowed: false,
        reason:
          'Domain change on an existing installation requires SAMGROVE Owner/Admin transfer approval.',
      };
    }
    return { allowed: true };
  }

  const sameTypeInstalls = activeInstalls.filter(
    (i) => i.installationType === attempt.installationType
  );
  const installLimit =
    attempt.installationType === 'cloud'
      ? license.cloudInstallLimit
      : license.selfHostedInstallLimit;

  if (sameTypeInstalls.length >= installLimit) {
    return {
      allowed: false,
      reason: `${attempt.installationType} installation limit (${installLimit}) reached.`,
    };
  }

  const distinctDomains = new Set(sameTypeInstalls.map((i) => i.domain.toLowerCase()));
  distinctDomains.add(attempt.domain.toLowerCase());
  const domainLimit =
    attempt.installationType === 'cloud'
      ? license.cloudDomainLimit
      : license.selfHostedDomainLimit;

  if (distinctDomains.size > domainLimit) {
    return {
      allowed: false,
      reason: `${attempt.installationType} domain limit (${domainLimit}) exceeded.`,
    };
  }

  const distinctBranches = new Set(activeInstalls.map((i) => i.branchCode.toUpperCase()));
  distinctBranches.add(attempt.branchCode.toUpperCase());
  if (distinctBranches.size > license.branchLimit) {
    return {
      allowed: false,
      reason: `Authorized branch limit (${license.branchLimit}) exceeded.`,
    };
  }

  return { allowed: true };
}

export function evaluateLicenseEntitlement(
  license: LicenseRecordInput,
  lastValidatedAt: Date,
  now: Date = new Date()
): EntitlementEvaluation {
  const effectiveGraceDays = clampOfflineGraceDays(license.offlineGraceDays);
  const graceMs = effectiveGraceDays * 24 * 60 * 60 * 1000;
  const graceExpiresDate = new Date(lastValidatedAt.getTime() + graceMs);

  // Separate entitlement checks: Lifetime grants software usage only; updates and support are independent.
  const updatesActive = license.updatesUntil ? now <= license.updatesUntil : false;
  const supportActive = license.supportUntil ? now <= license.supportUntil : false;

  if (license.status === 'revoked' || license.status === 'suspended') {
    return {
      valid: false,
      accessMode: 'denied',
      reason: `License has been ${license.status} by the SAMGROVE Central Licensing Authority.`,
      softwareUsageActive: false,
      updatesActive: false,
      supportActive: false,
      effectiveGraceDays,
      graceExpiresAt: graceExpiresDate.toISOString(),
      dataRetentionProtected: true,
    };
  }

  const softwareExpired =
    license.licenseType !== 'lifetime' &&
    license.expiresAt !== null &&
    now > license.expiresAt;

  if (softwareExpired || license.status === 'expired') {
    return {
      valid: false,
      accessMode: 'restricted_grace_expired',
      reason:
        'License term expired. Software enters restricted read-only access while preserving all customer data.',
      softwareUsageActive: false,
      updatesActive,
      supportActive,
      effectiveGraceDays,
      graceExpiresAt: graceExpiresDate.toISOString(),
      dataRetentionProtected: true,
    };
  }

  if (now > graceExpiresDate) {
    return {
      valid: false,
      accessMode: 'restricted_grace_expired',
      reason: `Offline validation grace window (${effectiveGraceDays} days max) exceeded. Re-validation required; customer data remains intact.`,
      softwareUsageActive: false,
      updatesActive,
      supportActive,
      effectiveGraceDays,
      graceExpiresAt: graceExpiresDate.toISOString(),
      dataRetentionProtected: true,
    };
  }

  return {
    valid: true,
    accessMode: 'full',
    reason:
      license.licenseType === 'lifetime'
        ? 'Lifetime software usage verified. Updates and support are evaluated independently.'
        : 'Active license entitlement verified.',
    softwareUsageActive: true,
    updatesActive,
    supportActive,
    effectiveGraceDays,
    graceExpiresAt: graceExpiresDate.toISOString(),
    dataRetentionProtected: true,
  };
}

export function maskLicenseKey(rawKey: string): string {
  const trimmed = rawKey.trim().toUpperCase();
  const parts = trimmed.split('-');
  if (parts.length >= 4) {
    const prefix = parts.slice(0, 3).join('-');
    const tail = parts.slice(3).join('');
    if (tail.length <= 6) {
      return `${prefix}-••••-${tail.slice(-3)}`;
    }
    return `${prefix}-${tail.slice(0, 4)}••••••••${tail.slice(-4)}`;
  }
  if (trimmed.length <= 8) {
    return `${trimmed.slice(0, 2)}••••${trimmed.slice(-2)}`;
  }
  return `${trimmed.slice(0, 6)}••••••••${trimmed.slice(-4)}`;
}

export function normalizeDomain(domain: string): string {
  return domain
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '');
}

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string | null;
}

function parseSemver(version: string): ParsedSemver {
  const cleaned = version.trim().replace(/^v/i, '');
  const [corePart, prePart] = cleaned.split('-', 2);
  const nums = corePart.split('.').map((n) => {
    const parsed = Number.parseInt(n, 10);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
  });
  return {
    major: nums[0] ?? 0,
    minor: nums[1] ?? 0,
    patch: nums[2] ?? 0,
    prerelease: prePart ? prePart.toLowerCase() : null,
  };
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  if (pa.patch !== pb.patch) return pa.patch - pb.patch;
  if (pa.prerelease === pb.prerelease) return 0;
  if (pa.prerelease === null) return 1; // stable > prerelease
  if (pb.prerelease === null) return -1;
  return pa.prerelease < pb.prerelease ? -1 : 1;
}

export function isVersionCompatible(currentVersion: string, minCompatibleVersion: string): boolean {
  return compareSemver(currentVersion, minCompatibleVersion) >= 0;
}

export interface LicenseEntitlementItemInput {
  itemKey: string;
  itemName: string;
  itemKind: 'product' | 'module' | 'addon';
  isCore: boolean;
  status: 'active' | 'revoked' | 'expired';
  purchasedAt: Date;
  expiresAt: Date | null;
  updatesUntil: Date | null;
  supportUntil: Date | null;
}

export interface ModuleEntitlementDecision {
  entitled: boolean;
  reason: string;
  itemKind: 'core' | 'module' | 'addon' | 'unknown';
  updatesActive: boolean;
  supportActive: boolean;
}

export function evaluateModuleEntitlement(
  license: LicenseRecordInput,
  entitlementItems: LicenseEntitlementItemInput[],
  moduleKey: string,
  options: { isCoreModule?: boolean; now?: Date } = {}
): ModuleEntitlementDecision {
  const now = options.now ?? new Date();
  const key = moduleKey.trim().toLowerCase();

  if (license.status !== 'active') {
    return {
      entitled: false,
      reason: `License status is "${license.status}".`,
      itemKind: options.isCoreModule ? 'core' : 'unknown',
      updatesActive: false,
      supportActive: false,
    };
  }

  if (license.licenseType !== 'lifetime' && license.expiresAt && now > license.expiresAt) {
    return {
      entitled: false,
      reason: 'License term has expired.',
      itemKind: options.isCoreModule ? 'core' : 'unknown',
      updatesActive: false,
      supportActive: false,
    };
  }

  const itemMatch = entitlementItems.find((e) => e.itemKey.toLowerCase() === key);

  if (options.isCoreModule || itemMatch?.isCore) {
    const baseUpdates = itemMatch?.updatesUntil ?? license.updatesUntil;
    const baseSupport = itemMatch?.supportUntil ?? license.supportUntil;
    return {
      entitled: true,
      reason: 'Core module entitled under active software license.',
      itemKind: 'core',
      updatesActive: Boolean(baseUpdates && now <= baseUpdates),
      supportActive: Boolean(baseSupport && now <= baseSupport),
    };
  }

  if (itemMatch) {
    if (itemMatch.status !== 'active') {
      return {
        entitled: false,
        reason: `Entitlement "${moduleKey}" is ${itemMatch.status}.`,
        itemKind: itemMatch.itemKind === 'addon' ? 'addon' : 'module',
        updatesActive: false,
        supportActive: false,
      };
    }
    if (itemMatch.expiresAt && now > itemMatch.expiresAt) {
      return {
        entitled: false,
        reason: `Entitlement "${moduleKey}" expired at ${itemMatch.expiresAt.toISOString()}.`,
        itemKind: itemMatch.itemKind === 'addon' ? 'addon' : 'module',
        updatesActive: Boolean(itemMatch.updatesUntil && now <= itemMatch.updatesUntil),
        supportActive: Boolean(itemMatch.supportUntil && now <= itemMatch.supportUntil),
      };
    }
    return {
      entitled: true,
      reason: `Active ${itemMatch.itemKind} entitlement verified.`,
      itemKind: itemMatch.itemKind === 'addon' ? 'addon' : 'module',
      updatesActive: Boolean(itemMatch.updatesUntil && now <= itemMatch.updatesUntil),
      supportActive: Boolean(itemMatch.supportUntil && now <= itemMatch.supportUntil),
    };
  }

  const inModules = license.entitledModules.some((m) => m.toLowerCase() === key);
  const inAddons = license.entitledAddons.some((a) => a.toLowerCase() === key);
  if (inModules || inAddons) {
    return {
      entitled: true,
      reason: `Entitled ${inAddons ? 'add-on' : 'module'} verified on license.`,
      itemKind: inAddons ? 'addon' : 'module',
      updatesActive: Boolean(license.updatesUntil && now <= license.updatesUntil),
      supportActive: Boolean(license.supportUntil && now <= license.supportUntil),
    };
  }

  return {
    entitled: false,
    reason: `Module or add-on "${moduleKey}" has not been purchased under this license.`,
    itemKind: 'unknown',
    updatesActive: false,
    supportActive: false,
  };
}

export function extendEntitlementDate(
  currentUntil: Date | null,
  addMonths: number,
  now: Date = new Date()
): Date {
  const safeMonths = Math.max(1, Math.min(120, Math.floor(addMonths)));
  const anchor = currentUntil && currentUntil.getTime() > now.getTime() ? currentUntil : now;
  const extended = new Date(anchor.getTime());
  extended.setUTCMonth(extended.getUTCMonth() + safeMonths);
  return extended;
}

export interface ReleaseCandidateInput {
  version: string;
  approvalStatus: 'pending' | 'approved' | 'yanked';
  checksumSha256: string;
  minCompatibleVersion: string;
}

export function evaluateReleaseEligibility(
  license: LicenseRecordInput,
  release: ReleaseCandidateInput,
  currentAppVersion: string,
  options: { itemUpdatesUntil?: Date | null; candidateChecksum?: string; now?: Date } = {}
): {
  allowed: boolean;
  outcome:
    | 'allowed'
    | 'denied_license_inactive'
    | 'denied_unapproved'
    | 'denied_updates_expired'
    | 'denied_incompatible'
    | 'denied_checksum_mismatch';
  reason: string;
} {
  const now = options.now ?? new Date();
  if (license.status !== 'active') {
    return {
      allowed: false,
      outcome: 'denied_license_inactive',
      reason: `License is ${license.status}.`,
    };
  }
  if (license.licenseType !== 'lifetime' && license.expiresAt && now > license.expiresAt) {
    return {
      allowed: false,
      outcome: 'denied_license_inactive',
      reason: 'License term has expired.',
    };
  }
  if (release.approvalStatus !== 'approved') {
    return {
      allowed: false,
      outcome: 'denied_unapproved',
      reason: `Release ${release.version} is "${release.approvalStatus}" and not approved by SAMGROVE.`,
    };
  }

  const effectiveUpdatesUntil =
    options.itemUpdatesUntil !== undefined ? options.itemUpdatesUntil : license.updatesUntil;
  if (!effectiveUpdatesUntil || now > effectiveUpdatesUntil) {
    return {
      allowed: false,
      outcome: 'denied_updates_expired',
      reason:
        'Update entitlement period has expired. Software usage continues, but update coverage renewal is required.',
    };
  }

  if (!isVersionCompatible(currentAppVersion, release.minCompatibleVersion)) {
    return {
      allowed: false,
      outcome: 'denied_incompatible',
      reason: `Installed version ${currentAppVersion} is below minimum compatible version ${release.minCompatibleVersion}.`,
    };
  }

  if (
    options.candidateChecksum &&
    options.candidateChecksum.trim().toLowerCase() !== release.checksumSha256.trim().toLowerCase()
  ) {
    return {
      allowed: false,
      outcome: 'denied_checksum_mismatch',
      reason: 'Release SHA-256 checksum verification failed.',
    };
  }

  return {
    allowed: true,
    outcome: 'allowed',
    reason: `Update to ${release.version} approved (checksum & update entitlement verified).`,
  };
}

export interface ValidationHealthSummary {
  health: 'healthy' | 'grace_warning' | 'grace_expired' | 'revoked' | 'suspended' | 'expired';
  hoursSinceLastValidation: number;
  remainingGraceHours: number;
  effectiveGraceDays: number;
  restrictedReadOnly: boolean;
}

export function computeValidationHealth(
  license: Pick<LicenseRecordInput, 'status' | 'licenseType' | 'expiresAt' | 'offlineGraceDays'>,
  installStatus: 'active' | 'pending_transfer' | 'revoked',
  lastValidatedAt: Date,
  now: Date = new Date()
): ValidationHealthSummary {
  const effectiveGraceDays = clampOfflineGraceDays(license.offlineGraceDays);
  const elapsedMs = Math.max(0, now.getTime() - lastValidatedAt.getTime());
  const hoursSinceLastValidation = Math.round(elapsedMs / (60 * 60 * 1000));
  const totalGraceHours = effectiveGraceDays * 24;
  const remainingGraceHours = Math.max(0, totalGraceHours - hoursSinceLastValidation);

  if (license.status === 'revoked' || installStatus === 'revoked') {
    return {
      health: 'revoked',
      hoursSinceLastValidation,
      remainingGraceHours: 0,
      effectiveGraceDays,
      restrictedReadOnly: true,
    };
  }
  if (license.status === 'suspended') {
    return {
      health: 'suspended',
      hoursSinceLastValidation,
      remainingGraceHours: 0,
      effectiveGraceDays,
      restrictedReadOnly: true,
    };
  }
  if (
    license.status === 'expired' ||
    (license.licenseType !== 'lifetime' && license.expiresAt && now > license.expiresAt)
  ) {
    return {
      health: 'expired',
      hoursSinceLastValidation,
      remainingGraceHours: 0,
      effectiveGraceDays,
      restrictedReadOnly: true,
    };
  }
  if (remainingGraceHours <= 0) {
    return {
      health: 'grace_expired',
      hoursSinceLastValidation,
      remainingGraceHours: 0,
      effectiveGraceDays,
      restrictedReadOnly: true,
    };
  }
  if (remainingGraceHours <= 72) {
    return {
      health: 'grace_warning',
      hoursSinceLastValidation,
      remainingGraceHours,
      effectiveGraceDays,
      restrictedReadOnly: false,
    };
  }
  return {
    health: 'healthy',
    hoursSinceLastValidation,
    remainingGraceHours,
    effectiveGraceDays,
    restrictedReadOnly: false,
  };
}

