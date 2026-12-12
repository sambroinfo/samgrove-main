import { MAX_OFFLINE_GRACE_DAYS } from './licensingRules.ts';

export interface ClientRuntimeEnvironment {
  installationUuid: string;
  domain: string;
  productSlug: string;
  now?: Date;
}

export interface VerifiedJwsClaimsSubset {
  sub: string;
  jti: string;
  iat: number;
  exp: number;
  productSlug: string;
  licenseType: string;
  installationUuid: string;
  installationType: 'cloud' | 'self_hosted';
  domain: string;
  branchCode: string;
  limits: {
    offlineGraceDays: number;
    branchLimit: number;
  };
  entitlements: {
    softwareUsage: boolean;
    modules: string[];
    addons: string[];
    expiresAt: string | null;
    updatesUntil: string | null;
    supportUntil: string | null;
  };
}

export interface ClientRuntimeDecision {
  allowed: boolean;
  accessMode: 'full' | 'restricted_grace_expired' | 'denied';
  reason: string;
  softwareUsageActive: boolean;
  updatesActive: boolean;
  supportActive: boolean;
  dataRetentionProtected: true;
  remainingOfflineGraceHours: number;
}

/**
 * Enforces signed JWS license claims inside client applications (BikriBolt,
 * Campus Suite, Bohor, Sebakit) during both online and offline operation.
 */
export function evaluateOfflineClientClaims(
  claims: VerifiedJwsClaimsSubset,
  env: ClientRuntimeEnvironment
): ClientRuntimeDecision {
  const now = env.now ?? new Date();

  if (claims.productSlug !== env.productSlug) {
    return {
      allowed: false,
      accessMode: 'denied',
      reason: `Token issued for product "${claims.productSlug}", not "${env.productSlug}".`,
      softwareUsageActive: false,
      updatesActive: false,
      supportActive: false,
      dataRetentionProtected: true,
      remainingOfflineGraceHours: 0,
    };
  }

  if (claims.installationUuid !== env.installationUuid) {
    return {
      allowed: false,
      accessMode: 'denied',
      reason: 'Installation UUID mismatch. Transfer approval is required to move this license.',
      softwareUsageActive: false,
      updatesActive: false,
      supportActive: false,
      dataRetentionProtected: true,
      remainingOfflineGraceHours: 0,
    };
  }

  if (claims.domain.toLowerCase() !== env.domain.toLowerCase()) {
    return {
      allowed: false,
      accessMode: 'denied',
      reason: `Registered domain mismatch ("${env.domain}" != "${claims.domain}"). Owner approval required.`,
      softwareUsageActive: false,
      updatesActive: false,
      supportActive: false,
      dataRetentionProtected: true,
      remainingOfflineGraceHours: 0,
    };
  }

  const updatesActive = claims.entitlements.updatesUntil
    ? now <= new Date(claims.entitlements.updatesUntil)
    : false;
  const supportActive = claims.entitlements.supportUntil
    ? now <= new Date(claims.entitlements.supportUntil)
    : false;

  const issuedMs = claims.iat * 1000;
  const maxCappedExpMs = issuedMs + MAX_OFFLINE_GRACE_DAYS * 24 * 60 * 60 * 1000;
  const effectiveExpMs = Math.min(claims.exp * 1000, maxCappedExpMs);
  const nowMs = now.getTime();

  if (nowMs > effectiveExpMs) {
    return {
      allowed: false,
      accessMode: 'restricted_grace_expired',
      reason:
        '30-day offline grace window expired. Software enters read-only restricted mode; customer data remains intact.',
      softwareUsageActive: false,
      updatesActive,
      supportActive,
      dataRetentionProtected: true,
      remainingOfflineGraceHours: 0,
    };
  }

  if (
    claims.licenseType !== 'lifetime' &&
    claims.entitlements.expiresAt &&
    now > new Date(claims.entitlements.expiresAt)
  ) {
    return {
      allowed: false,
      accessMode: 'restricted_grace_expired',
      reason: 'Subscription license term expired. Data preserved in restricted read-only mode.',
      softwareUsageActive: false,
      updatesActive,
      supportActive,
      dataRetentionProtected: true,
      remainingOfflineGraceHours: 0,
    };
  }

  const remainingOfflineGraceHours = Math.max(
    0,
    Math.round((effectiveExpMs - nowMs) / (1000 * 60 * 60))
  );

  return {
    allowed: Boolean(claims.entitlements.softwareUsage),
    accessMode: claims.entitlements.softwareUsage ? 'full' : 'denied',
    reason: 'Verified Ed25519 JWS entitlement active within offline grace window.',
    softwareUsageActive: Boolean(claims.entitlements.softwareUsage),
    updatesActive,
    supportActive,
    dataRetentionProtected: true,
    remainingOfflineGraceHours,
  };
}
