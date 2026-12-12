import crypto from 'node:crypto';
import {
  decodeProtectedHeader,
  exportJWK,
  importPKCS8,
  importSPKI,
  jwtVerify,
  SignJWT,
} from 'jose';
import { clampOfflineGraceDays } from '../domain/licensingRules.ts';
import {
  isValidSpkiPemFormat,
  LICENSING_AUDIENCE,
  LICENSING_ISSUER,
  normalizePem,
  PRIMARY_LICENSING_KEY_ID,
  TRUSTED_LICENSING_PUBLIC_KEYS,
  type PublicEd25519Jwk,
  type TrustedKeyStatus,
  type TrustedPublicKeyEntry,
} from '../config/trustedLicensingKeys.ts';

export interface SignedEntitlementClaims {
  sub: string; // licenseKey
  jti: string;
  productSlug: string;
  productName: string;
  companyName: string;
  licenseType: string;
  installationUuid: string;
  installationType: 'cloud' | 'self_hosted';
  domain: string;
  branchCode: string;
  limits: {
    cloudInstallLimit: number;
    selfHostedInstallLimit: number;
    cloudDomainLimit: number;
    selfHostedDomainLimit: number;
    branchLimit: number;
    offlineGraceDays: number;
  };
  entitlements: {
    softwareUsage: boolean;
    modules: string[];
    addons: string[];
    expiresAt: string | null;
    updatesUntil: string | null;
    supportUntil: string | null;
  };
  notice: string;
}

export class SigningKeyUnavailableError extends Error {
  readonly code = 'SIGNING_KEY_UNAVAILABLE';
  readonly keyId: string;

  constructor(message: string, keyId: string) {
    super(message);
    this.name = 'SigningKeyUnavailableError';
    this.keyId = keyId;
  }
}

export interface LoadedTrustedKey extends TrustedPublicKeyEntry {
  configured: boolean;
  keyObject: CryptoKey | null;
  jwk: PublicEd25519Jwk | undefined;
}

export interface LicensingAuthorityStatus {
  algorithm: 'EdDSA';
  crv: 'Ed25519';
  issuer: string;
  audience: string;
  activeKeyId: string;
  signingAvailable: boolean;
  signingReason: string;
  verificationConfigured: boolean;
  keyIdMatchesActiveKey: boolean;
  trustedKeysConfigErrors: string[];
  trustedKeys: Array<{
    kid: string;
    algorithm: 'EdDSA';
    crv: 'Ed25519';
    format: 'spki-pem' | 'jwk';
    status: TrustedKeyStatus;
    validFrom: string;
    retiredAt: string | null;
    configured: boolean;
    publicKeyPem: string;
    jwk?: PublicEd25519Jwk;
    note: string;
  }>;
  jwks: { keys: PublicEd25519Jwk[] };
}

function getConfiguredActiveKeyId(): string {
  return process.env.SAMGROVE_LICENSE_KEY_ID?.trim() || PRIMARY_LICENSING_KEY_ID;
}

function hasPrivateKeyMaterial(record: Record<string, unknown>): boolean {
  if (
    'd' in record ||
    'k' in record ||
    'p' in record ||
    'q' in record ||
    'dp' in record ||
    'dq' in record ||
    'qi' in record ||
    'privateKey' in record ||
    'privateKeyPem' in record ||
    'pkcs8' in record
  ) {
    return true;
  }
  if (
    typeof record.publicKeyPem === 'string' &&
    /PRIVATE KEY/i.test(record.publicKeyPem)
  ) {
    return true;
  }
  return false;
}

function jwkToCanonicalSpkiPem(x: string): string {
  const keyObj = crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x },
    format: 'jwk',
  });
  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new Error('JWK is not an Ed25519 public key.');
  }
  return keyObj.export({ type: 'spki', format: 'pem' }).toString().trim();
}

function parseEnvTrustedKeyRotations(activeKeyId: string): {
  entries: TrustedPublicKeyEntry[];
  errors: string[];
  hasEnvJson: boolean;
} {
  const raw = process.env.SAMGROVE_LICENSE_TRUSTED_KEYS_JSON?.trim();
  if (!raw) return { entries: [], errors: [], hasEnvJson: false };

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {
      entries: [],
      errors: ['SAMGROVE_LICENSE_TRUSTED_KEYS_JSON is not valid JSON.'],
      hasEnvJson: true,
    };
  }

  let rawList: unknown[];
  if (Array.isArray(parsed)) {
    rawList = parsed;
  } else if (
    parsed &&
    typeof parsed === 'object' &&
    Array.isArray((parsed as { keys?: unknown }).keys)
  ) {
    rawList = (parsed as { keys: unknown[] }).keys;
  } else {
    return {
      entries: [],
      errors: [
        'SAMGROVE_LICENSE_TRUSTED_KEYS_JSON must be a JWKS object {"keys":[...]} or JSON array.',
      ],
      hasEnvJson: true,
    };
  }

  const entries: TrustedPublicKeyEntry[] = [];
  const errors: string[] = [];

  for (const item of rawList) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      errors.push('Skipped non-object entry in SAMGROVE_LICENSE_TRUSTED_KEYS_JSON.');
      continue;
    }

    const record = item as Record<string, unknown>;
    if (hasPrivateKeyMaterial(record)) {
      errors.push(
        `Rejected entry "${typeof record.kid === 'string' ? record.kid : 'unknown'}" containing private key material; trusted key registry accepts public keys only.`
      );
      continue;
    }

    const kid = typeof record.kid === 'string' ? record.kid.trim() : '';
    if (!kid) {
      errors.push('Skipped trusted key entry missing required "kid".');
      continue;
    }

    const explicitStatus =
      record.status === 'active' ||
      record.status === 'verify_only' ||
      record.status === 'revoked'
        ? (record.status as TrustedKeyStatus)
        : null;
    const status: TrustedKeyStatus =
      explicitStatus ?? (kid === activeKeyId ? 'active' : 'verify_only');

    const validFrom =
      typeof record.validFrom === 'string' ? record.validFrom : '2026-12-08T00:00:00Z';
    const retiredAt = typeof record.retiredAt === 'string' ? record.retiredAt : null;

    // 1. Standard JWKS-compatible Ed25519 public JWK
    if (record.kty === 'OKP') {
      if (record.crv !== 'Ed25519') {
        errors.push(`Rejected JWK "${kid}": unsupported curve "${String(record.crv)}".`);
        continue;
      }
      if (record.alg !== undefined && record.alg !== 'EdDSA') {
        errors.push(`Rejected JWK "${kid}": unsupported alg "${String(record.alg)}".`);
        continue;
      }
      if (record.use !== undefined && record.use !== 'sig') {
        errors.push(`Rejected JWK "${kid}": unsupported use "${String(record.use)}".`);
        continue;
      }
      const x = typeof record.x === 'string' ? record.x.trim() : '';
      if (!x) {
        errors.push(`Rejected JWK "${kid}": missing public key parameter "x".`);
        continue;
      }

      try {
        const canonicalPem = jwkToCanonicalSpkiPem(x);
        entries.push({
          kid,
          algorithm: 'EdDSA',
          crv: 'Ed25519',
          format: 'jwk',
          status,
          validFrom,
          retiredAt,
          publicKeyPem: canonicalPem,
          jwk: {
            kty: 'OKP',
            crv: 'Ed25519',
            alg: 'EdDSA',
            use: 'sig',
            kid,
            x,
          },
          note:
            typeof record.note === 'string'
              ? record.note
              : 'Configured via SAMGROVE_LICENSE_TRUSTED_KEYS_JSON (Ed25519 JWKS).',
        });
      } catch {
        errors.push(`Rejected JWK "${kid}": invalid Ed25519 public coordinate "x".`);
      }
      continue;
    }

    // 2. SPKI PEM object entry
    if (typeof record.publicKeyPem === 'string') {
      const normalizedPem = normalizePem(record.publicKeyPem);
      if (!isValidSpkiPemFormat(normalizedPem)) {
        errors.push(`Rejected entry "${kid}": invalid SPKI PEM public key.`);
        continue;
      }
      entries.push({
        kid,
        algorithm: 'EdDSA',
        crv: 'Ed25519',
        format: 'spki-pem',
        status,
        validFrom,
        retiredAt,
        publicKeyPem: normalizedPem,
        note:
          typeof record.note === 'string'
            ? record.note
            : 'Configured via SAMGROVE_LICENSE_TRUSTED_KEYS_JSON.',
      });
      continue;
    }

    errors.push(
      `Rejected entry "${kid}": expected Ed25519 JWK (kty:"OKP", crv:"Ed25519", x) or publicKeyPem.`
    );
  }

  return { entries, errors, hasEnvJson: true };
}

async function buildLoadedRegistry(
  overrideEntries?: TrustedPublicKeyEntry[]
): Promise<{
  results: LoadedTrustedKey[];
  activeKeyId: string;
  configErrors: string[];
  hasEnvJson: boolean;
}> {
  const activeKeyId = getConfiguredActiveKeyId();
  const envPublicPem = normalizePem(process.env.SAMGROVE_LICENSE_PUBLIC_KEY);
  const envParsed = overrideEntries
    ? { entries: [], errors: [], hasEnvJson: false }
    : parseEnvTrustedKeyRotations(activeKeyId);

  const mergedByKid = new Map<string, TrustedPublicKeyEntry>();
  const baseEntries = overrideEntries ?? TRUSTED_LICENSING_PUBLIC_KEYS;

  for (const entry of baseEntries) {
    // If an active key ID is selected via env for a different kid, older built-in keys become verify_only
    const status =
      !overrideEntries &&
      (envParsed.hasEnvJson || envPublicPem) &&
      entry.kid !== activeKeyId &&
      entry.status === 'active'
        ? 'verify_only'
        : entry.status;
    mergedByKid.set(entry.kid, {
      ...entry,
      status,
      publicKeyPem: normalizePem(entry.publicKeyPem),
    });
  }

  for (const rot of envParsed.entries) {
    mergedByKid.set(rot.kid, rot);
  }

  if (envPublicPem && !overrideEntries) {
    if (/PRIVATE KEY/i.test(envPublicPem)) {
      envParsed.errors.push(
        'Rejected SAMGROVE_LICENSE_PUBLIC_KEY because it contains private key material.'
      );
    } else {
      const existing = mergedByKid.get(activeKeyId);
      mergedByKid.set(activeKeyId, {
        kid: activeKeyId,
        algorithm: 'EdDSA',
        crv: 'Ed25519',
        format: 'spki-pem',
        status: 'active',
        validFrom: existing?.validFrom ?? '2026-12-08T00:00:00Z',
        retiredAt: null,
        publicKeyPem: envPublicPem,
        note: 'Configured via SAMGROVE_LICENSE_PUBLIC_KEY deployment configuration.',
      });
    }
  }

  const results: LoadedTrustedKey[] = [];
  for (const entry of mergedByKid.values()) {
    let keyObject: CryptoKey | null = null;
    let publicJwk: PublicEd25519Jwk | undefined;
    let configured = false;

    if (isValidSpkiPemFormat(entry.publicKeyPem)) {
      try {
        keyObject = await importSPKI(entry.publicKeyPem, 'EdDSA');
        const exported = await exportJWK(keyObject);
        if (
          exported.kty === 'OKP' &&
          exported.crv === 'Ed25519' &&
          typeof exported.x === 'string' &&
          !('d' in exported)
        ) {
          publicJwk = {
            kty: 'OKP',
            crv: 'Ed25519',
            alg: 'EdDSA',
            use: 'sig',
            kid: entry.kid,
            x: exported.x,
          };
          configured = true;
        }
      } catch {
        keyObject = null;
        publicJwk = undefined;
        configured = false;
      }
    }

    results.push({
      ...entry,
      configured,
      keyObject,
      jwk: publicJwk,
    });
  }

  return {
    results,
    activeKeyId,
    configErrors: envParsed.errors,
    hasEnvJson: envParsed.hasEnvJson,
  };
}

export async function loadTrustedPublicKeyRegistry(
  overrideEntries?: TrustedPublicKeyEntry[]
): Promise<LoadedTrustedKey[]> {
  const { results } = await buildLoadedRegistry(overrideEntries);
  return results;
}

export function normalizePrivateKeyPem(pem: string | undefined | null): string {
  if (!pem) return '';
  let cleaned = pem.trim();
  if (
    (cleaned.startsWith('"') && cleaned.endsWith('"')) ||
    (cleaned.startsWith("'") && cleaned.endsWith("'"))
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  cleaned = cleaned
    .replace(/\\r\\n/g, '\n')
    .replace(/\\n/g, '\n')
    .replace(/\r\n?/g, '\n')
    .trim();
  if (!cleaned) return '';

  const pkcs8Match = cleaned.match(
    /-----BEGIN PRIVATE KEY-----([\s\S]*?)-----END PRIVATE KEY-----/
  );
  if (pkcs8Match) {
    const cleanBody = pkcs8Match[1].replace(/\s+/g, '');
    const lines = cleanBody.match(/.{1,64}/g) ?? [cleanBody];
    return ['-----BEGIN PRIVATE KEY-----', ...lines, '-----END PRIVATE KEY-----'].join('\n');
  }

  if (!cleaned.includes('-----BEGIN') && /^[A-Za-z0-9+/=]{56,180}$/.test(cleaned)) {
    const lines = cleaned.match(/.{1,64}/g) ?? [cleaned];
    return ['-----BEGIN PRIVATE KEY-----', ...lines, '-----END PRIVATE KEY-----'].join('\n');
  }

  return cleaned;
}

async function resolveServerSigningKey(): Promise<
  | { available: true; keyId: string; privateKey: CryptoKey; reason: string }
  | { available: false; keyId: string; reason: string }
> {
  const keyId = getConfiguredActiveKeyId();
  const envPrivPem = normalizePrivateKeyPem(process.env.SAMGROVE_LICENSE_PRIVATE_KEY);

  if (!envPrivPem) {
    return {
      available: false,
      keyId,
      reason:
        'SAMGROVE_LICENSE_PRIVATE_KEY is not configured in deployment secrets. Server signing is disabled and will not be simulated.',
    };
  }

  let privateKey: CryptoKey;
  try {
    privateKey = await importPKCS8(envPrivPem, 'EdDSA');
  } catch {
    return {
      available: false,
      keyId,
      reason: 'SAMGROVE_LICENSE_PRIVATE_KEY is present but is not a valid Ed25519 PKCS8 PEM key.',
    };
  }

  const { results: registry, hasEnvJson } = await buildLoadedRegistry();
  const activePub = registry.find((k) => k.kid === keyId);

  if (hasEnvJson && !activePub) {
    return {
      available: false,
      keyId,
      reason: `Active key ID "${keyId}" does not match any JWK kid in SAMGROVE_LICENSE_TRUSTED_KEYS_JSON.`,
    };
  }

  if (activePub && activePub.status !== 'active') {
    return {
      available: false,
      keyId,
      reason: `Trusted key "${keyId}" is marked "${activePub.status}" and cannot sign new tokens.`,
    };
  }

  // Verify the private signing key matches the trusted public key for active kid
  if (activePub && activePub.configured && activePub.publicKeyPem) {
    try {
      const derivedPubSpki = crypto
        .createPublicKey(envPrivPem)
        .export({ type: 'spki', format: 'pem' })
        .toString()
        .trim();
      const configuredCanonicalSpki = crypto
        .createPublicKey(activePub.publicKeyPem)
        .export({ type: 'spki', format: 'pem' })
        .toString()
        .trim();
      if (derivedPubSpki !== configuredCanonicalSpki) {
        return {
          available: false,
          keyId,
          reason: `Configured SAMGROVE_LICENSE_PRIVATE_KEY does not match the trusted public key for kid "${keyId}".`,
        };
      }
    } catch {
      return {
        available: false,
        keyId,
        reason: 'Unable to validate private/public keypair alignment.',
      };
    }
  }

  return {
    available: true,
    keyId,
    privateKey,
    reason: `Server signing active with deployment secret for kid "${keyId}".`,
  };
}

export async function getLicensingAuthorityStatus(): Promise<LicensingAuthorityStatus> {
  const { results: registry, configErrors } = await buildLoadedRegistry();
  const signing = await resolveServerSigningKey();
  const activeTrusted = registry.find((k) => k.kid === signing.keyId && k.status === 'active');

  const jwksKeys: PublicEd25519Jwk[] = registry
    .filter((k) => k.configured && k.jwk && k.status !== 'revoked')
    .map((k) => ({
      kty: 'OKP',
      crv: 'Ed25519',
      alg: 'EdDSA',
      use: 'sig',
      kid: k.kid,
      x: k.jwk!.x,
    }));

  return {
    algorithm: 'EdDSA',
    crv: 'Ed25519',
    issuer: LICENSING_ISSUER,
    audience: LICENSING_AUDIENCE,
    activeKeyId: signing.keyId,
    signingAvailable: signing.available,
    signingReason: signing.reason,
    verificationConfigured: Boolean(activeTrusted?.configured),
    keyIdMatchesActiveKey: Boolean(activeTrusted?.configured),
    trustedKeysConfigErrors: configErrors,
    trustedKeys: registry.map((k) => ({
      kid: k.kid,
      algorithm: k.algorithm,
      crv: k.crv,
      format: k.format,
      status: k.status,
      validFrom: k.validFrom,
      retiredAt: k.retiredAt,
      configured: k.configured,
      publicKeyPem: k.publicKeyPem,
      jwk: k.jwk,
      note: k.note,
    })),
    jwks: { keys: jwksKeys },
  };
}

export async function assertServerSigningAvailable(): Promise<{ keyId: string }> {
  const signing = await resolveServerSigningKey();
  if (!signing.available) {
    throw new SigningKeyUnavailableError(signing.reason, signing.keyId);
  }
  return { keyId: signing.keyId };
}

export async function signEntitlementJwsWithKey(
  claims: SignedEntitlementClaims,
  signingKey: CryptoKey,
  keyId: string
): Promise<{ token: string; tokenId: string; keyId: string; expiresAtIso: string }> {
  const graceDays = Math.max(1, clampOfflineGraceDays(claims.limits.offlineGraceDays));
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + graceDays * 24 * 60 * 60;

  const token = await new SignJWT({
    productSlug: claims.productSlug,
    productName: claims.productName,
    companyName: claims.companyName,
    licenseType: claims.licenseType,
    installationUuid: claims.installationUuid,
    installationType: claims.installationType,
    domain: claims.domain,
    branchCode: claims.branchCode,
    limits: claims.limits,
    entitlements: claims.entitlements,
    notice: claims.notice,
  })
    .setProtectedHeader({ alg: 'EdDSA', typ: 'JWS', kid: keyId })
    .setIssuer(LICENSING_ISSUER)
    .setAudience(LICENSING_AUDIENCE)
    .setSubject(claims.sub)
    .setJti(claims.jti)
    .setIssuedAt(nowSec)
    .setExpirationTime(expSec)
    .sign(signingKey);

  return {
    token,
    tokenId: claims.jti,
    keyId,
    expiresAtIso: new Date(expSec * 1000).toISOString(),
  };
}

export async function signEntitlementJws(
  claims: SignedEntitlementClaims
): Promise<{ token: string; tokenId: string; keyId: string; expiresAtIso: string }> {
  const signing = await resolveServerSigningKey();
  if (!signing.available) {
    throw new SigningKeyUnavailableError(signing.reason, signing.keyId);
  }
  return signEntitlementJwsWithKey(claims, signing.privateKey, signing.keyId);
}

export async function verifyEntitlementJws(
  token: string,
  overrideTrustedKeys?: TrustedPublicKeyEntry[]
) {
  const header = decodeProtectedHeader(token);
  if (header.alg !== 'EdDSA') {
    throw new Error(`Unsupported JWS algorithm "${String(header.alg)}". Expected "EdDSA".`);
  }

  const registry = await loadTrustedPublicKeyRegistry(overrideTrustedKeys);
  const kid = typeof header.kid === 'string' ? header.kid : '';
  if (!kid) {
    throw new Error('JWS protected header is missing required key ID (kid).');
  }

  const keyEntry = registry.find((k) => k.kid === kid);
  if (!keyEntry) {
    throw new Error(`Untrusted key ID "${kid}". Key is not present in trusted verification registry.`);
  }
  if (keyEntry.status === 'revoked') {
    throw new Error(`Key ID "${kid}" has been revoked and cannot verify license tokens.`);
  }
  if (!keyEntry.configured || !keyEntry.keyObject) {
    throw new Error(
      `Verification public key for "${kid}" is not configured yet. Supply the SPKI PEM public key.`
    );
  }

  return jwtVerify(token, keyEntry.keyObject, {
    issuer: LICENSING_ISSUER,
    audience: LICENSING_AUDIENCE,
    algorithms: ['EdDSA'],
  });
}
