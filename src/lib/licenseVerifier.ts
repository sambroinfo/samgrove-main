import { decodeProtectedHeader, importJWK, importSPKI, jwtVerify } from 'jose';
import {
  isValidSpkiPemFormat,
  LICENSING_AUDIENCE,
  LICENSING_ISSUER,
  normalizePem,
  type PublicEd25519Jwk,
  type TrustedKeyStatus,
} from '../config/trustedLicensingKeys';

export interface TrustedKeySummary {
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
}

export interface VerifiedTokenResult {
  valid: boolean;
  verifiedByKid?: string;
  keyStatus?: TrustedKeyStatus | 'manual_override';
  error?: string;
  header?: Record<string, unknown>;
  payload?: {
    sub: string;
    jti: string;
    iat: number;
    exp: number;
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
  };
  remainingGraceHours?: number;
}

export async function verifyEntitlementTokenClient(
  token: string,
  publicKeyPem: string,
  keyStatus: TrustedKeyStatus | 'manual_override' = 'manual_override'
): Promise<VerifiedTokenResult> {
  try {
    const trimmedToken = token.trim();
    const header = decodeProtectedHeader(trimmedToken);
    if (header.alg !== 'EdDSA') {
      return {
        valid: false,
        error: `Invalid JWS algorithm "${String(header.alg)}". Only EdDSA (Ed25519) is permitted.`,
      };
    }

    const normalizedPem = normalizePem(publicKeyPem);
    if (!isValidSpkiPemFormat(normalizedPem)) {
      return {
        valid: false,
        error: 'Public verification key is missing or not a valid SPKI PEM block.',
      };
    }

    const publicKey = await importSPKI(normalizedPem, 'EdDSA');
    const { payload, protectedHeader } = await jwtVerify(trimmedToken, publicKey, {
      issuer: LICENSING_ISSUER,
      audience: LICENSING_AUDIENCE,
      algorithms: ['EdDSA'],
    });

    const expMs = typeof payload.exp === 'number' ? payload.exp * 1000 : Date.now();
    const remainingGraceHours = Math.max(0, Math.round((expMs - Date.now()) / (1000 * 60 * 60)));

    return {
      valid: true,
      verifiedByKid: typeof protectedHeader.kid === 'string' ? protectedHeader.kid : undefined,
      keyStatus,
      header: protectedHeader as Record<string, unknown>,
      payload: payload as unknown as VerifiedTokenResult['payload'],
      remainingGraceHours,
    };
  } catch (error) {
    return {
      valid: false,
      error:
        error instanceof Error
          ? error.message
          : 'Token signature verification or grace window check failed.',
    };
  }
}

export async function verifyEntitlementTokenWithKeyset(
  token: string,
  trustedKeys: TrustedKeySummary[]
): Promise<VerifiedTokenResult> {
  try {
    const trimmedToken = token.trim();
    const header = decodeProtectedHeader(trimmedToken);
    if (header.alg !== 'EdDSA') {
      return {
        valid: false,
        error: `Invalid JWS algorithm "${String(header.alg)}". Only EdDSA (Ed25519) is permitted.`,
      };
    }
    const kid = typeof header.kid === 'string' ? header.kid : '';
    if (!kid) {
      return {
        valid: false,
        error: 'Token header does not contain a key ID (kid).',
      };
    }

    const matched = trustedKeys.find((k) => k.kid === kid);
    if (!matched) {
      return {
        valid: false,
        error: `Key ID "${kid}" is not in the trusted SAMGROVE verification key registry.`,
      };
    }
    if (matched.status === 'revoked') {
      return {
        valid: false,
        error: `Key ID "${kid}" has been revoked and is no longer trusted.`,
      };
    }
    if (!matched.configured) {
      return {
        valid: false,
        error: `Trusted key "${kid}" does not have a public verification key configured yet.`,
      };
    }

    if (matched.jwk) {
      if ('d' in matched.jwk) {
        return {
          valid: false,
          error: `Trusted key "${kid}" contains unexpected private key material and was rejected.`,
        };
      }
      const jwkKey = await importJWK(
        {
          kty: matched.jwk.kty,
          crv: matched.jwk.crv,
          alg: matched.jwk.alg,
          use: matched.jwk.use,
          kid: matched.jwk.kid,
          x: matched.jwk.x,
        },
        'EdDSA'
      );
      const { payload, protectedHeader } = await jwtVerify(trimmedToken, jwkKey, {
        issuer: LICENSING_ISSUER,
        audience: LICENSING_AUDIENCE,
        algorithms: ['EdDSA'],
      });
      const expMs = typeof payload.exp === 'number' ? payload.exp * 1000 : Date.now();
      const remainingGraceHours = Math.max(0, Math.round((expMs - Date.now()) / (1000 * 60 * 60)));
      return {
        valid: true,
        verifiedByKid: typeof protectedHeader.kid === 'string' ? protectedHeader.kid : undefined,
        keyStatus: matched.status,
        header: protectedHeader as Record<string, unknown>,
        payload: payload as unknown as VerifiedTokenResult['payload'],
        remainingGraceHours,
      };
    }

    if (!isValidSpkiPemFormat(matched.publicKeyPem)) {
      return {
        valid: false,
        error: `Trusted key "${kid}" does not have an SPKI PEM public key configured yet.`,
      };
    }

    return verifyEntitlementTokenClient(trimmedToken, matched.publicKeyPem, matched.status);
  } catch (error) {
    return {
      valid: false,
      error: error instanceof Error ? error.message : 'Unable to parse JWS header.',
    };
  }
}
