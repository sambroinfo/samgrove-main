export type TrustedKeyStatus = 'active' | 'verify_only' | 'revoked';

export interface PublicEd25519Jwk {
  kty: 'OKP';
  crv: 'Ed25519';
  alg: 'EdDSA';
  use: 'sig';
  kid: string;
  x: string;
}

export interface TrustedPublicKeyEntry {
  kid: string;
  algorithm: 'EdDSA';
  crv: 'Ed25519';
  format: 'spki-pem' | 'jwk';
  status: TrustedKeyStatus;
  validFrom: string;
  retiredAt: string | null;
  publicKeyPem: string;
  jwk?: PublicEd25519Jwk;
  note: string;
}

export const PRIMARY_LICENSING_KEY_ID = 'samgrove-license-2026-01';
export const LICENSING_ISSUER = 'https://licensing.samgrove.com';
export const LICENSING_AUDIENCE = 'samgrove-licensed-client';

export const SAMGROVE_2026_01_PUBLIC_KEY_PEM = [
  '-----BEGIN PUBLIC KEY-----',
  'MCowBQYDK2VwAyEAA6xVxsGj+UwJjTGva74BuRW/betldg7sivtI7riC4nA=',
  '-----END PUBLIC KEY-----',
].join('\n');

/**
 * Trusted Ed25519 SPKI public verification keys for SAMGROVE Central Licensing.
 *
 * SECURITY BOUNDARY:
 * - Public verification keys ONLY. Never store or reference private keys here.
 * - Future key rotation: append the new active key with its own `kid` (e.g.
 *   `samgrove-license-2026-02`), transition the previous key from `active` to
 *   `verify_only` while existing 30-day offline tokens expire, and mark old keys
 *   `revoked` when retired.
 */
export const TRUSTED_LICENSING_PUBLIC_KEYS: TrustedPublicKeyEntry[] = [
  {
    kid: PRIMARY_LICENSING_KEY_ID,
    algorithm: 'EdDSA',
    crv: 'Ed25519',
    format: 'spki-pem',
    status: 'active',
    validFrom: '2026-12-08T00:00:00Z',
    retiredAt: null,
    publicKeyPem: SAMGROVE_2026_01_PUBLIC_KEY_PEM,
    note: 'Production SAMGROVE Central Licensing Ed25519 SPKI public verification key (2026-01).',
  },
];

function wrapPublicPem(base64Body: string): string {
  const cleanBody = base64Body.replace(/\s+/g, '');
  const lines = cleanBody.match(/.{1,64}/g) ?? [cleanBody];
  return ['-----BEGIN PUBLIC KEY-----', ...lines, '-----END PUBLIC KEY-----'].join('\n');
}

export function normalizePem(pem: string | undefined | null): string {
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

  const spkiMatch = cleaned.match(
    /-----BEGIN PUBLIC KEY-----([\s\S]*?)-----END PUBLIC KEY-----/
  );
  if (spkiMatch) {
    return wrapPublicPem(spkiMatch[1]);
  }

  // Support single-line base64 SPKI DER bodies (e.g. MCowBQYDK2VwAyEA...) safely
  if (
    !cleaned.includes('-----BEGIN') &&
    /^[A-Za-z0-9+/=]{40,120}$/.test(cleaned)
  ) {
    return wrapPublicPem(cleaned);
  }

  return cleaned;
}

export function isValidSpkiPemFormat(pem: string | undefined | null): boolean {
  const normalized = normalizePem(pem);
  if (!normalized) return false;
  return (
    normalized.includes('-----BEGIN PUBLIC KEY-----') &&
    normalized.includes('-----END PUBLIC KEY-----') &&
    normalized.length > 64
  );
}
