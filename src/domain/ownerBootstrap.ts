const SIMPLE_EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * Normalizes an email address for secure identity comparisons.
 * Returns null if the value is empty, malformed, or contains whitespace inside.
 */
export function normalizeAuthEmail(email: string | undefined | null): string | null {
  if (typeof email !== 'string') return null;
  const trimmed = email.trim().toLowerCase();
  if (!trimmed || !SIMPLE_EMAIL_REGEX.test(trimmed)) return null;
  return trimmed;
}

export interface OwnerBootstrapInput {
  configuredOwnerEmail: string | undefined | null;
  authenticatedEmail: string | undefined | null;
  emailVerified: boolean | undefined;
}

/**
 * Strict Platform Owner bootstrap predicate:
 * - Requires an explicitly configured, syntactically valid PLATFORM_OWNER_EMAIL.
 * - Requires a server-verified Firebase ID token claim `email_verified === true`.
 * - Compares normalized email addresses.
 * - NEVER falls back to an empty-owners-table check.
 */
export function isEligibleForOwnerBootstrap(input: OwnerBootstrapInput): boolean {
  const normalizedOwner = normalizeAuthEmail(input.configuredOwnerEmail);
  if (!normalizedOwner) return false;
  if (input.emailVerified !== true) return false;

  const normalizedAuth = normalizeAuthEmail(input.authenticatedEmail);
  if (!normalizedAuth) return false;

  return normalizedAuth === normalizedOwner;
}

/**
 * Resolves the persisted `isPlatformOwner` flag for an authenticated user.
 * Preserves existing legitimate Platform Owners without accidental downgrade,
 * and grants Platform Owner only when `isEligibleForOwnerBootstrap` passes.
 */
export function resolveOwnerBootstrapFlag(
  input: OwnerBootstrapInput & { existingIsPlatformOwner?: boolean | null }
): boolean {
  if (input.existingIsPlatformOwner === true) {
    return true;
  }
  return isEligibleForOwnerBootstrap(input);
}
