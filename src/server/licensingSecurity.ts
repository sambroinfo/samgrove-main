import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { and, eq, or } from 'drizzle-orm';
import { getDb } from '../db/tenantDb.ts';
import {
  auditLogs,
  companyLicenses,
  licenseHistoryEvents,
  licensingIdempotencyKeys,
} from '../db/schema.ts';
import { maskLicenseKey } from '../domain/licensingRules.ts';

export function hashLicenseKey(licenseKey: string): string {
  return crypto.createHash('sha256').update(licenseKey.trim().toUpperCase()).digest('hex');
}

export function generateSecureLicenseKey(productSlug: string): {
  plaintextKey: string;
  keyHash: string;
  keyMasked: string;
} {
  const slugTag = productSlug
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '')
    .slice(0, 10) || 'PRODUCT';
  const year = new Date().getUTCFullYear();
  const secretHex = crypto.randomBytes(12).toString('hex').toUpperCase(); // 96-bit entropy
  const plaintextKey = `SGLIC-${slugTag}-${year}-${secretHex}`;
  return {
    plaintextKey,
    keyHash: hashLicenseKey(plaintextKey),
    keyMasked: maskLicenseKey(plaintextKey),
  };
}

export function generateDnsVerificationToken(): string {
  return `samgrove-lic-verify=${crypto.randomBytes(12).toString('hex')}`;
}

export async function findLicenseByKeyOrHash(rawKey: string) {
  const trimmed = rawKey.trim();
  if (!trimmed || trimmed.includes('••••')) {
    return null;
  }
  const keyHash = hashLicenseKey(trimmed);
  const [found] = await getDb()
    .select()
    .from(companyLicenses)
    .where(eq(companyLicenses.licenseKeyHash, keyHash))
    .limit(1);
  return found ?? null;
}

export async function findLicenseForTokenInspection(subject: string) {
  const trimmed = subject.trim();
  if (!trimmed) return null;
  const keyHash = hashLicenseKey(trimmed);
  const [found] = await getDb()
    .select()
    .from(companyLicenses)
    .where(
      or(
        eq(companyLicenses.licenseKeyHash, keyHash),
        eq(companyLicenses.licenseKeyMasked, trimmed),
        eq(companyLicenses.licenseKey, trimmed)
      )
    )
    .limit(1);
  return found ?? null;
}

export function sanitizeLicenseRecord<T extends { licenseKeyHash?: string | null }>(
  lic: T
): Omit<T, 'licenseKeyHash'> {
  const { licenseKeyHash: _omitHash, ...safe } = lic;
  return safe;
}

export async function recordLicenseHistory(input: {
  licenseId: string;
  eventType: string;
  actorUid?: string | null;
  actorEmail?: string | null;
  previousState?: Record<string, unknown>;
  newState?: Record<string, unknown>;
  reason?: string | null;
}) {
  const [inserted] = await getDb()
    .insert(licenseHistoryEvents)
    .values({
      licenseId: input.licenseId,
      eventType: input.eventType,
      actorUid: input.actorUid ?? null,
      actorEmail: input.actorEmail ?? null,
      previousState: input.previousState ?? {},
      newState: input.newState ?? {},
      reason: input.reason ?? null,
    })
    .returning();
  return inserted;
}

export async function recordLicensingAudit(input: {
  actorUid?: string | null;
  actorEmail?: string | null;
  tenantId?: string | null;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  metadata?: Record<string, unknown>;
}) {
  const [inserted] = await getDb()
    .insert(auditLogs)
    .values({
      actorUid: input.actorUid ?? null,
      actorEmail: input.actorEmail ?? null,
      tenantId: input.tenantId ?? null,
      action: input.action,
      resourceType: input.resourceType,
      resourceId: input.resourceId ?? null,
      metadata: input.metadata ?? {},
    })
    .returning();
  return inserted;
}

interface RateBucket {
  timestamps: number[];
}

export function createRateLimiter(options: {
  windowMs: number;
  maxRequests: number;
  keyPrefix: string;
}) {
  const buckets = new Map<string, RateBucket>();

  return (req: Request & { actor?: { uid?: string } }, res: Response, next: NextFunction) => {
    const now = Date.now();
    const subject = req.actor?.uid || req.ip || 'unknown';
    const bucketKey = `${options.keyPrefix}:${subject}`;
    const existing = buckets.get(bucketKey) ?? { timestamps: [] };
    const cutoff = now - options.windowMs;
    existing.timestamps = existing.timestamps.filter((t) => t > cutoff);

    if (existing.timestamps.length >= options.maxRequests) {
      const oldest = existing.timestamps[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + options.windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: 'Rate limit exceeded. Please wait before retrying.',
        code: 'RATE_LIMITED',
        retryAfterSeconds: retryAfterSec,
      });
      return;
    }

    existing.timestamps.push(now);
    buckets.set(bucketKey, existing);
    next();
  };
}

export async function executeIdempotent(
  req: Request,
  res: Response,
  scope: string,
  fn: () => Promise<{ statusCode: number; body: Record<string, unknown> }>
): Promise<boolean> {
  const rawKey = req.headers['idempotency-key'];
  const idempotencyKey = typeof rawKey === 'string' ? rawKey.trim() : '';

  if (!idempotencyKey) {
    const result = await fn();
    res.status(result.statusCode).json(result.body);
    return true;
  }

  if (idempotencyKey.length > 128) {
    res.status(400).json({ error: 'Idempotency-Key header exceeds maximum length (128).' });
    return true;
  }

  const requestHash = crypto
    .createHash('sha256')
    .update(JSON.stringify({ method: req.method, path: req.path, body: req.body ?? {} }))
    .digest('hex');

  const [existing] = await getDb()
    .select()
    .from(licensingIdempotencyKeys)
    .where(
      and(
        eq(licensingIdempotencyKeys.scope, scope),
        eq(licensingIdempotencyKeys.idempotencyKey, idempotencyKey)
      )
    )
    .limit(1);

  if (existing) {
    if (existing.requestHash !== requestHash) {
      res.status(409).json({
        error: 'Idempotency-Key reused with a different request payload.',
        code: 'IDEMPOTENCY_CONFLICT',
      });
      return true;
    }
    res.setHeader('X-Idempotency-Replayed', 'true');
    res.status(existing.statusCode).json(existing.responseBody);
    return true;
  }

  const result = await fn();
  if (result.statusCode >= 200 && result.statusCode < 500) {
    await getDb()
      .insert(licensingIdempotencyKeys)
      .values({
        idempotencyKey,
        scope,
        requestHash,
        statusCode: result.statusCode,
        responseBody: result.body,
      })
      .onConflictDoNothing();
  }
  res.status(result.statusCode).json(result.body);
  return true;
}
