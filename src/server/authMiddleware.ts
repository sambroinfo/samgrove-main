import type { NextFunction, Request, Response } from 'express';
import { eq } from 'drizzle-orm';
import { isSignedRlsEnforced, pool, withTenantDb } from '../db/index.ts';
import { getRlsContextSecret, signUserSyncPayload } from '../db/tenantDb.ts';
import {
  permissions,
  rolePermissions,
  roles,
  tenantMemberships,
  tenants,
  users,
} from '../db/schema.ts';
import {
  isEligibleForOwnerBootstrap,
  normalizeAuthEmail,
} from '../domain/ownerBootstrap.ts';
import {
  resolveTenantAccess,
  type AuthenticatedActor,
  type PlatformRoleSlug,
  type TenantMembershipRecord,
} from '../domain/tenantContext.ts';
import { adminAuth } from './firebaseAdmin.ts';

export interface AuthRequest extends Request {
  actor?: AuthenticatedActor;
  tenantContext?: {
    tenantId: string;
    role: PlatformRoleSlug;
    permissions: string[];
  };
}

interface SyncUserInput {
  uid: string;
  email?: string;
  emailVerified?: boolean;
  displayName?: string;
}

async function syncAuthenticatedUser(input: SyncUserInput) {
  const normalizedEmail = normalizeAuthEmail(input.email);
  const storedEmail = normalizedEmail ?? `${input.uid}@users.samgrove.local`;
  const resolvedDisplayName = input.displayName?.trim() || storedEmail.split('@')[0];

  const shouldGrantOwner = isEligibleForOwnerBootstrap({
    configuredOwnerEmail: process.env.PLATFORM_OWNER_EMAIL,
    authenticatedEmail: input.email,
    emailVerified: input.emailVerified,
  });

  // 1. Upsert the authenticated user.
  //    The signed SECURITY DEFINER RPC must run as one standalone autocommit statement:
  //    its nonce claim and user upsert then commit together and cannot be undone by a
  //    later request-level transaction rollback. Do not wrap this RPC in withTenantDb().
  const user = isSignedRlsEnforced()
    ? await (async () => {
        const secret = getRlsContextSecret();
        const proof = signUserSyncPayload(
          {
            uid: input.uid,
            email: storedEmail,
            displayName: resolvedDisplayName,
            grantOwner: shouldGrantOwner,
          },
          secret
        );
        const result = await pool.query<{
          uid: string;
          email: string;
          display_name: string | null;
          is_platform_owner: boolean;
          status: string;
        }>(
          `SELECT uid, email, display_name, is_platform_owner, status
           FROM samgrove_security.sync_authenticated_user(
             $1::text, $2::text, $3::text, $4::boolean, $5::bigint, $6::text, $7::text
           )`,
          [
            input.uid,
            storedEmail,
            resolvedDisplayName,
            shouldGrantOwner,
            proof.issuedAtEpoch,
            proof.nonce,
            proof.signature,
          ]
        );
        const row = result.rows[0];
        if (!row) {
          throw new Error('Signed user-sync RPC returned no user row.');
        }
        return {
          uid: row.uid,
          email: row.email,
          displayName: row.display_name,
          isPlatformOwner: Boolean(row.is_platform_owner),
          status: row.status,
        };
      })()
    : await withTenantDb({ mode: 'auth_lookup', userUid: input.uid }, async (tx) => {
        const upserted = await tx
          .insert(users)
          .values({
            uid: input.uid,
            email: storedEmail,
            displayName: resolvedDisplayName,
            isPlatformOwner: shouldGrantOwner,
            lastSeenAt: new Date(),
          })
          .onConflictDoUpdate({
            target: users.uid,
            set: {
              email: storedEmail,
              displayName: resolvedDisplayName,
              lastSeenAt: new Date(),
              ...(shouldGrantOwner ? { isPlatformOwner: true } : {}),
            },
          })
          .returning();

        return upserted[0];
      });

  // 2. Ensure Platform Owner automatically has membership on SAMGROVE primary tenant
  //    using explicit platform_owner transaction (never available to auth_lookup alone).
  if (user.isPlatformOwner) {
    await withTenantDb(
      { mode: 'platform_owner', isPlatformOwner: true, userUid: user.uid },
      async (tx) => {
        const primaryTenant = await tx
          .select()
          .from(tenants)
          .where(eq(tenants.slug, 'samgrove-primary'))
          .limit(1);
        const ownerRole = await tx
          .select()
          .from(roles)
          .where(eq(roles.slug, 'platform_owner'))
          .limit(1);

        if (primaryTenant[0] && ownerRole[0]) {
          await tx
            .insert(tenantMemberships)
            .values({
              tenantId: primaryTenant[0].id,
              userUid: user.uid,
              roleId: ownerRole[0].id,
              status: 'active',
            })
            .onConflictDoNothing();
        }
      }
    );
  }

  return user;
}

async function loadMemberships(uid: string): Promise<TenantMembershipRecord[]> {
  return withTenantDb({ mode: 'auth_lookup', userUid: uid }, async (tx) => {
    const rows = await tx
      .select({
        tenantId: tenants.id,
        tenantSlug: tenants.slug,
        tenantType: tenants.tenantType,
        tenantStatus: tenants.status,
        roleId: roles.id,
        roleSlug: roles.slug,
        status: tenantMemberships.status,
      })
      .from(tenantMemberships)
      .innerJoin(tenants, eq(tenantMemberships.tenantId, tenants.id))
      .innerJoin(roles, eq(tenantMemberships.roleId, roles.id))
      .where(eq(tenantMemberships.userUid, uid));

    const rolePermRows = await tx
      .select({
        roleId: rolePermissions.roleId,
        permKey: permissions.key,
      })
      .from(rolePermissions)
      .innerJoin(permissions, eq(rolePermissions.permissionId, permissions.id));

    const permsByRole = new Map<number, string[]>();
    for (const rp of rolePermRows) {
      const arr = permsByRole.get(rp.roleId) ?? [];
      arr.push(rp.permKey);
      permsByRole.set(rp.roleId, arr);
    }

    return rows.map((row) => ({
      tenantId: row.tenantId,
      tenantSlug: row.tenantSlug,
      tenantType: row.tenantType as 'primary' | 'external',
      tenantStatus: row.tenantStatus as 'active' | 'pending' | 'suspended',
      roleSlug: row.roleSlug as PlatformRoleSlug,
      status: row.status as 'active' | 'invited' | 'revoked',
      permissions: permsByRole.get(row.roleId) ?? [],
    }));
  });
}

export type VerifyIdTokenFn = (token: string) => Promise<{
  uid: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
}>;

export function createRequireAuth(
  verifyIdTokenFn: VerifyIdTokenFn = (token) => adminAuth.verifyIdToken(token)
) {
  return async (req: AuthRequest, res: Response, next: NextFunction) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Authentication required: missing Bearer token.' });
      return;
    }

    const token = authHeader.slice('Bearer '.length).trim();
    try {
      const decoded = await verifyIdTokenFn(token);
      const dbUser = await syncAuthenticatedUser({
        uid: decoded.uid,
        email: decoded.email,
        emailVerified: decoded.email_verified,
        displayName: decoded.name,
      });
      if (dbUser.status !== 'active') {
        res.status(403).json({ error: 'Account is suspended.' });
        return;
      }

      const memberships = await loadMemberships(dbUser.uid);
      req.actor = {
        uid: dbUser.uid,
        email: dbUser.email,
        isPlatformOwner: dbUser.isPlatformOwner,
        memberships,
      };
      next();
    } catch (error) {
      const reason = error instanceof Error ? error.message : 'Invalid token';
      console.warn('Token verification failed:', reason);
      res.status(401).json({ error: 'Unauthorized: invalid or expired Firebase ID token.' });
    }
  };
}

export const requireAuth = createRequireAuth();

export const requirePlatformOwner = (req: AuthRequest, res: Response, next: NextFunction) => {
  if (!req.actor?.isPlatformOwner) {
    res.status(403).json({
      error: 'Forbidden: Platform Owner privileges required for global administration.',
    });
    return;
  }
  next();
};

export const requireLicensingAdmin = (
  requiredPermission: 'licensing:read' | 'licensing:manage' = 'licensing:read'
) => {
  return (req: AuthRequest, res: Response, next: NextFunction) => {
    if (!req.actor) {
      res.status(401).json({ error: 'Unauthorized.' });
      return;
    }
    if (req.actor.isPlatformOwner) {
      next();
      return;
    }

    const authorized = req.actor.memberships.some(
      (m) =>
        m.status === 'active' &&
        m.tenantStatus === 'active' &&
        (m.roleSlug === 'platform_owner' || m.roleSlug === 'licensing_officer') &&
        (m.permissions.includes('*') ||
          m.permissions.includes(requiredPermission) ||
          m.permissions.includes('licensing:*'))
    );

    if (!authorized) {
      res.status(403).json({
        error: `Forbidden: SAMGROVE Central Licensing Authority role with "${requiredPermission}" permission required.`,
      });
      return;
    }

    next();
  };
};

export const requireTenantScope = (requiredPermission?: string) => {
  return (req: AuthRequest, res: Response, next: NextFunction) => {
    if (!req.actor) {
      res.status(401).json({ error: 'Unauthorized.' });
      return;
    }

    const requestedTenantId =
      (req.headers['x-tenant-id'] as string | undefined) ||
      (req.query.tenantId as string | undefined) ||
      req.actor.memberships.find((m) => m.status === 'active')?.tenantId;

    const resolution = resolveTenantAccess(req.actor, requestedTenantId, requiredPermission);
    if (!resolution.allowed || !resolution.effectiveTenantId || !resolution.effectiveRole) {
      res.status(403).json({ error: resolution.reason ?? 'Tenant access denied.' });
      return;
    }

    req.tenantContext = {
      tenantId: resolution.effectiveTenantId,
      role: resolution.effectiveRole,
      permissions: resolution.permissions,
    };
    next();
  };
};

