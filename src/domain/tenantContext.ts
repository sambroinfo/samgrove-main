export type PlatformRoleSlug =
  | 'platform_owner'
  | 'licensing_officer'
  | 'tenant_admin'
  | 'tenant_operator'
  | 'tenant_viewer';

export interface TenantMembershipRecord {
  tenantId: string;
  tenantSlug: string;
  tenantType: 'primary' | 'external';
  tenantStatus: 'active' | 'pending' | 'suspended';
  roleSlug: PlatformRoleSlug;
  status: 'active' | 'invited' | 'revoked';
  permissions: string[];
}

export interface AuthenticatedActor {
  uid: string;
  email: string;
  isPlatformOwner: boolean;
  memberships: TenantMembershipRecord[];
}

export interface TenantResolutionResult {
  allowed: boolean;
  reason?: string;
  effectiveTenantId?: string;
  effectiveRole?: PlatformRoleSlug;
  permissions: string[];
}

/**
 * Resolves and enforces strict server-side tenant isolation.
 * Never trusts a client-supplied tenant ID without verifying active membership
 * or Platform Owner privileges.
 */
export function resolveTenantAccess(
  actor: AuthenticatedActor,
  requestedTenantId: string | undefined,
  requiredPermission?: string
): TenantResolutionResult {
  if (!requestedTenantId) {
    return {
      allowed: false,
      reason: 'Missing target tenant context.',
      permissions: [],
    };
  }

  // Platform Owner has controlled administrative governance across platform & primary tenant,
  // while still explicitly logging which tenant context is targeted.
  if (actor.isPlatformOwner) {
    return {
      allowed: true,
      effectiveTenantId: requestedTenantId,
      effectiveRole: 'platform_owner',
      permissions: ['*'],
    };
  }

  const membership = actor.memberships.find(
    (m) => m.tenantId === requestedTenantId && m.status === 'active'
  );

  if (!membership) {
    return {
      allowed: false,
      reason: 'Tenant isolation violation: actor holds no active membership in requested tenant.',
      permissions: [],
    };
  }

  if (membership.tenantStatus === 'suspended') {
    return {
      allowed: false,
      reason: 'Tenant account is suspended.',
      permissions: [],
    };
  }

  if (requiredPermission && !hasPermission(membership.permissions, requiredPermission)) {
    return {
      allowed: false,
      reason: `Missing required permission: ${requiredPermission}`,
      permissions: membership.permissions,
    };
  }

  return {
    allowed: true,
    effectiveTenantId: membership.tenantId,
    effectiveRole: membership.roleSlug,
    permissions: membership.permissions,
  };
}

export function hasPermission(granted: string[], required: string): boolean {
  if (granted.includes('*')) return true;
  if (granted.includes(required)) return true;
  const [domain] = required.split(':');
  return granted.includes(`${domain}:*`);
}

export function canAccessLicensingAuthority(
  actor: AuthenticatedActor | null | undefined,
  requiredPermission: 'licensing:read' | 'licensing:manage' = 'licensing:read'
): boolean {
  if (!actor) return false;
  if (actor.isPlatformOwner) return true;
  return actor.memberships.some(
    (m) =>
      m.status === 'active' &&
      m.tenantStatus === 'active' &&
      (m.roleSlug === 'platform_owner' || m.roleSlug === 'licensing_officer') &&
      hasPermission(m.permissions, requiredPermission)
  );
}

