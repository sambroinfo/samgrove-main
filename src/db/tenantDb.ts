import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import { sql } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import type * as schema from './schema.ts';

export type SchemaDatabase = NodePgDatabase<typeof schema>;
export type SchemaTransaction = Parameters<Parameters<SchemaDatabase['transaction']>[0]>[0];
export type DbExecutor = SchemaDatabase | SchemaTransaction;

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SIGNED_NONCE_REGEX = /^[0-9a-f]{32}$/;

export type TenantDbMode =
  | 'tenant_scoped'
  | 'platform_owner'
  | 'licensing_authority'
  | 'licensing_runtime'
  | 'auth_lookup'
  | 'public_inquiry'
  | 'public_catalog'
  | 'system_seed';

export type TenantDbContext =
  | {
      mode: 'tenant_scoped';
      tenantId: string;
      userUid: string;
      isPlatformOwner?: boolean;
    }
  | {
      mode: 'platform_owner';
      userUid: string;
      isPlatformOwner: true;
      tenantId?: string | null;
    }
  | {
      mode: 'licensing_authority';
      userUid: string;
      isPlatformOwner?: boolean;
      isLicensingOfficer?: boolean;
    }
  | {
      mode: 'licensing_runtime';
      userUid?: string;
    }
  | {
      mode: 'auth_lookup';
      userUid: string;
    }
  | {
      mode: 'public_inquiry';
    }
  | {
      mode: 'public_catalog';
    }
  | {
      mode: 'system_seed';
      isPlatformOwner: true;
      userUid?: string;
    };

export interface ResolvedPgLocalSettings {
  currentTenantId: string;
  currentUserUid: string;
  isPlatformOwner: 'true' | 'false';
  isLicensingAuthority: 'true' | 'false';
  authSyncActive: 'true' | 'false';
  publicInquiryInsert: 'true' | 'false';
}

export interface SignedTxContextParams {
  mode: TenantDbMode;
  tenantId: string;
  userUid: string;
  issuedAtEpoch: number;
  nonce: string;
  signature: string;
}

export interface SignedContextOptions {
  secret: string;
  /** Default: 'samgrove_security.authorize_tx_context' */
  authorizeFunction?: string;
  nowEpoch?: number;
  nonce?: string;
}

export type SignedContextNonceClaimer = (signed: SignedTxContextParams) => Promise<void>;

export interface WithTenantDbOptions {
  executor?: SchemaDatabase;
  signedContext?: SignedContextOptions;
  claimNonce?: SignedContextNonceClaimer;
}

const txStorage = new AsyncLocalStorage<DbExecutor>();
let defaultExecutor: SchemaDatabase | null = null;
let defaultSignedContextNonceClaimer: SignedContextNonceClaimer | null = null;

export function registerDefaultDbExecutor(database: SchemaDatabase): void {
  defaultExecutor = database;
}

export function registerSignedContextNonceClaimer(claimer: SignedContextNonceClaimer): void {
  defaultSignedContextNonceClaimer = claimer;
}

export function getDb(): DbExecutor {
  const activeTx = txStorage.getStore();
  if (activeTx) {
    return activeTx;
  }
  if (!defaultExecutor) {
    throw new Error('Default database executor is not registered.');
  }
  return defaultExecutor;
}

export function isInsideTenantDbTransaction(): boolean {
  return txStorage.getStore() !== undefined;
}

export function isSignedRlsEnforced(): boolean {
  return process.env.SAMGROVE_RLS_ENFORCED === 'true';
}

export function getRlsContextSecret(): string {
  const secret = process.env.SAMGROVE_RLS_CONTEXT_SECRET?.trim() ?? '';
  if (secret.length < 32) {
    throw new Error(
      'SAMGROVE_RLS_ENFORCED=true requires SAMGROVE_RLS_CONTEXT_SECRET (>= 32 chars) in server environment.'
    );
  }
  return secret;
}

export function resolvePgLocalSettings(context: TenantDbContext): ResolvedPgLocalSettings {
  switch (context.mode) {
    case 'tenant_scoped': {
      const tenantId = context.tenantId?.trim() ?? '';
      if (!UUID_REGEX.test(tenantId)) {
        throw new Error(`withTenantDb(tenant_scoped) requires a valid UUID tenantId; received "${tenantId}".`);
      }
      const userUid = context.userUid?.trim() ?? '';
      if (!userUid) {
        throw new Error('withTenantDb(tenant_scoped) requires a non-empty userUid.');
      }
      return {
        currentTenantId: tenantId,
        currentUserUid: userUid,
        isPlatformOwner: context.isPlatformOwner ? 'true' : 'false',
        isLicensingAuthority: 'false',
        authSyncActive: 'false',
        publicInquiryInsert: 'false',
      };
    }

    case 'platform_owner': {
      if (context.isPlatformOwner !== true) {
        throw new Error('withTenantDb(platform_owner) denied: isPlatformOwner must be strictly true.');
      }
      const userUid = context.userUid?.trim() ?? '';
      if (!userUid) {
        throw new Error('withTenantDb(platform_owner) requires a non-empty userUid.');
      }
      const optionalTenant = context.tenantId?.trim() ?? '';
      if (optionalTenant && !UUID_REGEX.test(optionalTenant)) {
        throw new Error(`withTenantDb(platform_owner) received invalid optional tenantId "${optionalTenant}".`);
      }
      return {
        currentTenantId: optionalTenant,
        currentUserUid: userUid,
        isPlatformOwner: 'true',
        isLicensingAuthority: 'false',
        authSyncActive: 'false',
        publicInquiryInsert: 'false',
      };
    }

    case 'licensing_authority': {
      if (!context.isPlatformOwner && !context.isLicensingOfficer) {
        throw new Error(
          'withTenantDb(licensing_authority) denied: requires Platform Owner or Licensing Officer role.'
        );
      }
      const userUid = context.userUid?.trim() ?? '';
      if (!userUid) {
        throw new Error('withTenantDb(licensing_authority) requires a non-empty userUid.');
      }
      return {
        currentTenantId: '',
        currentUserUid: userUid,
        isPlatformOwner: context.isPlatformOwner ? 'true' : 'false',
        isLicensingAuthority: 'true',
        authSyncActive: 'false',
        publicInquiryInsert: 'false',
      };
    }

    case 'licensing_runtime': {
      return {
        currentTenantId: '',
        currentUserUid: context.userUid?.trim() || 'licensing-runtime',
        isPlatformOwner: 'false',
        isLicensingAuthority: 'true',
        authSyncActive: 'false',
        publicInquiryInsert: 'false',
      };
    }

    case 'auth_lookup': {
      const userUid = context.userUid?.trim() ?? '';
      if (!userUid) {
        throw new Error('withTenantDb(auth_lookup) requires a non-empty userUid.');
      }
      return {
        currentTenantId: '',
        currentUserUid: userUid,
        isPlatformOwner: 'false',
        isLicensingAuthority: 'false',
        authSyncActive: 'true',
        publicInquiryInsert: 'false',
      };
    }

    case 'public_inquiry': {
      return {
        currentTenantId: '',
        currentUserUid: 'public-inquiry',
        isPlatformOwner: 'false',
        isLicensingAuthority: 'false',
        authSyncActive: 'false',
        publicInquiryInsert: 'true',
      };
    }

    case 'public_catalog': {
      return {
        currentTenantId: '',
        currentUserUid: 'public-catalog',
        isPlatformOwner: 'false',
        isLicensingAuthority: 'false',
        authSyncActive: 'false',
        publicInquiryInsert: 'false',
      };
    }

    case 'system_seed': {
      if (context.isPlatformOwner !== true) {
        throw new Error('withTenantDb(system_seed) denied: explicit system authority required.');
      }
      return {
        currentTenantId: '',
        currentUserUid: context.userUid?.trim() || 'system-seed',
        isPlatformOwner: 'true',
        isLicensingAuthority: 'true',
        authSyncActive: 'false',
        publicInquiryInsert: 'false',
      };
    }
  }
}

export function resolveSignedTxContextParams(
  context: TenantDbContext,
  secret: string,
  nowEpoch: number = Math.floor(Date.now() / 1000),
  nonce: string = crypto.randomBytes(16).toString('hex')
): SignedTxContextParams {
  if (!secret || secret.length < 32) {
    throw new Error('Signed RLS context requires a >= 32 character secret.');
  }
  if (!SIGNED_NONCE_REGEX.test(nonce)) {
    throw new Error('Signed RLS context nonce must be 16 bytes encoded as 32 lowercase hexadecimal characters.');
  }
  const validated = resolvePgLocalSettings(context);
  const canonical = `${context.mode}|${validated.currentTenantId}|${validated.currentUserUid}|${nowEpoch}|${nonce}`;
  const signature = crypto.createHmac('sha256', secret).update(canonical, 'utf8').digest('hex');

  return {
    mode: context.mode,
    tenantId: validated.currentTenantId,
    userUid: validated.currentUserUid,
    issuedAtEpoch: nowEpoch,
    nonce,
    signature,
  };
}

export function signUserSyncPayload(
  input: { uid: string; email: string; displayName: string | null; grantOwner: boolean },
  secret: string,
  nowEpoch: number = Math.floor(Date.now() / 1000),
  nonce: string = crypto.randomBytes(16).toString('hex')
): { issuedAtEpoch: number; nonce: string; signature: string } {
  if (!secret || secret.length < 32) {
    throw new Error('Signed user sync requires a >= 32 character secret.');
  }
  if (!SIGNED_NONCE_REGEX.test(nonce)) {
    throw new Error('User sync nonce must be 16 bytes encoded as 32 lowercase hexadecimal characters.');
  }
  const uid = input.uid;
  const email = input.email;
  const displayName = input.displayName ?? '';
  if (!uid.trim() || !email.trim()) {
    throw new Error('User sync requires non-empty uid and email.');
  }
  // Length-prefix UTF-8 byte counts so delimiter characters in display names cannot
  // create ambiguous canonical payloads. SQL uses octet_length(convert_to(..., 'UTF8')).
  const canonical = [
    'sync_user',
    `${Buffer.byteLength(uid, 'utf8')}:${uid}`,
    `${Buffer.byteLength(email, 'utf8')}:${email}`,
    `${Buffer.byteLength(displayName, 'utf8')}:${displayName}`,
    input.grantOwner ? 'true' : 'false',
    String(nowEpoch),
    nonce,
  ].join('|');
  const signature = crypto.createHmac('sha256', secret).update(canonical, 'utf8').digest('hex');
  return { issuedAtEpoch: nowEpoch, nonce, signature };
}

/**
 * Executes database operations inside an explicit PostgreSQL transaction.
 *
 * When SAMGROVE_RLS_ENFORCED=true (or signedContext option is passed), binds context
 * via HMAC-SHA256 + standalone committed single-use nonce claim before the transaction, followed by DB-truth verification inside
 * `samgrove_security.authorize_tx_context(...)` (never trusting raw `app.*` GUCs).
 *
 * When running against an un-migrated development DB (`SAMGROVE_RLS_ENFORCED` unset),
 * executes inside an explicit transaction with transaction-local GUCs so local
 * non-RLS dev endpoints continue working without altering live `public.*` tables.
 */
export async function withTenantDb<T>(
  context: TenantDbContext,
  callback: (tx: SchemaTransaction) => Promise<T>,
  executorOrOptions?: SchemaDatabase | WithTenantDbOptions
): Promise<T> {
  const options: WithTenantDbOptions =
    executorOrOptions && 'transaction' in executorOrOptions
      ? { executor: executorOrOptions }
      : (executorOrOptions as WithTenantDbOptions | undefined) ?? {};

  const targetDb = options.executor ?? defaultExecutor;
  if (!targetDb) {
    throw new Error('Database executor is not initialized.');
  }

  const signedCfg: SignedContextOptions | undefined =
    options.signedContext ??
    (isSignedRlsEnforced() ? { secret: getRlsContextSecret() } : undefined);

  if (signedCfg) {
    const signed = resolveSignedTxContextParams(
      context,
      signedCfg.secret,
      signedCfg.nowEpoch,
      signedCfg.nonce
    );
    const fnName = signedCfg.authorizeFunction ?? 'samgrove_security.authorize_tx_context';
    if (!/^(samgrove_security|pg_temp)\.[a-z_][a-z0-9_]*$/i.test(fnName)) {
      throw new Error(`Invalid authorize function identifier: ${fnName}`);
    }

    // Consume the signed nonce in a standalone autocommit statement before opening
    // the protected transaction. A later business-transaction rollback cannot
    // roll back the replay-protection claim.
    const claimNonce = options.claimNonce ?? defaultSignedContextNonceClaimer;
    if (!claimNonce) {
      throw new Error('Signed RLS context requires a registered standalone nonce claimer.');
    }
    await claimNonce(signed);
    return targetDb.transaction(async (tx) => {
      await tx.execute(
        sql`SELECT ${sql.raw(fnName)}(${signed.mode}, ${signed.tenantId}, ${signed.userUid}, ${signed.issuedAtEpoch}::bigint, ${signed.nonce}, ${signed.signature})`
      );
      return txStorage.run(tx, () => callback(tx));
    });
  }

  const settings = resolvePgLocalSettings(context);
  return targetDb.transaction(async (tx) => {
    await tx.execute(sql`
      SELECT
        set_config('app.current_tenant_id', ${settings.currentTenantId}, true),
        set_config('app.current_user_uid', ${settings.currentUserUid}, true),
        set_config('app.is_platform_owner', ${settings.isPlatformOwner}, true),
        set_config('app.is_licensing_authority', ${settings.isLicensingAuthority}, true),
        set_config('app.auth_sync_active', ${settings.authSyncActive}, true),
        set_config('app.public_inquiry_insert', ${settings.publicInquiryInsert}, true)
    `);

    return txStorage.run(tx, () => callback(tx));
  });
}
