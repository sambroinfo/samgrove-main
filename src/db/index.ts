import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema.ts';
import { buildRuntimePoolConfig } from './connectionConfig.ts';
import {
  getDb,
  isInsideTenantDbTransaction,
  isSignedRlsEnforced,
  registerDefaultDbExecutor,
  registerSignedContextNonceClaimer,
  withTenantDb,
  type TenantDbContext,
  type WithTenantDbOptions,
} from './tenantDb.ts';

declare global {
  var _postgresPool: Pool | undefined;
}

export const createPool = () => {
  if (!global._postgresPool) {
    global._postgresPool = new Pool(buildRuntimePoolConfig());

    global._postgresPool.on('error', (err) => {
      console.error('Unexpected error on idle SQL pool client:', err);
    });
  }
  return global._postgresPool;
};

const pool = createPool();
export const db = drizzle(pool, { schema });
registerDefaultDbExecutor(db);
registerSignedContextNonceClaimer(async (signed) => {
  await pool.query(
    "SELECT samgrove_security.claim_tx_context_nonce($1::text, $2::text, $3::text, $4::bigint, $5::text, $6::text)",
    [signed.mode, signed.tenantId, signed.userUid, signed.issuedAtEpoch, signed.nonce, signed.signature]
  );
});

export { pool, getDb, withTenantDb, isInsideTenantDbTransaction, isSignedRlsEnforced };
export type { TenantDbContext, WithTenantDbOptions };
