import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema.ts';
import {
  getDb,
  isInsideTenantDbTransaction,
  isSignedRlsEnforced,
  registerDefaultDbExecutor,
  withTenantDb,
  type TenantDbContext,
  type WithTenantDbOptions,
} from './tenantDb.ts';

declare global {
  var _postgresPool: Pool | undefined;
}

export const createPool = () => {
  if (!global._postgresPool) {
    const connectionString = process.env.DATABASE_URL?.trim();

    if (connectionString) {
      global._postgresPool = new Pool({
        connectionString,
        max: 10,
        connectionTimeoutMillis: 15000,
        application_name: 'samgrove-main',
      });
    } else {
      global._postgresPool = new Pool({
        host: process.env.SQL_HOST,
        port: Number(process.env.SQL_PORT || 5432),
        user: process.env.SQL_USER,
        password: process.env.SQL_PASSWORD,
        database: process.env.SQL_DB_NAME,
        max: 10,
        connectionTimeoutMillis: 15000,
        application_name: 'samgrove-main',
      });
    }

    global._postgresPool.on('error', (err) => {
      console.error('Unexpected error on idle SQL pool client:', err);
    });
  }
  return global._postgresPool;
};

const pool = createPool();
export const db = drizzle(pool, { schema });
registerDefaultDbExecutor(db);

export { pool, getDb, withTenantDb, isInsideTenantDbTransaction, isSignedRlsEnforced };
export type { TenantDbContext, WithTenantDbOptions };
