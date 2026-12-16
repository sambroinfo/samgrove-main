import { Pool, type PoolConfig } from 'pg';
import { drizzle } from 'drizzle-orm/node-postgres';
import * as schema from './schema.ts';

const DISPOSABLE_DATABASE_PREFIX = 'samgrove_rls_rehearsal_';
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

function parseDisposableLocalUrl(value: string | undefined, expectedUser: string, label: string): PoolConfig {
  if (!value) throw new Error(`${label} is required for local app database tests`);
  const url = new URL(value);
  if (url.protocol !== 'postgres:' && url.protocol !== 'postgresql:') {
    throw new Error(`${label} must use PostgreSQL`);
  }
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!LOOPBACK_HOSTS.has(host)) throw new Error(`${label} must point to a loopback host`);
  const database = decodeURIComponent(url.pathname.replace(/^\//, ''));
  if (!database.startsWith(DISPOSABLE_DATABASE_PREFIX)) {
    throw new Error(`${label} database must start with ${DISPOSABLE_DATABASE_PREFIX}`);
  }
  const user = decodeURIComponent(url.username);
  if (user !== expectedUser) throw new Error(`${label} must authenticate as ${expectedUser}`);
  if (!url.password) throw new Error(`${label} must include a password`);
  return {
    host,
    port: url.port ? Number(url.port) : 5432,
    user,
    password: decodeURIComponent(url.password),
    database,
    ssl: false,
    max: 4,
    connectionTimeoutMillis: 10_000,
    application_name: `samgrove-local-test-${label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
  };
}

export function createLocalAppDbTestConnections() {
  if (process.env.SAMGROVE_RUN_APP_DB_TESTS !== 'true') {
    throw new Error('Local app DB tests require SAMGROVE_RUN_APP_DB_TESTS=true');
  }
  const runtimeConfig = parseDisposableLocalUrl(
    process.env.SAMGROVE_APP_TEST_RUNTIME_DATABASE_URL,
    'samgrove_app_runtime',
    'SAMGROVE_APP_TEST_RUNTIME_DATABASE_URL',
  );
  const fixtureConfig = parseDisposableLocalUrl(
    process.env.SAMGROVE_APP_TEST_FIXTURE_DATABASE_URL,
    'postgres',
    'SAMGROVE_APP_TEST_FIXTURE_DATABASE_URL',
  );
  if (runtimeConfig.database !== fixtureConfig.database || runtimeConfig.host !== fixtureConfig.host || runtimeConfig.port !== fixtureConfig.port) {
    throw new Error('Runtime and fixture connections must target the same disposable local database');
  }

  const fixturePool = new Pool(fixtureConfig);
  const fixtureDb = drizzle(fixturePool, { schema });
  const runtimeEnv = {
    SQL_HOST: runtimeConfig.host,
    SQL_PORT: String(runtimeConfig.port),
    SQL_USER: runtimeConfig.user,
    SQL_PASSWORD: runtimeConfig.password,
    SQL_DB_NAME: runtimeConfig.database,
  };
  return { runtimeEnv, fixturePool, fixtureDb };
}
