import fs from 'node:fs';
import path from 'node:path';
import type { ConnectionOptions } from 'node:tls';
import type { PoolConfig } from 'pg';

export interface SupabasePgConnection {
  host: string;
  port: number;
  user: string;
  password: string;
  database: string;
  connectionString: string;
  ssl: ConnectionOptions;
}

type Environment = Record<string, string | undefined>;

const SSL_URL_PARAMETERS = ['sslmode', 'sslrootcert', 'sslcert', 'sslkey', 'sslpassword'];

function resolveCaCertificate(caPathValue: string | undefined, cwd: string): string {
  const caPath = caPathValue?.trim();
  if (!caPath) {
    throw new Error(
      'DATABASE_SSL_CA_PATH is required for Supabase PostgreSQL connections. Configure the downloaded Supabase root CA certificate.'
    );
  }

  const resolvedPath = path.isAbsolute(caPath) ? caPath : path.resolve(cwd, caPath);
  let ca: string;
  try {
    if (!fs.statSync(resolvedPath).isFile()) {
      throw new Error('not a file');
    }
    ca = fs.readFileSync(resolvedPath, 'utf8');
  } catch {
    throw new Error(
      `Unable to read the configured PostgreSQL CA certificate at "${resolvedPath}". Check DATABASE_SSL_CA_PATH.`
    );
  }

  if (!ca.includes('-----BEGIN CERTIFICATE-----') || !ca.includes('-----END CERTIFICATE-----')) {
    throw new Error('DATABASE_SSL_CA_PATH must point to a PEM-encoded X.509 certificate.');
  }

  return ca;
}

/**
 * Parse a Supabase PostgreSQL URL while keeping TLS verification explicit.
 * URL sslmode/sslrootcert parameters are removed because node-postgres URL parsing
 * can override the explicit TLS options supplied alongside connectionString.
 */
export function loadSupabasePgConnection(
  connectionUrl: string,
  caPath: string | undefined,
  cwd: string = process.cwd()
): SupabasePgConnection {
  let parsed: URL;
  try {
    parsed = new URL(connectionUrl);
  } catch {
    throw new Error('The configured PostgreSQL connection URL is invalid.');
  }

  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new Error('The PostgreSQL connection URL must use postgres:// or postgresql://.');
  }

  const host = parsed.hostname;
  const user = decodeURIComponent(parsed.username);
  const password = decodeURIComponent(parsed.password);
  const database = decodeURIComponent(parsed.pathname.replace(/^\\/+/, ''));
  const port = parsed.port ? Number(parsed.port) : 5432;

  if (!host || !user || !password || !database || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('The PostgreSQL connection URL is missing a valid host, user, password, database, or port.');
  }

  for (const parameter of SSL_URL_PARAMETERS) {
    parsed.searchParams.delete(parameter);
  }

  const ca = resolveCaCertificate(caPath, cwd);

  return {
    host,
    port,
    user,
    password,
    database,
    connectionString: parsed.toString(),
    ssl: {
      ca,
      rejectUnauthorized: true,
    },
  };
}

/**
 * Application connections must use the dedicated NOBYPASSRLS runtime login.
 * DATABASE_URL and DATABASE_MIGRATION_URL are migration-only credentials.
 */
export function buildRuntimePoolConfig(
  env: Environment = process.env,
  cwd: string = process.cwd()
): PoolConfig {
  const runtimeUrl = env.DATABASE_RUNTIME_URL?.trim();

  if (runtimeUrl) {
    const connection = loadSupabasePgConnection(runtimeUrl, env.DATABASE_SSL_CA_PATH, cwd);
    const runtimeUser = connection.user.toLowerCase();
    if (runtimeUser !== 'samgrove_app_runtime' && !runtimeUser.startsWith('samgrove_app_runtime.')) {
      throw new Error(
        'DATABASE_RUNTIME_URL must authenticate as samgrove_app_runtime (append the project ref to the username when using Supavisor).'
      );
    }
    return {
      connectionString: connection.connectionString,
      ssl: connection.ssl,
      max: 10,
      connectionTimeoutMillis: 15000,
      application_name: 'samgrove-main',
    };
  }

  if (env.DATABASE_URL?.trim() || env.DATABASE_MIGRATION_URL?.trim()) {
    throw new Error(
      'The application must not use the administrative DATABASE_URL. Configure DATABASE_RUNTIME_URL with the dedicated samgrove_app_runtime login.'
    );
  }

  const host = env.SQL_HOST?.trim();
  if (host && /(?:^|\\.)supabase\\.(?:co|com)$/i.test(host)) {
    throw new Error(
      'Supabase application connections must use DATABASE_RUNTIME_URL with the dedicated NOBYPASSRLS runtime role and verified CA certificate.'
    );
  }

  if (!host || !env.SQL_USER?.trim() || !env.SQL_PASSWORD || !env.SQL_DB_NAME?.trim()) {
    throw new Error(
      'Configure DATABASE_RUNTIME_URL for Supabase, or provide complete legacy SQL_HOST/SQL_USER/SQL_PASSWORD/SQL_DB_NAME settings.'
    );
  }

  return {
    host,
    port: Number(env.SQL_PORT || 5432),
    user: env.SQL_USER,
    password: env.SQL_PASSWORD,
    database: env.SQL_DB_NAME,
    max: 10,
    connectionTimeoutMillis: 15000,
    application_name: 'samgrove-main',
  };
}

/**
 * Drizzle Kit must use a separate migration/admin identity, never the app runtime URL.
 */
export function buildDrizzleDbCredentials(
  env: Environment = process.env,
  cwd: string = process.cwd()
) {
  const migrationUrl = env.DATABASE_MIGRATION_URL?.trim() || env.DATABASE_URL?.trim();

  if (migrationUrl) {
    const connection = loadSupabasePgConnection(migrationUrl, env.DATABASE_SSL_CA_PATH, cwd);
    const migrationUser = connection.user.toLowerCase();
    if (migrationUser !== 'postgres' && !migrationUser.startsWith('postgres.')) {
      throw new Error(
        'DATABASE_MIGRATION_URL must authenticate as the Supabase postgres migration role.'
      );
    }
    return {
      host: connection.host,
      port: connection.port,
      user: connection.user,
      password: connection.password,
      database: connection.database,
      ssl: connection.ssl,
    };
  }

  const host = env.SQL_HOST?.trim();
  const database = env.SQL_DB_NAME?.trim();
  const user = env.SQL_ADMIN_USER?.trim();
  const password = env.SQL_ADMIN_PASSWORD;

  if (!host || !database || !user || !password) {
    throw new Error(
      'Set DATABASE_MIGRATION_URL (or migration-only DATABASE_URL) with DATABASE_SSL_CA_PATH, or configure the legacy SQL_ADMIN_* settings.'
    );
  }

  return {
    host,
    port: Number(env.SQL_PORT || 5432),
    user,
    password,
    database,
    ssl: false,
  };
}
