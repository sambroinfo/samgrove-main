#!/usr/bin/env node
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import pg from 'pg';

const { Client } = pg;

const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost']);
const EXPECTED_STAGING_DB = 'samgrove_rls_staging';
const EXPECTED_ADMIN_USER = 'ai_studio_admin';
const EXPECTED_RUNTIME_ROLE = 'samgrove_app_runtime';
const SCRAM_ITERATIONS = 4096;

/**
 * Generates a PostgreSQL-compatible RFC 5802 SCRAM-SHA-256 password verifier
 * so the plaintext password is never placed into SQL DDL statement text.
 *
 * Format: SCRAM-SHA-256$<iterations>:<salt_b64>$<storedKey_b64>:<serverKey_b64>
 */
export function buildPgScramSha256Verifier(
  plaintextPassword,
  salt = crypto.randomBytes(16),
  iterations = SCRAM_ITERATIONS
) {
  if (typeof plaintextPassword !== 'string' || plaintextPassword.length < 24) {
    throw new Error('Runtime password must be at least 24 characters.');
  }
  // Ensure ASCII-only input here so SASLprep normalization is an exact identity.
  if (!/^[\x21-\x7e]+$/.test(plaintextPassword)) {
    throw new Error('Runtime password must contain printable non-whitespace ASCII characters only.');
  }
  if (!Buffer.isBuffer(salt) || salt.length < 16) {
    throw new Error('SCRAM salt must be at least 16 bytes.');
  }
  if (!Number.isInteger(iterations) || iterations < 4096) {
    throw new Error('SCRAM iteration count must be >= 4096.');
  }

  const passwordBuf = Buffer.from(plaintextPassword, 'utf8');
  const saltedPassword = crypto.pbkdf2Sync(passwordBuf, salt, iterations, 32, 'sha256');
  let clientKey;
  let storedKey;
  let serverKey;
  try {
    clientKey = crypto.createHmac('sha256', saltedPassword).update('Client Key').digest();
    storedKey = crypto.createHash('sha256').update(clientKey).digest();
    serverKey = crypto.createHmac('sha256', saltedPassword).update('Server Key').digest();

    const verifier = `SCRAM-SHA-256$${iterations}:${salt.toString('base64')}$${storedKey.toString('base64')}:${serverKey.toString('base64')}`;
    assert.match(
      verifier,
      /^SCRAM-SHA-256\$\d+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/,
      'Generated SCRAM-SHA-256 verifier failed strict format check.'
    );
    return verifier;
  } finally {
    passwordBuf.fill(0);
    saltedPassword.fill(0);
    clientKey?.fill(0);
    storedKey?.fill(0);
    serverKey?.fill(0);
  }
}

function redactSecrets(message, secrets) {
  let sanitized = message;
  for (const value of secrets) {
    if (typeof value === 'string' && value.length > 0) {
      sanitized = sanitized.split(value).join('[REDACTED]');
    }
  }
  return sanitized;
}

function getValidatedAdminConnectionConfig() {
  const host = (process.env.SQL_HOST || process.env.PGHOST || '').trim();
  const portRaw = (process.env.SQL_PORT || process.env.PGPORT || '5432').trim();
  const database = (process.env.SQL_DB_NAME || '').trim();
  const user = (process.env.SQL_USER || '').trim();
  const password = process.env.SQL_PASSWORD || process.env.PGPASSWORD || '';

  if (!ALLOWED_LOOPBACK_HOSTS.has(host)) {
    throw new Error(`ABORT: SQL_HOST/PGHOST must be loopback (127.0.0.1 or localhost), got "${host}".`);
  }
  const port = Number.parseInt(portRaw, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`ABORT: Invalid port "${portRaw}".`);
  }
  if (database !== EXPECTED_STAGING_DB) {
    throw new Error(`ABORT: SQL_DB_NAME must be "${EXPECTED_STAGING_DB}", got "${database}".`);
  }
  if (user !== EXPECTED_ADMIN_USER) {
    throw new Error(`ABORT: SQL_USER must be "${EXPECTED_ADMIN_USER}", got "${user}".`);
  }
  if (!password) {
    throw new Error('ABORT: SQL_PASSWORD (or PGPASSWORD) is required.');
  }

  return { host, port, database, user, password, connectionTimeoutMillis: 15000 };
}

async function assertConnectedToStagingAsAdmin(client) {
  const { rows } = await client.query(
    'SELECT current_database() AS db_name, current_user AS user_name'
  );
  const row = rows[0];
  if (!row || row.db_name !== EXPECTED_STAGING_DB) {
    throw new Error(
      `ABORT: Server reported current_database()="${row?.db_name}", expected "${EXPECTED_STAGING_DB}".`
    );
  }
  if (row.user_name !== EXPECTED_ADMIN_USER) {
    throw new Error(
      `ABORT: Server reported current_user="${row?.user_name}", expected "${EXPECTED_ADMIN_USER}".`
    );
  }
  return row;
}

async function seedHmacSecret() {
  const secret = (process.env.STAGING_RLS_SECRET || '').trim();
  if (!/^[0-9a-f]{64}$/.test(secret)) {
    throw new Error('ABORT: STAGING_RLS_SECRET must be a 64-character lowercase hex string.');
  }

  const config = getValidatedAdminConnectionConfig();
  const client = new Client(config);
  await client.connect();
  try {
    await client.query('BEGIN');
    await assertConnectedToStagingAsAdmin(client);

    // Use extended query protocol ($1) so the secret is NOT embedded in SQL statement text.
    // Note: Server-side parameter logging (pgaudit.log_parameter, log_statement='mod'|'all',
    // log_min_duration_statement, or error detail logs) must still be verified disabled/non-prod.
    await client.query(
      `INSERT INTO samgrove_security.signing_secrets (id, hmac_secret)
       VALUES (1, $1)
       ON CONFLICT (id) DO UPDATE
         SET hmac_secret = EXCLUDED.hmac_secret,
             rotated_at = now()`,
      [secret]
    );

    const verify = await client.query(
      'SELECT id, length(hmac_secret) AS secret_length, rotated_at FROM samgrove_security.signing_secrets WHERE id = 1'
    );
    await client.query('COMMIT');

    const info = verify.rows[0];
    if (!info || Number(info.secret_length) !== 64) {
      throw new Error('Verification failed: samgrove_security.signing_secrets row invalid.');
    }

    console.log(
      JSON.stringify({
        status: 'OK',
        operation: 'seed-hmac-secret',
        database: EXPECTED_STAGING_DB,
        secretId: info.id,
        secretLength: Number(info.secret_length),
        rotatedAt: info.rotated_at,
      })
    );
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Ignore rollback failure on broken connection
    }
    const safeMsg = err instanceof Error ? err.message : 'seed-hmac-secret failed';
    throw new Error(redactSecrets(safeMsg, [secret, config.password]));
  } finally {
    await client.end();
  }
}

async function setRuntimeScramPassword() {
  const runtimePassword = (process.env.STAGING_RUNTIME_PASSWORD || '').trim();
  if (!/^[0-9a-f]{48}$/.test(runtimePassword)) {
    throw new Error('ABORT: STAGING_RUNTIME_PASSWORD must be a 48-character lowercase hex string.');
  }

  let verifier = buildPgScramSha256Verifier(runtimePassword);
  const config = getValidatedAdminConnectionConfig();
  const client = new Client(config);
  await client.connect();
  try {
    await assertConnectedToStagingAsAdmin(client);

    const roleCheck = await client.query(
      `SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication
       FROM pg_roles WHERE rolname = $1`,
      [EXPECTED_RUNTIME_ROLE]
    );
    const role = roleCheck.rows[0];
    if (!role) {
      throw new Error(`ABORT: Role "${EXPECTED_RUNTIME_ROLE}" does not exist. Apply 0002 migration first.`);
    }
    if (role.rolsuper || role.rolbypassrls || role.rolcreatedb || role.rolcreaterole || role.rolreplication) {
      throw new Error(`ABORT: Role "${EXPECTED_RUNTIME_ROLE}" has elevated privileges.`);
    }

    // PostgreSQL DDL (ALTER ROLE) does not support $1 bind parameters, so passing a client-side
    // SCRAM-SHA-256 verifier guarantees the plaintext password never appears in SQL text or logs.
    await client.query(`ALTER ROLE samgrove_app_runtime WITH PASSWORD '${verifier}'`);

    console.log(
      JSON.stringify({
        status: 'OK',
        operation: 'set-runtime-scram-password',
        database: EXPECTED_STAGING_DB,
        role: EXPECTED_RUNTIME_ROLE,
        passwordFormat: 'SCRAM-SHA-256',
        iterations: SCRAM_ITERATIONS,
      })
    );
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : 'set-runtime-scram-password failed';
    throw new Error(redactSecrets(rawMsg, [runtimePassword, verifier, config.password]));
  } finally {
    verifier = '';
    await client.end();
  }
}

function isCliEntrypoint(metaUrl, argvPath) {
  if (!argvPath) return false;
  const targetUrl = pathToFileURL(path.resolve(argvPath)).href;
  return process.platform === 'win32'
    ? metaUrl.toLowerCase() === targetUrl.toLowerCase()
    : metaUrl === targetUrl;
}

const command = process.argv[2];
if (isCliEntrypoint(import.meta.url, process.argv[1])) {
  (async () => {
    if (command === 'seed-hmac-secret') {
      await seedHmacSecret();
    } else if (command === 'set-runtime-scram-password') {
      await setRuntimeScramPassword();
    } else {
      console.error('Usage: node scripts/staging-rls-provision.mjs <seed-hmac-secret|set-runtime-scram-password>');
      process.exit(2);
    }
  })().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
