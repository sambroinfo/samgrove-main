import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildDrizzleDbCredentials,
  buildRuntimePoolConfig,
  loadSupabasePgConnection,
} from '../db/connectionConfig.ts';

const TEST_CA = [
  '-----BEGIN CERTIFICATE-----',
  'VEVTVF9DQV9DRVJUSUZJQ0FURQ==',
  '-----END CERTIFICATE-----',
].join('\n');

function withTempCa(run: (directory: string, caPath: string) => void) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'samgrove-db-config-'));
  const caPath = path.join(directory, 'supabase-root-ca.crt');
  fs.writeFileSync(caPath, TEST_CA, 'utf8');
  try {
    run(directory, caPath);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

test('Supabase connection parses encoded credentials and pins verified CA TLS', () => {
  withTempCa((directory, caPath) => {
    const connection = loadSupabasePgConnection(
      'postgresql://samgrove_app_runtime:pa%40ss%23word@aws-1-ap-southeast-1.pooler.supabase.com:5432/postgres?sslmode=require&sslrootcert=ignored',
      caPath,
      directory
    );

    assert.equal(connection.host, 'aws-1-ap-southeast-1.pooler.supabase.com');
    assert.equal(connection.port, 5432);
    assert.equal(connection.user, 'samgrove_app_runtime');
    assert.equal(connection.password, 'pa@ss#word');
    assert.equal(connection.database, 'postgres');
    assert.equal(new URL(connection.connectionString).searchParams.has('sslmode'), false);
    assert.equal(new URL(connection.connectionString).searchParams.has('sslrootcert'), false);
    assert.equal(connection.ssl.rejectUnauthorized, true);
    assert.equal(connection.ssl.ca, TEST_CA);
  });
});

test('Supabase connection rejects missing or non-PEM CA configuration', () => {
  assert.throws(
    () =>
      loadSupabasePgConnection(
        'postgresql://runtime:password@db.example.supabase.co:5432/postgres',
        undefined
      ),
    /DATABASE_SSL_CA_PATH is required/
  );

  withTempCa((directory, caPath) => {
    fs.writeFileSync(caPath, 'not a certificate', 'utf8');
    assert.throws(
      () =>
        loadSupabasePgConnection(
          'postgresql://runtime:password@db.example.supabase.co:5432/postgres',
          caPath,
          directory
        ),
      /PEM-encoded X.509 certificate/
    );
  });
});

test('Application runtime refuses migration/admin URLs and Supabase legacy admin fallback', () => {
  assert.throws(
    () =>
      buildRuntimePoolConfig({
        DATABASE_URL: 'postgresql://postgres:admin@db.example.supabase.co:5432/postgres',
      }),
    /must not use the administrative DATABASE_URL/
  );

  assert.throws(
    () =>
      buildRuntimePoolConfig({
        SQL_HOST: 'aws-1-ap-southeast-1.pooler.supabase.com',
        SQL_USER: 'postgres.projectref',
        SQL_PASSWORD: 'admin-password',
        SQL_DB_NAME: 'postgres',
      }),
    /dedicated NOBYPASSRLS runtime role/
  );
});

test('Application runtime rejects Supabase admin and service roles even when placed in DATABASE_RUNTIME_URL', () => {
  withTempCa((directory, caPath) => {
    for (const username of ['postgres.projectref', 'service_role.projectref', 'authenticated.projectref']) {
      assert.throws(
        () =>
          buildRuntimePoolConfig(
            {
              DATABASE_RUNTIME_URL: `postgresql://${username}:admin-password@aws-1-ap-southeast-1.pooler.supabase.com:5432/postgres`,
              DATABASE_SSL_CA_PATH: caPath,
            },
            directory
          ),
        /must authenticate as samgrove_app_runtime/
      );
    }
  });
});

test('Application runtime accepts only the dedicated runtime URL with verified TLS', () => {
  withTempCa((directory, caPath) => {
    const config = buildRuntimePoolConfig(
      {
        DATABASE_RUNTIME_URL:
          'postgresql://samgrove_app_runtime.projectref:runtime%40password@aws-1-ap-southeast-1.pooler.supabase.com:5432/postgres?sslmode=require',
        DATABASE_SSL_CA_PATH: caPath,
      },
      directory
    );

    assert.equal(config.max, 10);
    assert.equal(config.connectionTimeoutMillis, 15000);
    assert.equal(config.ssl && typeof config.ssl === 'object' && config.ssl.rejectUnauthorized, true);
    assert.equal(
      new URL(config.connectionString as string).username,
      'samgrove_app_runtime.projectref'
    );
  });
});

test('Drizzle Kit uses a separate migration URL and verified CA TLS', () => {
  withTempCa((directory, caPath) => {
    const credentials = buildDrizzleDbCredentials(
      {
        DATABASE_MIGRATION_URL:
          'postgresql://postgres.projectref:admin%40password@aws-1-ap-southeast-1.pooler.supabase.com:5432/postgres',
        DATABASE_RUNTIME_URL:
          'postgresql://samgrove_app_runtime.projectref:runtime%40password@aws-1-ap-southeast-1.pooler.supabase.com:5432/postgres',
        DATABASE_SSL_CA_PATH: caPath,
      },
      directory
    );

    assert.equal(credentials.host, 'aws-1-ap-southeast-1.pooler.supabase.com');
    assert.equal(credentials.user, 'postgres.projectref');
    assert.equal(credentials.password, 'admin@password');
    assert.equal(credentials.database, 'postgres');
    assert.equal(
      credentials.ssl && typeof credentials.ssl === 'object' && credentials.ssl.rejectUnauthorized,
      true
    );
  });
});

test('Drizzle Kit refuses non-postgres identities for migration credentials', () => {
  withTempCa((directory, caPath) => {
    assert.throws(
      () =>
        buildDrizzleDbCredentials(
          {
            DATABASE_MIGRATION_URL:
              'postgresql://samgrove_app_runtime.projectref:runtime-password@aws-1-ap-southeast-1.pooler.supabase.com:5432/postgres',
            DATABASE_SSL_CA_PATH: caPath,
          },
          directory
        ),
      /must authenticate as the Supabase postgres migration role/
    );
  });
});

test('Drizzle Kit refuses to use the application runtime URL as migration credentials', () => {
  assert.throws(
    () =>
      buildDrizzleDbCredentials({
        DATABASE_RUNTIME_URL:
          'postgresql://samgrove_app_runtime:runtime-password@db.example.supabase.co:5432/postgres',
      }),
    /Set DATABASE_MIGRATION_URL/
  );
});
