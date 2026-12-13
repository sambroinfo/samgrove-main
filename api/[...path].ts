import express from 'express';
import { writeFileSync } from 'node:fs';

/**
 * Vercel Node Function adapter for the existing Express API.
 *
 * The runtime role must be the dedicated NOBYPASSRLS samgrove_app_runtime
 * login. Never use the Supabase postgres, service_role, or migration identity.
 */
export default async function handler(req: any, res: any) {
  const databaseUrl = process.env.DATABASE_RUNTIME_URL?.trim();
  const caCertificate = process.env.DATABASE_SSL_CA_CERT?.trim();

  if (!databaseUrl || !caCertificate) {
    res.status(503).json({
      error: 'SAMGROVE database runtime is not provisioned.',
      code: 'DATABASE_RUNTIME_NOT_CONFIGURED',
    });
    return;
  }

  if (!caCertificate.includes('-----BEGIN CERTIFICATE-----') ||
      !caCertificate.includes('-----END CERTIFICATE-----')) {
    res.status(503).json({
      error: 'Supabase PostgreSQL CA certificate is invalid.',
      code: 'DATABASE_CA_INVALID',
    });
    return;
  }

  // The existing database connection module requires a file path. Materialize
  // the Vercel secret into ephemeral /tmp storage; never commit or log the PEM.
  const caPath = '/tmp/samgrove-supabase-root-ca.pem';
  writeFileSync(caPath, caCertificate, { mode: 0o600 });
  process.env.DATABASE_SSL_CA_PATH = caPath;

  try {
    const { apiRouter } = await import('../src/server/routes.ts');
    const app = express();
    app.set('trust proxy', true);
    app.use(express.json({ limit: '1mb' }));
    app.use('/api', apiRouter);
    app(req, res);
  } catch (error) {
    console.error('SAMGROVE API initialization failed:', error);
    if (!res.headersSent) {
      res.status(503).json({
        error: 'SAMGROVE API initialization failed.',
        code: 'API_INITIALIZATION_FAILED',
      });
    }
  }
}
