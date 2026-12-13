import express from 'express';
import { writeFileSync } from 'node:fs';

/**
 * Single Vercel Node Function for all /api/* routes.
 * vercel.json rewrites /api/<path> to /api?path=<path>.
 */
export default async function handler(req, res) {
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

  const caPath = '/tmp/samgrove-supabase-root-ca.pem';
  writeFileSync(caPath, caCertificate, { mode: 0o600 });
  process.env.DATABASE_SSL_CA_PATH = caPath;

  try {
    const routePath = Array.isArray(req.query?.path)
      ? req.query.path.join('/')
      : String(req.query?.path || '');
    const url = new URL(req.url || '/', 'https://vercel.internal');
    url.pathname = '/api/' + routePath.replace(/^\/+/, '');
    url.searchParams.delete('path');
    req.url = url.pathname + url.search;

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
