import express from 'express';
import cors from 'cors';
import type { Router } from 'express';

const app = express();
let apiRouterPromise: Promise<{ apiRouter: Router }> | undefined;

app.set('trust proxy', true);
app.use(
  cors({
    origin: (origin, callback) => callback(null, origin ?? true),
    credentials: false,
  })
);
app.use(express.json({ limit: '1mb' }));

const health = (_req: express.Request, res: express.Response) => {
  const databaseConfigured = Boolean(process.env.DATABASE_RUNTIME_URL?.trim());
  res.status(200).json({
    status: databaseConfigured ? 'ok' : 'degraded',
    api: 'ok',
    database: databaseConfigured ? 'runtime_configured' : 'not_configured',
    brand: 'SAMGROVE',
    parent: 'SR Tech & Communication',
  });
};

async function dispatchApi(req: express.Request, res: express.Response, next: express.NextFunction) {
  try {
    const incoming = new URL(req.url, 'https://vercel.internal');
    const route = incoming.searchParams.get('route') ?? '';
    const forwardedQuery = new URLSearchParams(incoming.searchParams);
    forwardedQuery.delete('route');

    if (route === 'health') {
      health(req, res);
      return;
    }

    const normalizedPath = route
      .split('/')
      .filter(Boolean)
      .map((segment) => encodeURIComponent(decodeURIComponent(segment)))
      .join('/');
    req.url = '/' + normalizedPath + (forwardedQuery.size ? '?' + forwardedQuery.toString() : '');

    apiRouterPromise ??= import('../src/server/routes.ts');
    const { apiRouter } = await apiRouterPromise;
    apiRouter(req, res, next);
  } catch (error) {
    console.error('SAMGROVE API initialization failed:', error);
    res.status(503).json({
      error: 'The SAMGROVE API database runtime is not configured or unavailable.',
      code: 'DATABASE_RUNTIME_NOT_CONFIGURED',
    });
  }
}

// Rewrites send /api/* to /api/handler?route=*. Mount both forms so the
// handler also works in local emulators that strip the /api prefix.
app.use('/api', dispatchApi);
app.use(dispatchApi);

app.use((error: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error('SAMGROVE API unhandled error:', error);
  if (res.headersSent) return;
  res.status(500).json({ error: 'Internal server error.' });
});

export const config = { maxDuration: 30 };

export default app;
