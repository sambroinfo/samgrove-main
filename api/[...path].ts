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

// Keep liveness independent from database configuration. This endpoint is
// intentionally available even while the Supabase runtime role is being provisioned.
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

app.get(['/api/health', '/health'], health);

async function dispatchApi(req: express.Request, res: express.Response, next: express.NextFunction) {
  try {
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

// The Vercel catch-all can expose the original /api prefix or a stripped path
// depending on the local emulator. Support both while keeping one router.
app.use('/api', dispatchApi);
app.use(dispatchApi);

app.use((error: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error('SAMGROVE API unhandled error:', error);
  if (res.headersSent) return;
  res.status(500).json({ error: 'Internal server error.' });
});

export const config = { maxDuration: 30 };

export default app;
