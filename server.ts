import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import cors from 'cors';
import 'dotenv/config';
import { apiRouter } from './src/server/routes.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Cloud Run injects PORT. Keep 3000 as the local-development fallback.
const PORT = Number(process.env.PORT ?? 3000);
const isProduction = process.env.NODE_ENV === 'production';

async function createServer() {
  const app = express();
  app.set('trust proxy', true);

  app.use(
    cors({
      origin: (origin, callback) => {
        // Allow same-origin requests and AI Studio iframe hosts; never wildcard with credentials
        callback(null, origin ?? true);
      },
      credentials: false,
    })
  );
  app.use(express.json({ limit: '1mb' }));

  app.use('/api', apiRouter);

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SAMGROVE full-stack server listening on port ${PORT}`);
  });
}

createServer().catch((err) => {
  console.error('Failed to start SAMGROVE server:', err);
  process.exit(1);
});
