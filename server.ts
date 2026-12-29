import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { loadServerConfig } from './server/config';
import { listUserTables, openSqliteDatabase } from './server/db/client';
import { runMigrations } from './server/db/migrate';
import { seedDatabase } from './server/db/seed';
import { createApiRouter } from './server/routes/api';
import { PythonGatewayClient } from './server/services/gatewayClient';
import { reconcileOrphanedLocalJobs } from './server/services/jobManager';

async function bootstrapServer() {
  const config = loadServerConfig();
  const connection = openSqliteDatabase(config.sqliteDbPath);
  const migrationResult = runMigrations(connection.db);
  seedDatabase(connection.db);
  const reconciledJobs = reconcileOrphanedLocalJobs(connection.db);
  if (reconciledJobs > 0) {
    console.log(`AegisLab startup reconciled ${reconciledJobs} orphaned job(s) to failed (SERVER_RESTARTED).`);
  }
  const tables = listUserTables(connection.db);
  const gateway = new PythonGatewayClient(config);

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  // Minimal security headers without blocking iframe preview rendering
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Restrict CORS only when ALLOWED_ORIGIN is explicitly configured (never wildcard)
  app.use('/api', (req, res, next) => {
    const origin = req.headers.origin;
    if (origin && config.allowedOrigins.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
    }
    next();
  });

  app.use('/api', createApiRouter(connection.db, config, gateway));

  // Unmatched API route returns structured JSON 404 (never falls through to index.html)
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API route not found.', code: 'NOT_FOUND' });
  });

  // Error handler preventing stack leaks to clients
  app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
    console.error('[AegisLab API Error]', err.message);
    res.status(500).json({ error: 'Unexpected server error.', code: 'INTERNAL_ERROR' });
  });

  if (!config.isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  const server = app.listen(config.port, config.host, () => {
    console.log(
      `AegisLab Unified server listening on http://${config.host}:${config.port} ` +
        `(${tables.length} SQLite tables, ${migrationResult.totalApplied} migrations applied, auth=${config.authConfigured ? 'configured' : 'local_demo_only'})`,
    );
  });

  const shutdown = () => {
    server.close(() => {
      connection.close();
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

bootstrapServer().catch((error) => {
  console.error('Failed to start AegisLab Unified server:', error);
  process.exit(1);
});
