import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { getAuthPostureLabel, loadServerConfig, validateStartupConfig } from './server/config';
import { listUserTables, openSqliteDatabase } from './server/db/client';
import { runMigrations } from './server/db/migrate';
import { seedDatabase } from './server/db/seed';
import { createApiRouter } from './server/routes/api';
import { PythonGatewayClient } from './server/services/gatewayClient';
import { reconcileOrphanedLocalJobs } from './server/services/jobManager';

async function bootstrapServer() {
  const config = loadServerConfig();
  validateStartupConfig(config);
  for (const warning of config.configWarnings) {
    console.warn(`[AegisLab Security Warning] ${warning}`);
  }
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
  app.set('trust proxy', config.trustProxy);
  // Capture exact raw bytes on webhook intake BEFORE JSON parsing so HMAC verification is exact.
  app.use('/api/cicd/webhooks', express.raw({ type: '*/*', limit: config.webhook.maxPayloadBytes }));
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
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization,X-CSRF-Token');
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
  app.use((err: Error & { type?: string; status?: number }, _req: Request, res: Response, _next: NextFunction) => {
    if (err?.type === 'entity.too.large' || err?.status === 413) {
      res.status(413).json({
        error: 'Request payload exceeds the maximum allowed size.',
        code: 'PAYLOAD_TOO_LARGE',
      });
      return;
    }
    if (err?.type === 'entity.parse.failed') {
      res.status(400).json({
        error: 'Malformed JSON request body.',
        code: 'INVALID_JSON',
      });
      return;
    }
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
        `(${tables.length} SQLite tables, ${migrationResult.totalApplied} migrations applied, ` +
        `authMode=${getAuthPostureLabel(config)}, authEnforced=${config.authEnforced}, ` +
        `authConfigured=${config.authConfigured}, oidcConfigured=${config.oidc.configured}, ` +
        `oidcPartial=${config.oidcPartialConfigured}, devAuthEnabled=${config.devAuthEnabled}, ` +
        `webhookConfigured=${config.webhook.configured}, ` +
        `externalAssessments=${config.externalAssessmentsPermitted ? 'enabled' : 'disabled'}, ` +
        `trustProxy=${String(config.trustProxy)})`,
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
