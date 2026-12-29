import path from 'node:path';

export interface ServerConfig {
  port: number;
  host: string;
  isProduction: boolean;
  sqliteDbPath: string;
  pythonGatewayUrl: string | null;
  pythonGatewayToken: string | null;
  allowedOrigins: string[];
  /**
   * Real authentication / identity provider is NOT configured in Phase 1.
   * External target assessments remain strictly disabled while this is false.
   */
  authConfigured: boolean;
  externalAssessmentsPermitted: boolean;
}

export function loadServerConfig(): ServerConfig {
  const port = Number(process.env.PORT || 3000);
  const rawGateway = (process.env.PYTHON_GATEWAY_URL || '').trim();
  const rawToken = (process.env.PYTHON_GATEWAY_TOKEN || '').trim();
  const rawOrigins = (process.env.ALLOWED_ORIGIN || '').trim();
  const sqliteOverride = (process.env.SQLITE_DB_PATH || '').trim();

  const defaultDbPath = path.resolve(process.cwd(), 'data', 'aegislab.sqlite');

  return {
    port: Number.isFinite(port) && port > 0 ? port : 3000,
    host: '0.0.0.0',
    isProduction: process.env.NODE_ENV === 'production',
    sqliteDbPath: sqliteOverride ? path.resolve(sqliteOverride) : defaultDbPath,
    pythonGatewayUrl: rawGateway ? rawGateway.replace(/\/+$/, '') : null,
    pythonGatewayToken: rawToken || null,
    allowedOrigins: rawOrigins
      ? rawOrigins.split(',').map((item) => item.trim()).filter(Boolean)
      : [],
    authConfigured: false,
    externalAssessmentsPermitted: false,
  };
}
