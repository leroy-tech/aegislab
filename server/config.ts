import { isIP } from 'node:net';
import path from 'node:path';

export interface OidcConfig {
  issuerUrl: string | null;
  clientId: string | null;
  clientSecret: string | null;
  redirectUri: string | null;
  configured: boolean;
}

export interface WebhookSecurityConfig {
  enabled: boolean;
  hmacSecret: string | null;
  maxSkewSeconds: number;
  maxPayloadBytes: number;
  configured: boolean;
}

export type TrustProxyConfigValue = false | number | string[];

export interface TrustProxyParseResult {
  value: TrustProxyConfigValue;
  invalidReason: string | null;
}

/**
 * Supported TRUST_PROXY values:
 * - Unset, "false", "0", or "off": disabled (safe default)
 * - Integer "1".."10": exact trusted reverse-proxy hop count
 * - Express named presets: "loopback", "linklocal", "uniquelocal"
 * - Comma-separated IPv4/IPv6 addresses or CIDR blocks (validated prefix lengths)
 *
 * Explicitly rejects "true" (arbitrary hop trust) and any unrecognized strings.
 */
const ALLOWED_TRUST_PROXY_PRESETS = new Set(['loopback', 'linklocal', 'uniquelocal']);

function isValidIpOrCidr(entry: string): boolean {
  const parts = entry.split('/');
  if (parts.length > 2) return false;
  const ip = parts[0].trim();
  const version = isIP(ip);
  if (version === 0) return false;
  if (parts.length === 1) return true;
  const prefixRaw = parts[1].trim();
  if (!/^\d{1,3}$/.test(prefixRaw)) return false;
  const prefix = Number(prefixRaw);
  if (version === 4) return prefix >= 0 && prefix <= 32;
  if (version === 6) return prefix >= 0 && prefix <= 128;
  return false;
}

export function parseTrustProxyConfig(raw: string | undefined): TrustProxyParseResult {
  const trimmed = (raw ?? '').trim();
  const normalized = trimmed.toLowerCase();
  if (!normalized || normalized === 'false' || normalized === '0' || normalized === 'off') {
    return { value: false, invalidReason: null };
  }
  if (normalized === 'true') {
    return {
      value: false,
      invalidReason:
        'TRUST_PROXY=true is forbidden because it trusts arbitrary proxy hops. Specify an exact hop count (1-10), named subnet preset (loopback, linklocal, uniquelocal), or validated IP/CIDR list.',
    };
  }
  if (/^\d+$/.test(normalized)) {
    const hops = Number(normalized);
    if (Number.isInteger(hops) && hops >= 1 && hops <= 10) {
      return { value: hops, invalidReason: null };
    }
    return {
      value: false,
      invalidReason: `Invalid TRUST_PROXY hop count "${trimmed}". Allowed range is 1-10.`,
    };
  }

  const entries = trimmed.split(',').map((item) => item.trim()).filter(Boolean);
  if (entries.length === 0) {
    return { value: false, invalidReason: `Invalid empty TRUST_PROXY value "${trimmed}".` };
  }
  const normalizedEntries: string[] = [];
  for (const entry of entries) {
    const lower = entry.toLowerCase();
    if (ALLOWED_TRUST_PROXY_PRESETS.has(lower)) {
      normalizedEntries.push(lower);
    } else if (isValidIpOrCidr(entry)) {
      normalizedEntries.push(entry);
    } else {
      return {
        value: false,
        invalidReason: `Invalid TRUST_PROXY entry "${entry}". Use false, 1-10, loopback/linklocal/uniquelocal, or valid IP/CIDR addresses.`,
      };
    }
  }
  return { value: normalizedEntries, invalidReason: null };
}

export function parseTrustProxySetting(raw: string | undefined): TrustProxyConfigValue {
  return parseTrustProxyConfig(raw).value;
}

export interface ServerConfig {
  port: number;
  host: string;
  isProduction: boolean;
  trustProxy: TrustProxyConfigValue;
  trustProxyInvalidReason: string | null;
  sqliteDbPath: string;
  pythonGatewayUrl: string | null;
  pythonGatewayToken: string | null;
  allowedOrigins: string[];
  /**
   * Real identity provider verification is NOT configured until OIDC credentials
   * are supplied AND verified. Remains false until real verification succeeds.
   */
  authConfigured: boolean;
  authEnforced: boolean;
  devAuthEnabled: boolean;
  devAuthAllowedWorkspaceIds: string[];
  oidcPartialConfigured: boolean;
  webhookInvalidConfigReason: string | null;
  configWarnings: string[];
  configFatalErrors: string[];
  sessionTtlMinutes: number;
  oidc: OidcConfig;
  webhook: WebhookSecurityConfig;
  /**
   * External target assessments remain strictly disabled in Phase 3.2.
   */
  externalAssessmentsPermitted: boolean;
}

export function loadServerConfig(): ServerConfig {
  const port = Number(process.env.PORT || 3000);
  const isProduction = process.env.NODE_ENV === 'production';
  const trustProxyParsed = parseTrustProxyConfig(process.env.TRUST_PROXY);
  const rawGateway = (process.env.PYTHON_GATEWAY_URL || '').trim();
  const rawToken = (process.env.PYTHON_GATEWAY_TOKEN || '').trim();
  const rawOrigins = (process.env.ALLOWED_ORIGIN || '').trim();
  const sqliteOverride = (process.env.SQLITE_DB_PATH || '').trim();

  const oidcIssuer = (process.env.OIDC_ISSUER_URL || '').trim() || null;
  const oidcClientId = (process.env.OIDC_CLIENT_ID || '').trim() || null;
  const oidcClientSecret = (process.env.OIDC_CLIENT_SECRET || '').trim() || null;
  const oidcRedirectUri = (process.env.OIDC_REDIRECT_URI || '').trim() || null;
  const oidcSetCount = [oidcIssuer, oidcClientId, oidcClientSecret, oidcRedirectUri].filter(Boolean).length;
  const oidcHasAllEnv = oidcSetCount === 4;
  const oidcPartialConfigured = oidcSetCount > 0 && oidcSetCount < 4;

  // Never enable dev-auth in production under any circumstance.
  const devAuthRequested = process.env.ENABLE_DEV_AUTH === 'true';
  const devAuthEnabled = !isProduction && devAuthRequested;
  const rawDevWorkspaces = (process.env.DEV_AUTH_ALLOWED_WORKSPACES || '').trim();
  const devAuthAllowedWorkspaceIds = rawDevWorkspaces
    ? Array.from(new Set(rawDevWorkspaces.split(',').map((item) => item.trim()).filter(Boolean)))
    : ['ws-default'];
  const authRequiredEnv = process.env.AUTH_REQUIRED === 'true';

  const ttlRaw = Number(process.env.SESSION_TTL_MINUTES || 480);
  const sessionTtlMinutes = Number.isFinite(ttlRaw) && ttlRaw >= 5 && ttlRaw <= 1440 ? ttlRaw : 480;

  const webhookSecret = (process.env.WEBHOOK_HMAC_SECRET || '').trim() || null;
  const webhookEnabledFlag = process.env.WEBHOOK_ENABLED === 'true';
  const webhookSkewRaw = Number(process.env.WEBHOOK_MAX_SKEW_SECONDS || 300);
  const webhookMaxSkewSeconds =
    Number.isFinite(webhookSkewRaw) && webhookSkewRaw >= 30 && webhookSkewRaw <= 900
      ? webhookSkewRaw
      : 300;

  let webhookInvalidConfigReason: string | null = null;
  if (webhookEnabledFlag) {
    if (!webhookSecret) {
      webhookInvalidConfigReason = 'WEBHOOK_ENABLED=true but WEBHOOK_HMAC_SECRET is missing.';
    } else if (webhookSecret.length < 32) {
      webhookInvalidConfigReason =
        'WEBHOOK_ENABLED=true but WEBHOOK_HMAC_SECRET is shorter than the required 32 characters.';
    }
  } else if (webhookSecret && webhookSecret.length < 32) {
    webhookInvalidConfigReason =
      'WEBHOOK_HMAC_SECRET is set but shorter than the required 32 characters.';
  }

  const webhookConfigured = Boolean(
    webhookEnabledFlag && webhookSecret && webhookSecret.length >= 32,
  );

  const configWarnings: string[] = [];
  const configFatalErrors: string[] = [];

  if (trustProxyParsed.invalidReason) {
    configFatalErrors.push(trustProxyParsed.invalidReason);
  }
  if (isProduction && devAuthRequested) {
    configWarnings.push(
      'ENABLE_DEV_AUTH=true was ignored because NODE_ENV=production strictly forbids development authentication.',
    );
  }
  if (oidcPartialConfigured) {
    const message =
      'Partial OIDC configuration detected: supply all four of OIDC_ISSUER_URL, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, and OIDC_REDIRECT_URI or leave all blank.';
    if (isProduction) {
      configFatalErrors.push(message);
    } else {
      configWarnings.push(message);
    }
  }
  if (oidcHasAllEnv) {
    configWarnings.push(
      'OIDC environment variables are present, but auth.configured remains false until callback exchange, JWKS verification, and live IdP verification are implemented.',
    );
  }
  if (webhookInvalidConfigReason) {
    if (isProduction) {
      configFatalErrors.push(webhookInvalidConfigReason);
    } else {
      configWarnings.push(webhookInvalidConfigReason);
    }
  }
  if (isProduction && !oidcHasAllEnv && !oidcPartialConfigured) {
    configWarnings.push(
      'Production started with no OIDC identity provider configured. authEnforced is true so protected API routes fail closed with 401.',
    );
  }

  const defaultDbPath = path.resolve(process.cwd(), 'data', 'aegislab.sqlite');

  return {
    port: Number.isFinite(port) && port > 0 ? port : 3000,
    host: '0.0.0.0',
    isProduction,
    trustProxy: trustProxyParsed.value,
    trustProxyInvalidReason: trustProxyParsed.invalidReason,
    sqliteDbPath: sqliteOverride ? path.resolve(sqliteOverride) : defaultDbPath,
    pythonGatewayUrl: rawGateway ? rawGateway.replace(/\/+$/, '') : null,
    pythonGatewayToken: rawToken || null,
    allowedOrigins: rawOrigins
      ? rawOrigins.split(',').map((item) => item.trim()).filter(Boolean)
      : [],
    // Remains strictly false until a real OIDC provider is configured AND live-verified.
    authConfigured: false,
    // Production and partial/complete OIDC config ALWAYS enforce authentication fail-closed.
    authEnforced: isProduction || authRequiredEnv || oidcHasAllEnv || oidcPartialConfigured,
    devAuthEnabled,
    devAuthAllowedWorkspaceIds,
    oidcPartialConfigured,
    webhookInvalidConfigReason,
    configWarnings,
    configFatalErrors,
    sessionTtlMinutes,
    oidc: {
      issuerUrl: oidcIssuer,
      clientId: oidcClientId,
      clientSecret: oidcClientSecret,
      redirectUri: oidcRedirectUri,
      configured: oidcHasAllEnv,
    },
    webhook: {
      enabled: webhookEnabledFlag,
      hmacSecret: webhookSecret,
      maxSkewSeconds: webhookMaxSkewSeconds,
      maxPayloadBytes: 256 * 1024,
      configured: webhookConfigured,
    },
    // External assessments remain strictly blocked throughout Phase 3.2.
    externalAssessmentsPermitted: false,
  };
}

/**
 * Validates deployment safety invariants before accepting traffic.
 * Fails startup only on explicit misconfigurations in production while preserving
 * fail-closed 401 enforcement and safe local-development defaults.
 */
export function validateStartupConfig(config: ServerConfig): void {
  if (config.isProduction && !config.authEnforced) {
    throw new Error(
      'Fatal configuration error: production cannot start with authentication enforcement disabled.',
    );
  }
  if (config.configFatalErrors.length > 0) {
    throw new Error(
      `Fatal configuration error(s): ${config.configFatalErrors.join(' | ')}`,
    );
  }
}

export function getAuthPostureLabel(config: ServerConfig): string {
  if (config.authConfigured) {
    return 'oidc_verified';
  }
  if (config.oidcPartialConfigured) {
    return 'oidc_partial_misconfigured';
  }
  if (config.oidc.configured) {
    return 'oidc_pending_verification';
  }
  if (config.isProduction || config.authEnforced) {
    return 'enforced_unconfigured';
  }
  return 'local_demo_only_until_auth_configured';
}

