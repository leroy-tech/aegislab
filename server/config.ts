import { isIP } from 'node:net';
import path from 'node:path';

export interface OidcConfig {
  issuerUrl: string | null;
  clientId: string | null;
  clientSecret: string | null;
  redirectUri: string | null;
  scopes?: string[];
  maxClockSkewSeconds?: number;
  allowInsecureHttp?: boolean;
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

export interface DevAllowedWorkspacesParseResult {
  workspaceIds: string[];
  invalidReason: string | null;
}

/**
 * Matches legitimate AegisLab workspace identifiers (e.g. "ws-default", "ws-alpha",
 * "ws-1234abcd", or alphanumeric/hyphen/underscore IDs up to 120 chars).
 * Rejects path traversal (".."), slashes, whitespace, control characters, and separators.
 */
const WORKSPACE_ID_FORMAT_REGEX = /^[A-Za-z0-9][A-Za-z0-9_-]{0,119}$/;

/**
 * Parses DEV_AUTH_ALLOWED_WORKSPACES safely:
 * - Unset (undefined): defaults to ['ws-default'].
 * - Explicitly supplied empty string (""), whitespace-only, or comma-only: fails closed to [].
 * - Raw input containing ASCII control characters or any non-ASCII character (including
 *   Unicode NBSP, zero-width spaces, or other Unicode whitespace): fails closed to [].
 * - Comma-separated list: trims ASCII spaces (0x20) around commas only, validates every entry
 *   against WORKSPACE_ID_FORMAT_REGEX, fails closed if any entry is empty or malformed, and
 *   deduplicates valid entries preserving order.
 */
export function parseDevAllowedWorkspaces(
  raw: string | undefined,
): DevAllowedWorkspacesParseResult {
  if (raw === undefined) {
    return { workspaceIds: ['ws-default'], invalidReason: null };
  }
  if (raw === '') {
    return {
      workspaceIds: [],
      invalidReason:
        'DEV_AUTH_ALLOWED_WORKSPACES was explicitly set to an empty string; unset it to use ws-default or provide valid workspace IDs.',
    };
  }
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    return {
      workspaceIds: [],
      invalidReason:
        'DEV_AUTH_ALLOWED_WORKSPACES contains disallowed control characters.',
    };
  }
  if (/[^\x20-\x7e]/.test(raw)) {
    return {
      workspaceIds: [],
      invalidReason:
        'DEV_AUTH_ALLOWED_WORKSPACES contains disallowed non-ASCII or Unicode whitespace characters.',
    };
  }

  const rawEntries = raw.split(',');
  const normalized: string[] = [];
  const seen = new Set<string>();

  for (const part of rawEntries) {
    const candidate = part.replace(/^ +| +$/g, '');
    if (!candidate) {
      return {
        workspaceIds: [],
        invalidReason:
          'DEV_AUTH_ALLOWED_WORKSPACES contains an empty or whitespace-only entry; refusing to fall back to ws-default.',
      };
    }
    if (!WORKSPACE_ID_FORMAT_REGEX.test(candidate)) {
      return {
        workspaceIds: [],
        invalidReason:
          `DEV_AUTH_ALLOWED_WORKSPACES contains invalid workspace ID "${candidate}". Use 1-120 ASCII alphanumeric, hyphen, or underscore characters starting with a letter or digit.`,
      };
    }
    if (!seen.has(candidate)) {
      seen.add(candidate);
      normalized.push(candidate);
    }
  }

  if (normalized.length === 0) {
    return {
      workspaceIds: [],
      invalidReason:
        'DEV_AUTH_ALLOWED_WORKSPACES was provided as whitespace/empty entries only; refusing to fall back to ws-default.',
    };
  }
  return { workspaceIds: normalized, invalidReason: null };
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
  sessionIdleTimeoutMinutes?: number;
  authRateLimitMax?: number;
  authRateLimitWindowMs?: number;
  oidc: OidcConfig;
  webhook: WebhookSecurityConfig;
  /**
   * External target assessments remain strictly disabled until separately authorized and configured.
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
  const devWorkspacesParsed = parseDevAllowedWorkspaces(process.env.DEV_AUTH_ALLOWED_WORKSPACES);
  const devAuthAllowedWorkspaceIds = devWorkspacesParsed.workspaceIds;
  const authRequiredEnv = process.env.AUTH_REQUIRED === 'true';

  const oidcScopesRaw = (process.env.OIDC_SCOPES || 'openid profile email').trim();
  const parsedScopes = Array.from(
    new Set(oidcScopesRaw.split(/\s+/).map((s) => s.trim()).filter(Boolean)),
  );
  const oidcScopes = parsedScopes.includes('openid')
    ? parsedScopes
    : ['openid', ...parsedScopes];
  const oidcSkewRaw = Number(process.env.OIDC_MAX_CLOCK_SKEW_SECONDS || 60);
  const oidcMaxClockSkewSeconds =
    Number.isFinite(oidcSkewRaw) && oidcSkewRaw >= 0 && oidcSkewRaw <= 300 ? oidcSkewRaw : 60;
  // Strictly forbidden in production under any circumstance.
  const oidcAllowInsecureHttp =
    !isProduction && process.env.OIDC_ALLOW_INSECURE_HTTP === 'true';

  const ttlRaw = Number(process.env.SESSION_TTL_MINUTES || 480);
  const sessionTtlMinutes = Number.isFinite(ttlRaw) && ttlRaw >= 5 && ttlRaw <= 1440 ? ttlRaw : 480;
  const idleRaw = Number(process.env.SESSION_IDLE_TIMEOUT_MINUTES || 30);
  const sessionIdleTimeoutMinutes = Math.min(
    sessionTtlMinutes,
    Number.isFinite(idleRaw) && idleRaw >= 1 && idleRaw <= 1440 ? idleRaw : 30,
  );
  const rateMaxRaw = Number(process.env.AUTH_RATE_LIMIT_MAX || 20);
  const authRateLimitMax =
    Number.isFinite(rateMaxRaw) && rateMaxRaw >= 1 && rateMaxRaw <= 300 ? Math.floor(rateMaxRaw) : 20;
  const rateWinRaw = Number(process.env.AUTH_RATE_LIMIT_WINDOW_MS || 60000);
  const authRateLimitWindowMs =
    Number.isFinite(rateWinRaw) && rateWinRaw >= 1000 && rateWinRaw <= 3600000
      ? Math.floor(rateWinRaw)
      : 60000;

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

  let effectiveTrustProxy: TrustProxyConfigValue = trustProxyParsed.value;
  let trustProxyInvalidReason: string | null = trustProxyParsed.invalidReason;

  if (trustProxyInvalidReason) {
    configFatalErrors.push(trustProxyInvalidReason);
  }
  if (typeof trustProxyParsed.value === 'number' && trustProxyParsed.value > 1) {
    const message =
      `Unsafe TRUST_PROXY=${trustProxyParsed.value}: numeric multi-hop trust cannot verify intermediate proxy IPs. Configure an explicit IP/CIDR allowlist (e.g., TRUST_PROXY=10.0.0.0/8,198.51.100.0/24 or TRUST_PROXY=loopback) and ensure every trusted hop appends X-Forwarded-Proto, X-Forwarded-Host, and X-Forwarded-For.`;
    if (isProduction) {
      effectiveTrustProxy = false;
      trustProxyInvalidReason = message;
      configFatalErrors.push(message);
    } else {
      configWarnings.push(
        `${message} Numeric multi-hop trust is allowed only outside production for local testing and is rejected when NODE_ENV=production.`,
      );
    }
  } else if (trustProxyParsed.value === 1) {
    configWarnings.push(
      'TRUST_PROXY=1 trusts the immediate socket peer by hop count without verifying its IP address. Prefer an explicit IP/CIDR allowlist (e.g., TRUST_PROXY=loopback or <proxy-ip/cidr>) when proxy identity must be verified.',
    );
  }
  if (devWorkspacesParsed.invalidReason) {
    if (devAuthEnabled) {
      configFatalErrors.push(devWorkspacesParsed.invalidReason);
    } else {
      configWarnings.push(devWorkspacesParsed.invalidReason);
    }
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
      'OIDC environment variables are present (Authorization Code + PKCE callback exchange and JWKS verification are implemented), but auth.configured remains false until live IdP verification is confirmed.',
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
    trustProxy: effectiveTrustProxy,
    trustProxyInvalidReason,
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
    sessionIdleTimeoutMinutes,
    authRateLimitMax,
    authRateLimitWindowMs,
    oidc: {
      issuerUrl: oidcIssuer,
      clientId: oidcClientId,
      clientSecret: oidcClientSecret,
      redirectUri: oidcRedirectUri,
      scopes: oidcScopes,
      maxClockSkewSeconds: oidcMaxClockSkewSeconds,
      allowInsecureHttp: oidcAllowInsecureHttp,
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

