import { isIP } from 'node:net';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import type { AuthMode, AuthUser } from '../../src/types/domain';
import {
  canAccessWorkspace,
  GLOBAL_ONLY_PERMISSIONS,
  hasAnyWorkspacePermission,
  hasPermission,
  hasWorkspacePermission,
  type Permission,
} from '../../src/utils/authPolicy';
import { getAuthPostureLabel, type ServerConfig } from '../config';
import {
  type AuthSessionRecord,
  CSRF_HEADER_NAME,
  getSessionByRawToken,
  hashCsrfToken,
  safeTimingEqual,
  SESSION_COOKIE_NAME,
  touchSessionActivity,
} from '../services/authService';
import { OIDC_BINDING_COOKIE_NAME } from '../services/oidcService';
import { appendServerAuditLog } from '../services/jobManager';

export interface RequestAuthContext {
  authenticated: boolean;
  tokenSource: 'cookie' | 'bearer' | null;
  authMode: AuthMode;
  user: AuthUser | null;
  session: AuthSessionRecord | null;
  activeWorkspaceId: string | null;
}

declare global {
  namespace Express {
    interface Request {
      auth: RequestAuthContext;
    }
  }
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function parseCookies(headerValue: string | undefined): Map<string, string> {
  const cookies = new Map<string, string>();
  if (!headerValue) return cookies;
  for (const part of headerValue.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      cookies.set(key, decodeURIComponent(rawVal));
    } catch {
      cookies.set(key, rawVal);
    }
  }
  return cookies;
}

export function extractAuthToken(req: Request): { token: string; source: 'cookie' | 'bearer' } | null {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) {
      return { token: bearer, source: 'bearer' };
    }
  }
  const cookies = parseCookies(req.headers.cookie);
  const cookieToken = cookies.get(SESSION_COOKIE_NAME);
  if (cookieToken) {
    return { token: cookieToken, source: 'cookie' };
  }
  return null;
}

const DNS_LABEL_REGEX = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const STRICT_PORT_REGEX = /^[1-9]\d{0,4}$/;

/**
 * Validates HTTP Host / X-Forwarded-Host values strictly:
 * - Accepts valid IPv4, bracketed IPv6, or RFC-1123 DNS hostnames.
 * - Rejects malformed labels (leading/trailing/consecutive dots, invalid chars, numeric-only non-IPv4).
 * - Rejects TCP ports outside 1–65535, leading zeros, or empty/non-numeric ports.
 */
export function isValidHostHeaderValue(raw: string): boolean {
  if (typeof raw !== 'string') return false;
  const value = raw.trim();
  if (!value || value.length > 260) return false;
  if (/[\s/?#@%\\,\x00-\x1f\x7f]/.test(value)) return false;

  let hostPart = value;
  let portPart: string | null = null;

  if (value.startsWith('[')) {
    const closeIdx = value.indexOf(']');
    if (closeIdx <= 1) return false;
    const ipv6Inner = value.slice(1, closeIdx);
    if (isIP(ipv6Inner) !== 6) return false;
    const remainder = value.slice(closeIdx + 1);
    if (remainder) {
      if (!remainder.startsWith(':')) return false;
      portPart = remainder.slice(1);
    }
    hostPart = ipv6Inner;
  } else {
    const firstColon = value.indexOf(':');
    const lastColon = value.lastIndexOf(':');
    if (firstColon !== lastColon) {
      // Unbracketed IPv6 or multiple colons are invalid in Host header
      return false;
    }
    if (lastColon !== -1) {
      hostPart = value.slice(0, lastColon);
      portPart = value.slice(lastColon + 1);
    }
    if (!hostPart) return false;
    if (isIP(hostPart) === 4) {
      // Valid IPv4 literal
    } else {
      if (hostPart.length > 253) return false;
      if (hostPart.startsWith('.') || hostPart.endsWith('.') || hostPart.includes('..')) {
        return false;
      }
      const labels = hostPart.split('.');
      if (labels.some((label) => !DNS_LABEL_REGEX.test(label))) {
        return false;
      }
      // Reject all-numeric dotted strings that failed isIP(4), e.g., 999.999.999.999
      if (labels.every((label) => /^\d+$/.test(label))) {
        return false;
      }
    }
  }

  if (portPart !== null) {
    if (!STRICT_PORT_REGEX.test(portPart)) return false;
    const port = Number(portPart);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  }

  return true;
}

export function isValidForwardedProto(raw: string): 'http' | 'https' | null {
  if (typeof raw !== 'string' || raw.length === 0) return null;
  if (/[\x00-\x1f\x7f]/.test(raw)) return null;
  if (raw !== raw.trim()) return null;
  const normalized = raw.toLowerCase();
  if (normalized === 'http' || normalized === 'https') {
    return normalized;
  }
  return null;
}

type TrustProxyFn = (addr: string | undefined, hopIndex: number) => boolean;

/**
 * Counts how many trusted proxy hops are actually present at the right side of the
 * connection chain using Express's compiled `trust proxy fn` and `X-Forwarded-For`.
 * Never trusts leftmost client-supplied header values beyond verified trusted hops.
 */
function getTrustedProxyHopInfo(
  req: Request,
  config: ServerConfig,
): { peerTrusted: boolean; trustedProtoHostHops: number } {
  if (!config.trustProxy) {
    return { peerTrusted: false, trustedProtoHostHops: 0 };
  }
  const trustFn = req.app?.get?.('trust proxy fn') as TrustProxyFn | undefined;
  const remoteAddr = req.socket?.remoteAddress;
  if (typeof trustFn !== 'function' || !remoteAddr || !trustFn(remoteAddr, 0)) {
    return { peerTrusted: false, trustedProtoHostHops: 0 };
  }

  const rawXff = typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'] : '';
  const xffEntries = rawXff
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);

  // Express's numeric hop-count trusts indices 0..N-1 (where index 0 is the immediate socket peer).
  // Cap trusted hops to the actual observed chain length (socket peer + XFF entries) so a
  // client bypassing an outer proxy cannot promote an untrusted header into trusted position.
  if (typeof config.trustProxy === 'number') {
    const trustedCount = Math.min(config.trustProxy, xffEntries.length + 1);
    return { peerTrusted: true, trustedProtoHostHops: Math.max(1, trustedCount) };
  }

  // For subnet/IP allowlists, walk X-Forwarded-For from right to left and only count
  // proxies that match the configured trust predicate.
  let trustedCount = 1; // immediate socket peer is already verified trusted
  for (let i = xffEntries.length - 1; i >= 0; i -= 1) {
    if (trustFn(xffEntries[i], trustedCount)) {
      trustedCount += 1;
    } else {
      break;
    }
  }
  return { peerTrusted: true, trustedProtoHostHops: trustedCount };
}

/**
 * Selects the forwarded-header entry written by the outermost verified trusted proxy hop:
 * - Index = entries.length - trustedProtoHostHops
 * - When entries.length > trustedProtoHostHops, leftmost client-spoofed entries are skipped.
 * - When entries.length < trustedProtoHostHops, the chain is under-filled/ambiguous and fails
 *   closed (returns null) so an untrusted client cannot spoof a missing outer proxy entry.
 *
 * Deployment assumption: in multi-hop topologies, every trusted proxy MUST append its own
 * X-Forwarded-Proto and X-Forwarded-Host entry (and X-Forwarded-For IP).
 */
function getTrustedForwardedHeaderValue(
  req: Request,
  config: ServerConfig,
  headerName: 'x-forwarded-proto' | 'x-forwarded-host',
): string | null {
  const { peerTrusted, trustedProtoHostHops } = getTrustedProxyHopInfo(req, config);
  if (!peerTrusted || trustedProtoHostHops < 1) {
    return null;
  }
  const raw = req.headers[headerName];
  if (typeof raw !== 'string' || !raw.trim()) {
    return null;
  }
  const entries = raw
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  if (entries.length < trustedProtoHostHops) {
    return null;
  }
  return entries[entries.length - trustedProtoHostHops];
}

export function getTrustedRequestProtocol(req: Request, config: ServerConfig): 'http' | 'https' {
  const socketProto: 'http' | 'https' =
    (req.socket as { encrypted?: boolean } | undefined)?.encrypted ? 'https' : 'http';
  const forwardedProto = getTrustedForwardedHeaderValue(req, config, 'x-forwarded-proto');
  if (forwardedProto) {
    const validated = isValidForwardedProto(forwardedProto);
    if (validated) {
      return validated;
    }
  }
  return socketProto;
}

export function buildSessionCookieHeader(
  rawToken: string,
  req: Request,
  config: ServerConfig,
  maxAgeSeconds?: number,
): string {
  const proto = getTrustedRequestProtocol(req, config);
  const isHttps = config.isProduction || proto === 'https';
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${maxAgeSeconds ?? config.sessionTtlMinutes * 60}`,
    isHttps ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (isHttps) {
    parts.push('Secure', 'Partitioned');
  }
  return parts.join('; ');
}

export function buildClearSessionCookieHeader(req: Request, config: ServerConfig): string {
  return buildSessionCookieHeader('', req, config, 0);
}

export function buildOidcBindingCookieHeader(
  rawBindingToken: string,
  req: Request,
  config: ServerConfig,
  maxAgeSeconds = 600,
): string {
  const proto = getTrustedRequestProtocol(req, config);
  const isHttps = config.isProduction || proto === 'https';
  const parts = [
    `${OIDC_BINDING_COOKIE_NAME}=${encodeURIComponent(rawBindingToken)}`,
    'Path=/api/auth/oidc',
    'HttpOnly',
    `Max-Age=${maxAgeSeconds}`,
    isHttps ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (isHttps) {
    parts.push('Secure', 'Partitioned');
  }
  return parts.join('; ');
}

export function buildClearOidcBindingCookieHeader(req: Request, config: ServerConfig): string {
  return buildOidcBindingCookieHeader('', req, config, 0);
}

/**
 * Bounded in-memory fixed-window rate limiter for authentication endpoints.
 * When capacity is reached, evicts expired entries first, then non-blocked
 * lowest-count entries, preserving active rate-limited clients.
 */
export function createAuthRateLimiter(options: {
  maxRequests: number;
  windowMs: number;
  keyPrefix?: string;
  trustProxy?: ServerConfig['trustProxy'];
  maxKeys?: number;
}): RequestHandler {
  const buckets = new Map<string, { count: number; resetAt: number }>();
  const MAX_KEYS = Math.max(1, options.maxKeys ?? 10000);

  return (req: Request, res: Response, next: NextFunction) => {
    const now = Date.now();
    const trustProxySetting =
      options.trustProxy !== undefined ? options.trustProxy : req.app?.get?.('trust proxy');
    const trustProxyEnabled = Boolean(trustProxySetting);
    const clientIp =
      (trustProxyEnabled ? req.ip : req.socket?.remoteAddress) ||
      req.socket?.remoteAddress ||
      'unknown';
    const key = `${options.keyPrefix ?? req.path}:${clientIp}`;
    const existing = buckets.get(key);

    if (!existing || existing.resetAt <= now) {
      if (existing) {
        buckets.delete(key);
      }
      if (buckets.size >= MAX_KEYS) {
        for (const [k, v] of buckets) {
          if (v.resetAt <= now) buckets.delete(k);
        }
        // Prefer evicting unblocked low-count entries so flood traffic cannot clear active blocks.
        if (buckets.size >= MAX_KEYS) {
          let candidateKey: string | undefined;
          let candidateCount = Number.POSITIVE_INFINITY;
          let candidateResetAt = Number.POSITIVE_INFINITY;
          for (const [k, v] of buckets) {
            const isBlocked = v.count >= options.maxRequests;
            if (!isBlocked) {
              if (
                candidateKey === undefined ||
                v.count < candidateCount ||
                (v.count === candidateCount && v.resetAt < candidateResetAt)
              ) {
                candidateKey = k;
                candidateCount = v.count;
                candidateResetAt = v.resetAt;
              }
            }
          }
          if (candidateKey === undefined) {
            // Every tracked client is blocked; evict the one whose window expires soonest.
            for (const [k, v] of buckets) {
              if (candidateKey === undefined || v.resetAt < candidateResetAt) {
                candidateKey = k;
                candidateResetAt = v.resetAt;
              }
            }
          }
          if (candidateKey !== undefined) {
            buckets.delete(candidateKey);
          }
        }
      }
      buckets.set(key, { count: 1, resetAt: now + options.windowMs });
      next();
      return;
    }

    if (existing.count >= options.maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: 'Too many authentication requests. Please retry shortly.',
        code: 'RATE_LIMITED',
      });
      return;
    }
    existing.count += 1;
    next();
  };
}

export function getTrustedRequestHost(req: Request, config: ServerConfig): string {
  const forwardedHost = getTrustedForwardedHeaderValue(req, config, 'x-forwarded-host');
  if (forwardedHost && isValidHostHeaderValue(forwardedHost)) {
    return forwardedHost;
  }
  const directHost = String(req.headers.host ?? '').trim();
  return isValidHostHeaderValue(directHost) ? directHost : '';
}

function isOriginAllowed(origin: string, req: Request, config: ServerConfig): boolean {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false;
  }
  if (config.allowedOrigins.includes(origin) || config.allowedOrigins.includes(parsed.origin)) {
    return true;
  }
  const host = getTrustedRequestHost(req, config);
  const expectedProtocol = `${getTrustedRequestProtocol(req, config)}:`;
  if (
    host &&
    parsed.protocol === expectedProtocol &&
    parsed.host.toLowerCase() === host.toLowerCase()
  ) {
    return true;
  }
  return false;
}

function validateCookieMutationOrigin(
  req: Request,
  config: ServerConfig,
): { ok: true } | { ok: false; reason: string } {
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  if (origin) {
    if (!isOriginAllowed(origin, req, config)) {
      return { ok: false, reason: 'Cross-origin Origin header rejected.' };
    }
    return { ok: true };
  }

  // Origin header absent: apply strict Sec-Fetch-Site and Referer fallback checks.
  const secFetchSite =
    typeof req.headers['sec-fetch-site'] === 'string'
      ? req.headers['sec-fetch-site'].trim().toLowerCase()
      : '';
  const referer = typeof req.headers.referer === 'string' ? req.headers.referer.trim() : '';

  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    return { ok: false, reason: `Cross-site Sec-Fetch-Site (${secFetchSite}) rejected.` };
  }

  if (referer) {
    try {
      const refOrigin = new URL(referer).origin;
      if (!isOriginAllowed(refOrigin, req, config)) {
        return { ok: false, reason: 'Untrusted Referer origin rejected.' };
      }
      return { ok: true };
    } catch {
      return { ok: false, reason: 'Malformed Referer header rejected.' };
    }
  }

  if (secFetchSite === 'same-origin' || secFetchSite === 'none') {
    return { ok: true };
  }

  return {
    ok: false,
    reason: 'Missing Origin, Referer, and Sec-Fetch-Site headers on cookie-authenticated mutation.',
  };
}

export function getActorLabel(req: Request): string {
  if (req.auth?.authenticated && req.auth.user) {
    return `${req.auth.user.globalRole}:${req.auth.user.id}`;
  }
  return 'unauthenticated-local-preview';
}

export function getActorUserId(req: Request): string | null {
  if (req.auth?.authenticated && req.auth.user) {
    return req.auth.user.id;
  }
  return null;
}

export function getRequestAuditWorkspaceId(req: Request): string | null {
  if (req.auth?.authenticated) {
    return req.auth.activeWorkspaceId ?? req.auth.user?.workspaceIds[0] ?? null;
  }
  return 'ws-default';
}

/**
 * Returns the list of workspace IDs authorized for the current request for a given permission,
 * or `null` when unrestricted (unauthenticated local preview mode or global platform_admin).
 * Fails closed (`[]`) whenever auth is enforced and identity/membership is missing.
 */
export function getAuthorizedWorkspaceIds(
  req: Request,
  config: ServerConfig,
  permission?: Permission,
): string[] | null {
  const mustEnforce = config.authEnforced || req.auth?.authenticated;
  if (!mustEnforce) {
    return null;
  }
  if (!req.auth?.authenticated || !req.auth.user) {
    return [];
  }
  if (req.auth.user.globalRole === 'platform_admin') {
    return null;
  }
  if (!permission) {
    return [...req.auth.user.workspaceIds];
  }
  return req.auth.user.workspaceIds.filter((wsId) =>
    hasWorkspacePermission(req.auth.user, wsId, permission),
  );
}

export function attachAuthContext(db: DatabaseSync, config: ServerConfig): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    const defaultMode = getAuthPostureLabel(config) as AuthMode;

    req.auth = {
      authenticated: false,
      tokenSource: null,
      authMode: defaultMode,
      user: null,
      session: null,
      activeWorkspaceId: null,
    };

    const presented = extractAuthToken(req);
    if (!presented) {
      next();
      return;
    }

    const isCookieMutation =
      presented.source === 'cookie' && MUTATING_METHODS.has(req.method.toUpperCase());
    const idleTimeoutMinutes = config.sessionIdleTimeoutMinutes ?? 30;

    // F3: For cookie mutations, validate session read-only first so rejected Origin/CSRF requests
    // never refresh last_seen_at or idle_expires_at.
    const lookup = getSessionByRawToken(
      db,
      presented.token,
      undefined,
      idleTimeoutMinutes,
      { touch: !isCookieMutation },
    );
    if (lookup.status !== 'ok') {
      // Never silently downgrade a presented invalid/expired/revoked session.
      appendServerAuditLog(db, {
        workspaceId: null,
        actor: 'system:auth-middleware',
        action: 'auth_session_rejected',
        resourceType: 'auth_session',
        resourceId: lookup.status,
        details: `Rejected ${presented.source} session (${lookup.status}) on ${req.method} ${req.path}.`,
      });
      const isExpired = lookup.status === 'expired' || lookup.status === 'idle_expired';
      res.status(401).json({
        error:
          lookup.status === 'idle_expired'
            ? 'Your session timed out due to inactivity. Please sign in again.'
            : lookup.status === 'expired'
              ? 'Your session has expired. Please sign in again.'
              : lookup.status === 'revoked'
                ? 'Your session has been revoked. Please sign in again.'
                : lookup.status === 'membership_revoked'
                  ? 'Your workspace membership is no longer active. Please sign in again.'
                  : lookup.status === 'user_disabled'
                    ? 'Your user account is disabled.'
                    : 'Invalid session credentials.',
        code: isExpired
          ? 'SESSION_EXPIRED'
          : lookup.status === 'membership_revoked'
            ? 'WORKSPACE_FORBIDDEN'
            : 'INVALID_SESSION',
      });
      return;
    }

    // Cookie-authenticated state changes MUST pass Origin/fallback and CSRF validation before touching activity.
    if (isCookieMutation) {
      const originCheck = validateCookieMutationOrigin(req, config);
      if (!originCheck.ok) {
        appendServerAuditLog(db, {
          workspaceId: lookup.session.activeWorkspaceId,
          actor: `${lookup.user.globalRole}:${lookup.user.id}`,
          action: 'csrf_origin_rejected',
          resourceType: 'auth_session',
          resourceId: lookup.session.id,
          details: `Rejected ${req.method} ${req.path}: ${originCheck.reason}`,
        });
        res.status(403).json({
          error: 'Cross-origin or unverifiable state-changing request rejected.',
          code: 'ORIGIN_REJECTED',
        });
        return;
      }
      const csrfHeader = typeof req.headers[CSRF_HEADER_NAME] === 'string'
        ? req.headers[CSRF_HEADER_NAME]
        : '';
      const expectedCsrfHash =
        lookup.session.csrfTokenHash ?? hashCsrfToken(lookup.session.csrfToken);
      if (!csrfHeader || !safeTimingEqual(hashCsrfToken(csrfHeader), expectedCsrfHash)) {
        appendServerAuditLog(db, {
          workspaceId: lookup.session.activeWorkspaceId,
          actor: `${lookup.user.globalRole}:${lookup.user.id}`,
          action: 'csrf_token_rejected',
          resourceType: 'auth_session',
          resourceId: lookup.session.id,
          details: `Rejected missing or invalid CSRF token on ${req.method} ${req.path}.`,
        });
        res.status(403).json({
          error: 'Missing or invalid CSRF protection token.',
          code: 'CSRF_INVALID',
        });
        return;
      }

      const touchRes = touchSessionActivity(db, lookup.session.id, idleTimeoutMinutes);
      if (!touchRes.ok) {
        appendServerAuditLog(db, {
          workspaceId: lookup.session.activeWorkspaceId,
          actor: 'system:auth-middleware',
          action: 'auth_session_rejected',
          resourceType: 'auth_session',
          resourceId: touchRes.status,
          details: `Rejected cookie mutation after activity touch failed (${touchRes.status}) on ${req.method} ${req.path}.`,
        });
        const isExpired = touchRes.status === 'expired' || touchRes.status === 'idle_expired';
        res.status(401).json({
          error: isExpired
            ? 'Your session has expired. Please sign in again.'
            : 'Your session is no longer active. Please sign in again.',
          code: isExpired ? 'SESSION_EXPIRED' : 'INVALID_SESSION',
        });
        return;
      }
      lookup.session.lastSeenAt = touchRes.lastSeenAt;
      lookup.session.idleExpiresAt = touchRes.idleExpiresAt;
    }

    req.auth = {
      authenticated: true,
      tokenSource: presented.source,
      authMode: lookup.session.authProvider === 'oidc' ? 'oidc_session' : 'dev_local_session',
      user: lookup.user,
      session: lookup.session,
      activeWorkspaceId: lookup.session.activeWorkspaceId,
    };

    next();
  };
}

export function requireAuth(db: DatabaseSync): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.auth?.authenticated || !req.auth.user) {
      appendServerAuditLog(db, {
        workspaceId: null,
        actor: 'anonymous',
        action: 'authentication_required_denied',
        resourceType: 'api_route',
        resourceId: `${req.method} ${req.path}`,
        details: 'Rejected unauthenticated request to a protected endpoint.',
      });
      res.status(401).json({
        error: 'Authentication is required for this endpoint.',
        code: 'UNAUTHENTICATED',
      });
      return;
    }
    next();
  };
}

export function requirePermission(
  db: DatabaseSync,
  config: ServerConfig,
  permission: Permission,
  options?: { alwaysRequireAuth?: boolean; collectionScoped?: boolean; globalAdminOnly?: boolean },
): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    const mustEnforce =
      Boolean(options?.alwaysRequireAuth) || config.authEnforced || req.auth?.authenticated;

    if (!mustEnforce) {
      // Unauthenticated local preview fallback (auth.configured remains false, external execution blocked).
      next();
      return;
    }

    if (!req.auth?.authenticated || !req.auth.user) {
      appendServerAuditLog(db, {
        workspaceId: null,
        actor: 'anonymous',
        action: 'authorization_denied',
        resourceType: 'permission',
        resourceId: permission,
        details: `Denied unauthenticated ${req.method} ${req.path} (required ${permission}).`,
      });
      res.status(401).json({
        error: 'Authentication is required to perform this action.',
        code: 'UNAUTHENTICATED',
      });
      return;
    }

    // Global-only permissions and explicitly global-admin-only routes (e.g. shared governance control mutations)
    // strictly require global platform_admin; workspace roles NEVER grant them.
    const allowed =
      GLOBAL_ONLY_PERMISSIONS.includes(permission) || Boolean(options?.globalAdminOnly)
        ? req.auth.user.globalRole === 'platform_admin'
        : options?.collectionScoped
          ? hasAnyWorkspacePermission(req.auth.user, permission)
          : req.auth.user.globalRole === 'platform_admin'
            ? hasPermission(req.auth.user.globalRole, permission)
            : hasAnyWorkspacePermission(req.auth.user, permission);

    if (!allowed) {
      appendServerAuditLog(db, {
        workspaceId: getRequestAuditWorkspaceId(req),
        actor: `${req.auth.user.globalRole}:${req.auth.user.id}`,
        action: 'authorization_denied',
        resourceType: 'permission',
        resourceId: permission,
        details: `Denied ${req.auth.user.globalRole} on ${req.method} ${req.path} (missing ${permission}).`,
      });
      res.status(403).json({
        error: `Forbidden: role "${req.auth.user.globalRole}" lacks "${permission}" permission.`,
        code: 'FORBIDDEN',
      });
      return;
    }

    next();
  };
}

export function assertWorkspaceAccess(
  db: DatabaseSync,
  config: ServerConfig,
  req: Request,
  res: Response,
  workspaceId: string | null | undefined,
  requiredPermission?: Permission,
): boolean {
  const mustEnforce = config.authEnforced || req.auth?.authenticated;
  if (!mustEnforce) return true;

  if (!req.auth?.authenticated || !req.auth.user) {
    res.status(401).json({
      error: 'Authentication is required to access workspace resources.',
      code: 'UNAUTHENTICATED',
    });
    return false;
  }

  if (!workspaceId) {
    appendServerAuditLog(db, {
      workspaceId: null,
      actor: `${req.auth.user.globalRole}:${req.auth.user.id}`,
      action: 'workspace_access_denied',
      resourceType: 'workspace',
      resourceId: 'missing',
      details: `Denied ${req.method} ${req.path} due to missing workspace context.`,
    });
    res.status(403).json({
      error: 'Forbidden: workspace context is required.',
      code: 'WORKSPACE_FORBIDDEN',
    });
    return false;
  }

  const hasMembership = canAccessWorkspace(req.auth.user, workspaceId);
  if (!hasMembership) {
    appendServerAuditLog(db, {
      workspaceId: getRequestAuditWorkspaceId(req),
      actor: `${req.auth.user.globalRole}:${req.auth.user.id}`,
      action: 'workspace_access_denied',
      resourceType: 'workspace',
      resourceId: workspaceId,
      details: `Denied cross-workspace ${req.method} ${req.path} access.`,
    });
    res.status(403).json({
      error: 'Forbidden: you do not have access to this workspace.',
      code: 'WORKSPACE_FORBIDDEN',
    });
    return false;
  }

  if (requiredPermission && !hasWorkspacePermission(req.auth.user, workspaceId, requiredPermission)) {
    appendServerAuditLog(db, {
      workspaceId,
      actor: `${req.auth.user.globalRole}:${req.auth.user.id}`,
      action: 'authorization_denied',
      resourceType: 'permission',
      resourceId: requiredPermission,
      details: `Denied ${req.method} ${req.path} in workspace ${workspaceId} (missing ${requiredPermission} for workspace role).`,
    });
    res.status(403).json({
      error: `Forbidden: insufficient workspace permission ("${requiredPermission}") in workspace "${workspaceId}".`,
      code: 'FORBIDDEN',
    });
    return false;
  }

  return true;
}

/**
 * Resolves the target workspace for resource creation.
 * Never silently falls back to 'ws-default' for authenticated requests.
 */
export function resolveCreationWorkspaceId(
  db: DatabaseSync,
  config: ServerConfig,
  req: Request,
  res: Response,
  requiredPermission: Permission,
  requestedWorkspaceId?: string | null,
): string | null {
  const mustEnforce = config.authEnforced || req.auth?.authenticated;
  if (!mustEnforce) {
    return 'ws-default';
  }
  if (!req.auth?.authenticated || !req.auth.user) {
    res.status(401).json({
      error: 'Authentication is required to create workspace resources.',
      code: 'UNAUTHENTICATED',
    });
    return null;
  }
  const targetWorkspaceId = (requestedWorkspaceId ?? req.auth.activeWorkspaceId ?? '').trim();
  if (!targetWorkspaceId) {
    res.status(403).json({
      error: 'Forbidden: active workspace context is required.',
      code: 'WORKSPACE_FORBIDDEN',
    });
    return null;
  }
  const ws = db
    .prepare('SELECT id FROM workspaces WHERE id = ?')
    .get(targetWorkspaceId) as { id: string } | undefined;
  if (!ws) {
    res.status(404).json({
      error: `Workspace "${targetWorkspaceId}" does not exist.`,
      code: 'WORKSPACE_NOT_FOUND',
    });
    return null;
  }
  if (!assertWorkspaceAccess(db, config, req, res, targetWorkspaceId, requiredPermission)) {
    return null;
  }
  return targetWorkspaceId;
}

