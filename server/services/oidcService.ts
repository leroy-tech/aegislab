import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, type JSONWebKeySet, type JWTPayload } from 'jose';
import type { ServerConfig } from '../config';
import { safeOutboundFetch, type DnsLookupFn } from '../validation';
import { appendServerAuditLog } from './jobManager';

export const OIDC_BINDING_COOKIE_NAME = 'aegislab_oidc_bind';
export const OIDC_TRANSACTION_TTL_MS = 10 * 60 * 1000;

const ALLOWED_OIDC_SIGNING_ALGS = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
] as const;

export interface OidcProviderMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  code_challenge_methods_supported?: string[];
  id_token_signing_alg_values_supported?: string[];
}

export interface VerifiedOidcIdentity {
  issuer: string;
  subject: string;
  email: string;
  emailVerified: true;
  displayName: string;
  nonce: string;
  exp: number;
  iat: number;
}

export interface OidcClientOptions {
  fetchFn?: typeof fetch;
  lookupFn?: DnsLookupFn;
  /** Strictly for isolated local unit tests with ephemeral loopback IdPs; never set in production. */
  allowInsecureLoopbackForTest?: boolean;
  nowMs?: () => number;
}

export class OidcError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function constantTimeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function normalizeIssuer(raw: string): string {
  return raw.trim().replace(/\/+$/, '');
}

/**
 * Validates that a returnTo redirect destination is a safe same-origin relative path.
 * Rejects protocol-relative URLs (//evil.com), backslashes, absolute URLs, schemes,
 * control characters, and leading whitespace.
 */
export function sanitizeReturnTo(raw: unknown): string {
  if (typeof raw !== 'string') return '/';
  if (raw.length === 0 || raw.length > 512) return '/';
  if (/[\x00-\x1f\x7f\\]/.test(raw)) return '/';
  if (raw !== raw.trim()) return '/';
  if (!raw.startsWith('/')) return '/';
  if (raw.startsWith('//')) return '/';
  try {
    const test = new URL(raw, 'https://aegislab.local.invalid');
    if (test.origin !== 'https://aegislab.local.invalid') return '/';
    return `${test.pathname}${test.search}${test.hash}`;
  } catch {
    return '/';
  }
}

function validateOidcEndpointUrl(
  rawUrl: string,
  config: ServerConfig,
  label: string,
  options?: OidcClientOptions,
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new OidcError(502, 'OIDC_INVALID_METADATA', `OIDC ${label} is not a valid URL.`);
  }
  if (parsed.username || parsed.password) {
    throw new OidcError(502, 'OIDC_INVALID_METADATA', `OIDC ${label} must not embed credentials.`);
  }
  const isLoopback =
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === 'localhost' ||
    parsed.hostname === '[::1]';
  const insecurePermitted =
    !config.isProduction &&
    (Boolean(options?.allowInsecureLoopbackForTest && isLoopback) ||
      (Boolean(config.oidc.allowInsecureHttp) && isLoopback));

  if (parsed.protocol !== 'https:' && !(insecurePermitted && parsed.protocol === 'http:')) {
    throw new OidcError(
      502,
      'OIDC_INSECURE_ENDPOINT',
      `OIDC ${label} must use HTTPS.`,
    );
  }
  return parsed;
}

async function oidcFetch(
  url: string,
  init: RequestInit,
  config: ServerConfig,
  options?: OidcClientOptions,
): Promise<Response> {
  const parsed = validateOidcEndpointUrl(url, config, 'endpoint', options);
  const isLoopback =
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === 'localhost' ||
    parsed.hostname === '[::1]';
  const useTestLoopbackFetch =
    !config.isProduction &&
    isLoopback &&
    (Boolean(options?.allowInsecureLoopbackForTest) || Boolean(config.oidc.allowInsecureHttp));

  const timeoutController = new AbortController();
  const timer = setTimeout(() => timeoutController.abort(), 8000);
  try {
    const reqInit: RequestInit = {
      ...init,
      redirect: 'manual',
      signal: init.signal ?? timeoutController.signal,
    };
    if (useTestLoopbackFetch) {
      const fn = options?.fetchFn ?? fetch;
      const resp = await fn(parsed.toString(), reqInit);
      if (resp.status >= 300 && resp.status < 400) {
        throw new OidcError(502, 'OIDC_REDIRECT_REJECTED', 'Unexpected redirect from OIDC provider endpoint.');
      }
      return resp;
    }
    return await safeOutboundFetch(parsed.toString(), reqInit, {
      fetchFn: options?.fetchFn,
      lookupFn: options?.lookupFn,
      maxRedirects: 2,
    });
  } catch (err) {
    if (err instanceof OidcError) throw err;
    throw new OidcError(502, 'OIDC_PROVIDER_UNREACHABLE', 'Unable to reach OIDC identity provider endpoint.');
  } finally {
    clearTimeout(timer);
  }
}

export async function discoverOidcMetadata(
  config: ServerConfig,
  options?: OidcClientOptions,
): Promise<OidcProviderMetadata> {
  if (!config.oidc.configured || !config.oidc.issuerUrl || !config.oidc.clientId || !config.oidc.redirectUri) {
    throw new OidcError(
      503,
      'OIDC_NOT_CONFIGURED',
      'OIDC identity provider is not fully configured.',
    );
  }
  const issuer = normalizeIssuer(config.oidc.issuerUrl);
  validateOidcEndpointUrl(issuer, config, 'issuer URL', options);
  const discoveryUrl = `${issuer}/.well-known/openid-configuration`;
  const resp = await oidcFetch(discoveryUrl, { method: 'GET', headers: { Accept: 'application/json' } }, config, options);
  if (!resp.ok) {
    throw new OidcError(502, 'OIDC_DISCOVERY_FAILED', `OIDC discovery returned HTTP ${resp.status}.`);
  }
  const raw = (await resp.json()) as Partial<OidcProviderMetadata>;
  if (
    !raw ||
    typeof raw.issuer !== 'string' ||
    typeof raw.authorization_endpoint !== 'string' ||
    typeof raw.token_endpoint !== 'string' ||
    typeof raw.jwks_uri !== 'string'
  ) {
    throw new OidcError(502, 'OIDC_INVALID_METADATA', 'OIDC discovery document is missing required endpoints.');
  }

  // Exact normalized issuer match prevents mix-up attacks.
  if (normalizeIssuer(raw.issuer) !== issuer) {
    throw new OidcError(
      502,
      'OIDC_ISSUER_MISMATCH',
      'OIDC discovery document issuer does not match configured OIDC_ISSUER_URL.',
    );
  }

  validateOidcEndpointUrl(raw.authorization_endpoint, config, 'authorization_endpoint', options);
  validateOidcEndpointUrl(raw.token_endpoint, config, 'token_endpoint', options);
  validateOidcEndpointUrl(raw.jwks_uri, config, 'jwks_uri', options);

  if (
    Array.isArray(raw.code_challenge_methods_supported) &&
    raw.code_challenge_methods_supported.length > 0 &&
    !raw.code_challenge_methods_supported.includes('S256')
  ) {
    throw new OidcError(
      502,
      'OIDC_PKCE_UNSUPPORTED',
      'OIDC provider does not advertise required PKCE S256 support.',
    );
  }

  return {
    issuer: normalizeIssuer(raw.issuer),
    authorization_endpoint: raw.authorization_endpoint,
    token_endpoint: raw.token_endpoint,
    jwks_uri: raw.jwks_uri,
    code_challenge_methods_supported: raw.code_challenge_methods_supported,
    id_token_signing_alg_values_supported: raw.id_token_signing_alg_values_supported,
  };
}

export function purgeExpiredOidcTransactions(db: DatabaseSync, nowIso?: string): number {
  const cutoff = nowIso ?? new Date().toISOString();
  const res = db
    .prepare('DELETE FROM oidc_auth_transactions WHERE expires_at <= ? OR consumed_at IS NOT NULL')
    .run(cutoff);
  return Number(res.changes ?? 0);
}

export async function startOidcLoginTransaction(
  db: DatabaseSync,
  config: ServerConfig,
  input?: { returnTo?: string; metadata?: OidcProviderMetadata },
  options?: OidcClientOptions,
): Promise<{
  authorizationUrl: string;
  browserBindingToken: string;
  stateHash: string;
  expiresAt: string;
}> {
  if (!config.oidc.configured || !config.oidc.issuerUrl || !config.oidc.clientId || !config.oidc.redirectUri) {
    throw new OidcError(
      503,
      'OIDC_NOT_CONFIGURED',
      'OIDC identity provider is not configured.',
    );
  }

  const metadata = input?.metadata ?? (await discoverOidcMetadata(config, options));
  const nowMs = options?.nowMs ? options.nowMs() : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + OIDC_TRANSACTION_TTL_MS).toISOString();

  purgeExpiredOidcTransactions(db, nowIso);

  const state = randomBytes(24).toString('base64url');
  const stateHash = sha256Hex(state);
  const nonce = randomBytes(24).toString('base64url');
  const codeVerifier = randomBytes(32).toString('base64url');
  const codeChallenge = createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
  const browserBindingToken = randomBytes(24).toString('base64url');
  const browserBindingHash = sha256Hex(browserBindingToken);
  const returnTo = sanitizeReturnTo(input?.returnTo);

  db.prepare(
    `INSERT INTO oidc_auth_transactions (
       state_hash, nonce, code_verifier, redirect_uri, return_to,
       browser_binding_hash, expires_at, consumed_at, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
  ).run(
    stateHash,
    nonce,
    codeVerifier,
    config.oidc.redirectUri,
    returnTo,
    browserBindingHash,
    expiresAt,
    nowIso,
  );

  const authUrl = new URL(metadata.authorization_endpoint);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', config.oidc.clientId);
  authUrl.searchParams.set('redirect_uri', config.oidc.redirectUri);
  authUrl.searchParams.set('scope', (config.oidc.scopes ?? ['openid', 'profile', 'email']).join(' '));
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('nonce', nonce);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  appendServerAuditLog(db, {
    workspaceId: null,
    actor: 'system:oidc-flow',
    action: 'oidc_login_initiated',
    resourceType: 'oidc_transaction',
    resourceId: stateHash.slice(0, 16),
    details: 'Initiated OIDC Authorization Code + PKCE S256 authentication request.',
  });

  return {
    authorizationUrl: authUrl.toString(),
    browserBindingToken,
    stateHash,
    expiresAt,
  };
}

/**
 * Cryptographically verifies an OIDC ID token using jose against the provider JWKS.
 * Enforces asymmetric algorithm allowlist, exact issuer, audience (and azp for multi-aud),
 * signature, expiry/nbf with bounded clock skew, nonce, non-empty sub, and email_verified === true.
 */
export async function verifyOidcIdToken(
  idToken: string,
  jwks: JSONWebKeySet,
  expected: {
    issuer: string;
    clientId: string;
    nonce: string;
    maxClockSkewSeconds: number;
    currentDate?: Date;
  },
): Promise<VerifiedOidcIdentity> {
  if (typeof idToken !== 'string' || idToken.trim().length === 0) {
    throw new OidcError(401, 'OIDC_INVALID_ID_TOKEN', 'Missing ID token in OIDC token response.');
  }

  let header: { alg?: string };
  try {
    header = decodeProtectedHeader(idToken);
  } catch {
    throw new OidcError(401, 'OIDC_INVALID_ID_TOKEN', 'Malformed ID token header.');
  }
  if (!header.alg || !ALLOWED_OIDC_SIGNING_ALGS.includes(header.alg as (typeof ALLOWED_OIDC_SIGNING_ALGS)[number])) {
    throw new OidcError(
      401,
      'OIDC_UNSUPPORTED_ALG',
      'ID token signing algorithm is not permitted.',
    );
  }

  const keySet = createLocalJWKSet(jwks);
  let payload: JWTPayload;
  try {
    const verified = await jwtVerify(idToken, keySet, {
      issuer: expected.issuer,
      audience: expected.clientId,
      algorithms: [...ALLOWED_OIDC_SIGNING_ALGS],
      clockTolerance: expected.maxClockSkewSeconds,
      currentDate: expected.currentDate,
      requiredClaims: ['iss', 'sub', 'aud', 'exp', 'iat'],
    });
    payload = verified.payload;
  } catch (err) {
    const code = (err as { code?: string })?.code;
    if (code === 'ERR_JWT_EXPIRED') {
      throw new OidcError(401, 'OIDC_TOKEN_EXPIRED', 'OIDC ID token has expired.');
    }
    if (code === 'ERR_JWT_CLAIM_VALIDATION_FAILED') {
      throw new OidcError(401, 'OIDC_CLAIM_INVALID', 'OIDC ID token claim validation failed.');
    }
    throw new OidcError(401, 'OIDC_SIGNATURE_INVALID', 'OIDC ID token signature verification failed.');
  }

  // OIDC Core 3.1.3.7: If aud has multiple values, azp MUST be present and match client_id.
  if (Array.isArray(payload.aud) && payload.aud.length > 1) {
    if (typeof payload.azp !== 'string' || payload.azp !== expected.clientId) {
      throw new OidcError(401, 'OIDC_AZP_MISMATCH', 'OIDC ID token azp does not match client ID.');
    }
  } else if (typeof payload.azp === 'string' && payload.azp !== expected.clientId) {
    throw new OidcError(401, 'OIDC_AZP_MISMATCH', 'OIDC ID token azp does not match client ID.');
  }

  if (typeof payload.nonce !== 'string' || !constantTimeEqual(payload.nonce, expected.nonce)) {
    throw new OidcError(401, 'OIDC_NONCE_MISMATCH', 'OIDC ID token nonce validation failed.');
  }

  if (typeof payload.sub !== 'string' || payload.sub.trim().length === 0 || payload.sub.length > 255) {
    throw new OidcError(401, 'OIDC_INVALID_SUBJECT', 'OIDC ID token is missing a valid subject.');
  }

  // Strict requirement: never accept an unverified email as proof of identity.
  if (payload.email_verified !== true) {
    throw new OidcError(
      403,
      'OIDC_EMAIL_UNVERIFIED',
      'OIDC identity provider did not verify the user email address.',
    );
  }
  const email = typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new OidcError(403, 'OIDC_EMAIL_MISSING', 'OIDC ID token is missing a valid verified email address.');
  }

  const displayNameRaw =
    typeof payload.name === 'string' && payload.name.trim()
      ? payload.name.trim()
      : typeof payload.preferred_username === 'string' && payload.preferred_username.trim()
        ? payload.preferred_username.trim()
        : email;

  return {
    issuer: normalizeIssuer(String(payload.iss)),
    subject: payload.sub.trim(),
    email,
    emailVerified: true,
    displayName: displayNameRaw.slice(0, 120),
    nonce: payload.nonce,
    exp: Number(payload.exp),
    iat: Number(payload.iat),
  };
}

export async function completeOidcCallback(
  db: DatabaseSync,
  config: ServerConfig,
  input: {
    code?: string | null;
    state?: string | null;
    error?: string | null;
    browserBindingToken?: string | null;
  },
  options?: OidcClientOptions,
): Promise<{ identity: VerifiedOidcIdentity; returnTo: string; stateHash: string }> {
  if (!config.oidc.configured || !config.oidc.issuerUrl || !config.oidc.clientId || !config.oidc.clientSecret || !config.oidc.redirectUri) {
    throw new OidcError(503, 'OIDC_NOT_CONFIGURED', 'OIDC identity provider is not configured.');
  }
  if (input.error) {
    throw new OidcError(401, 'OIDC_PROVIDER_ERROR', 'Identity provider declined the authentication request.');
  }
  const state = typeof input.state === 'string' ? input.state.trim() : '';
  const code = typeof input.code === 'string' ? input.code.trim() : '';
  const binding = typeof input.browserBindingToken === 'string' ? input.browserBindingToken.trim() : '';

  if (!state || /[\x00-\x1f\x7f]/.test(state)) {
    throw new OidcError(400, 'OIDC_INVALID_STATE', 'Missing or malformed OIDC state parameter.');
  }
  if (!code || /[\x00-\x1f\x7f]/.test(code)) {
    throw new OidcError(400, 'OIDC_INVALID_CODE', 'Missing or malformed OIDC authorization code.');
  }
  if (!binding) {
    throw new OidcError(401, 'OIDC_BINDING_MISSING', 'Missing browser-bound OIDC transaction cookie.');
  }

  const stateHash = sha256Hex(state);
  const nowMs = options?.nowMs ? options.nowMs() : Date.now();
  const nowIso = new Date(nowMs).toISOString();

  const txRow = db
    .prepare('SELECT * FROM oidc_auth_transactions WHERE state_hash = ?')
    .get(stateHash) as
    | {
        state_hash: string;
        nonce: string;
        code_verifier: string;
        redirect_uri: string;
        return_to: string;
        browser_binding_hash: string;
        expires_at: string;
        consumed_at: string | null;
      }
    | undefined;

  if (!txRow) {
    throw new OidcError(401, 'OIDC_STATE_INVALID', 'Invalid or unknown OIDC state parameter.');
  }
  if (txRow.consumed_at) {
    throw new OidcError(401, 'OIDC_STATE_REPLAYED', 'OIDC authentication state has already been used.');
  }
  if (txRow.expires_at <= nowIso) {
    throw new OidcError(401, 'OIDC_STATE_EXPIRED', 'OIDC authentication transaction has expired.');
  }
  if (!constantTimeEqual(sha256Hex(binding), txRow.browser_binding_hash)) {
    throw new OidcError(401, 'OIDC_BINDING_MISMATCH', 'OIDC browser binding verification failed.');
  }
  if (txRow.redirect_uri !== config.oidc.redirectUri) {
    throw new OidcError(401, 'OIDC_REDIRECT_MISMATCH', 'OIDC redirect URI mismatch.');
  }

  // Atomically mark consumed BEFORE calling token endpoint so concurrent replays fail closed.
  const consumed = db
    .prepare(
      `UPDATE oidc_auth_transactions
       SET consumed_at = ?
       WHERE state_hash = ? AND consumed_at IS NULL AND expires_at > ?`,
    )
    .run(nowIso, stateHash, nowIso);
  if (Number(consumed.changes ?? 0) !== 1) {
    throw new OidcError(401, 'OIDC_STATE_REPLAYED', 'OIDC authentication state has already been consumed.');
  }

  const metadata = await discoverOidcMetadata(config, options);

  const tokenParams = new URLSearchParams();
  tokenParams.set('grant_type', 'authorization_code');
  tokenParams.set('code', code);
  tokenParams.set('redirect_uri', txRow.redirect_uri);
  tokenParams.set('client_id', config.oidc.clientId);
  tokenParams.set('client_secret', config.oidc.clientSecret);
  tokenParams.set('code_verifier', txRow.code_verifier);

  const tokenResp = await oidcFetch(
    metadata.token_endpoint,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: tokenParams.toString(),
    },
    config,
    options,
  );
  if (!tokenResp.ok) {
    throw new OidcError(401, 'OIDC_TOKEN_EXCHANGE_FAILED', `OIDC token exchange failed (HTTP ${tokenResp.status}).`);
  }
  const tokenJson = (await tokenResp.json()) as { id_token?: unknown };
  if (typeof tokenJson.id_token !== 'string' || !tokenJson.id_token) {
    throw new OidcError(401, 'OIDC_INVALID_ID_TOKEN', 'OIDC token response omitted required id_token.');
  }

  const jwksResp = await oidcFetch(
    metadata.jwks_uri,
    { method: 'GET', headers: { Accept: 'application/json' } },
    config,
    options,
  );
  if (!jwksResp.ok) {
    throw new OidcError(502, 'OIDC_JWKS_FETCH_FAILED', `Unable to fetch OIDC JWKS (HTTP ${jwksResp.status}).`);
  }
  const jwks = (await jwksResp.json()) as JSONWebKeySet;
  if (!jwks || !Array.isArray(jwks.keys) || jwks.keys.length === 0) {
    throw new OidcError(502, 'OIDC_JWKS_INVALID', 'OIDC provider returned an empty or invalid JWKS.');
  }

  const identity = await verifyOidcIdToken(tokenJson.id_token, jwks, {
    issuer: metadata.issuer,
    clientId: config.oidc.clientId,
    nonce: txRow.nonce,
    maxClockSkewSeconds: config.oidc.maxClockSkewSeconds ?? 60,
    currentDate: new Date(nowMs),
  });

  return {
    identity,
    returnTo: sanitizeReturnTo(txRow.return_to),
    stateHash,
  };
}
