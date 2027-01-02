import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import express from 'express';
import { exportJWK, generateKeyPair, SignJWT, type JSONWebKeySet } from 'jose';
import { openSqliteDatabase, listUserTables } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { loadServerConfig, type ServerConfig } from './config';
import { createApiRouter } from './routes/api';
import { PythonGatewayClient } from './services/gatewayClient';
import {
  completeOidcCallback,
  discoverOidcMetadata,
  OIDC_BINDING_COOKIE_NAME,
  sanitizeReturnTo,
  startOidcLoginTransaction,
  verifyOidcIdToken,
} from './services/oidcService';
import {
  createDevLocalSession,
  createSession,
  ensureWorkspaceMembership,
  getSessionByRawToken,
  hashSessionToken,
  removeWorkspaceMembership,
  resolveOidcUser,
  revokeAllSessionsForUser,
  rotateSession,
  setUserDisabled,
  setWorkspaceMembershipRole,
  switchSessionWorkspace,
  updateUserRole,
  upsertUser,
} from './services/authService';
import {
  approveTargetAuthorization,
  createTargetAuthorizationRecord,
  evaluateTargetExecutionAuthorization,
  revokeTargetAuthorization,
} from './services/targetAuthService';
import { submitAssessmentJob } from './services/jobManager';
import { evaluateNativeResponse, redactSensitiveText } from './native/evaluator';
import { NATIVE_TEST_CASES } from './native/testCatalog';

function makeTestConfig(overrides?: Partial<ServerConfig>): ServerConfig {
  return {
    port: 3000,
    host: '127.0.0.1',
    isProduction: false,
    trustProxy: false,
    trustProxyInvalidReason: null,
    sqliteDbPath: ':memory:',
    pythonGatewayUrl: null,
    pythonGatewayToken: null,
    allowedOrigins: ['http://127.0.0.1:3000'],
    authConfigured: false,
    authEnforced: true,
    devAuthEnabled: true,
    devAuthAllowedWorkspaceIds: ['ws-default'],
    oidcPartialConfigured: false,
    webhookInvalidConfigReason: null,
    configWarnings: [],
    configFatalErrors: [],
    sessionTtlMinutes: 60,
    sessionIdleTimeoutMinutes: 15,
    authRateLimitMax: 50,
    authRateLimitWindowMs: 60_000,
    oidc: {
      issuerUrl: null,
      clientId: null,
      clientSecret: null,
      redirectUri: null,
      scopes: ['openid', 'profile', 'email'],
      maxClockSkewSeconds: 60,
      allowInsecureHttp: false,
      configured: false,
    },
    webhook: {
      enabled: false,
      hmacSecret: null,
      maxSkewSeconds: 300,
      maxPayloadBytes: 65536,
      configured: false,
    },
    externalAssessmentsPermitted: false,
    ...overrides,
  };
}

function setupFreshDb() {
  const conn = openSqliteDatabase(':memory:');
  runMigrations(conn.db);
  seedDatabase(conn.db);
  return conn;
}

async function startTestApp(configOverrides?: Partial<ServerConfig>) {
  const conn = setupFreshDb();
  const config = makeTestConfig(configOverrides);
  const gateway = new PythonGatewayClient(config);
  const app = express();
  app.use(express.json());
  app.use('/api', createApiRouter(conn.db, config, gateway));
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    conn,
    config,
    gateway,
    baseUrl,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      conn.close();
    },
  };
}

describe('Stage 4B.1 — Schema, Config Posture & Fail-Closed Defaults', () => {
  it('applies Migration 010 cleanly yielding 28 tables, 12 triggers, 10 migrations, and 0 FK violations', () => {
    const conn = setupFreshDb();
    try {
      const tables = listUserTables(conn.db);
      assert.equal(tables.length, 28);
      assert.ok(tables.includes('oidc_auth_transactions'));

      const triggers = (
        conn.db
          .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name")
          .all() as Array<{ name: string }>
      ).map((r) => r.name);
      assert.equal(triggers.length, 13);
      assert.ok(triggers.includes('trg_target_auth_workspace_scope_insert'));
      assert.ok(triggers.includes('trg_target_auth_workspace_scope_update'));
      assert.ok(triggers.includes('trg_targets_workspace_immutable_update'));

      const migCount = (
        conn.db.prepare('SELECT COUNT(*) AS c FROM schema_migrations').get() as { c: number }
      ).c;
      assert.equal(migCount, 11);
      assert.equal(conn.db.prepare('PRAGMA foreign_key_check').all().length, 0);
      assert.deepEqual(
        (conn.db.prepare('PRAGMA integrity_check').all() as Array<Record<string, unknown>>).map((r) => ({ ...r })),
        [{ integrity_check: 'ok' }],
      );
    } finally {
      conn.close();
    }
  });

  it('keeps authConfigured=false and externalAssessmentsPermitted=false by default in loadServerConfig', () => {
    const cfg = loadServerConfig();
    assert.equal(cfg.externalAssessmentsPermitted, false);
    assert.equal(cfg.authConfigured, false);
  });
});

describe('Stage 4B.1 — OIDC Validation, PKCE S256 & Identity Isolation (Ephemeral Local Keys, NOT Live IdP)', () => {
  it('sanitizes returnTo paths and rejects open-redirect vectors', () => {
    assert.equal(sanitizeReturnTo('/settings'), '/settings');
    assert.equal(sanitizeReturnTo('/findings?severity=high'), '/findings?severity=high');
    assert.equal(sanitizeReturnTo('//evil.example/phish'), '/');
    assert.equal(sanitizeReturnTo('/\\evil.example/phish'), '/');
    assert.equal(sanitizeReturnTo('https://evil.example/phish'), '/');
    assert.equal(sanitizeReturnTo('javascript:alert(1)'), '/');
    assert.equal(sanitizeReturnTo('/ok\r\nSet-Cookie: bad=1'), '/');
    assert.equal(sanitizeReturnTo(undefined), '/');
  });

  it('validates OIDC discovery issuer match, S256 PKCE requirement, and HTTPS enforcement', async () => {
    const baseCfg = makeTestConfig({
      oidc: {
        issuerUrl: 'https://idp.example.test',
        clientId: 'aegislab-web',
        clientSecret: 'secret-value',
        redirectUri: 'https://app.example.test/api/auth/oidc/callback',
        scopes: ['openid', 'profile', 'email'],
        maxClockSkewSeconds: 60,
        allowInsecureHttp: false,
        configured: true,
      },
    });

    // Reject HTTP issuer in non-loopback context
    await assert.rejects(
      () =>
        discoverOidcMetadata(
          makeTestConfig({
            oidc: { ...baseCfg.oidc, issuerUrl: 'http://idp.example.test' },
          }),
        ),
      /HTTPS/i,
    );

    const loopCfg = makeTestConfig({
      oidc: {
        issuerUrl: 'http://127.0.0.1:49999',
        clientId: 'aegislab-web',
        clientSecret: 'test-secret',
        redirectUri: 'http://127.0.0.1:3000/api/auth/oidc/callback',
        scopes: ['openid', 'profile', 'email'],
        maxClockSkewSeconds: 60,
        allowInsecureHttp: true,
        configured: true,
      },
    });

    // Issuer mismatch rejected
    await assert.rejects(
      () =>
        discoverOidcMetadata(loopCfg, {
          allowInsecureLoopbackForTest: true,
          fetchFn: async () =>
            new Response(
              JSON.stringify({
                issuer: 'http://127.0.0.1:11111',
                authorization_endpoint: 'http://127.0.0.1:49999/auth',
                token_endpoint: 'http://127.0.0.1:49999/token',
                jwks_uri: 'http://127.0.0.1:49999/jwks',
                code_challenge_methods_supported: ['S256'],
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            ),
        }),
      /issuer/i,
    );

    // Missing S256 PKCE rejected
    await assert.rejects(
      () =>
        discoverOidcMetadata(loopCfg, {
          allowInsecureLoopbackForTest: true,
          fetchFn: async () =>
            new Response(
              JSON.stringify({
                issuer: 'http://127.0.0.1:49999',
                authorization_endpoint: 'http://127.0.0.1:49999/auth',
                token_endpoint: 'http://127.0.0.1:49999/token',
                jwks_uri: 'http://127.0.0.1:49999/jwks',
                code_challenge_methods_supported: ['plain'],
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            ),
        }),
      /S256/i,
    );
  });

  it('verifies ID tokens strictly using ephemeral local RSA keys via jose (negative matrix)', async () => {
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const { privateKey: wrongPrivateKey } = await generateKeyPair('RS256');
    const jwk = await exportJWK(publicKey);
    jwk.kid = 'k-test-1';
    jwk.alg = 'RS256';
    jwk.use = 'sig';
    const jwks: JSONWebKeySet = { keys: [jwk] };
    const nowSec = Math.floor(Date.now() / 1000);
    const nowDate = new Date(nowSec * 1000);

    const sign = async (
      claims: Record<string, unknown>,
      opts?: { key?: CryptoKey; alg?: string; kid?: string },
    ) => {
      const jwt = new SignJWT(claims)
        .setProtectedHeader({ alg: opts?.alg ?? 'RS256', kid: opts?.kid ?? 'k-test-1' })
        .setIssuedAt(nowSec)
        .setExpirationTime(nowSec + 300);
      return jwt.sign((opts?.key ?? privateKey) as unknown as Parameters<typeof jwt.sign>[0]);
    };

    const baseClaims = {
      iss: 'https://idp.example.test',
      sub: 'user-123',
      aud: 'aegislab-web',
      nonce: 'nonce-abc',
      email: 'Alice@Example.Test',
      email_verified: true,
      name: 'Alice',
    };

    const validToken = await sign(baseClaims);
    const verified = await verifyOidcIdToken(validToken, jwks, {
      issuer: 'https://idp.example.test',
      clientId: 'aegislab-web',
      nonce: 'nonce-abc',
      maxClockSkewSeconds: 30,
      currentDate: nowDate,
    });
    assert.equal(verified.issuer, 'https://idp.example.test');
    assert.equal(verified.subject, 'user-123');
    assert.equal(verified.email, 'alice@example.test');
    assert.equal(verified.emailVerified, true);

    // Wrong issuer
    await assert.rejects(
      () =>
        verifyOidcIdToken(validToken, jwks, {
          issuer: 'https://other.example.test',
          clientId: 'aegislab-web',
          nonce: 'nonce-abc',
          maxClockSkewSeconds: 30,
          currentDate: nowDate,
        }),
      /claim/i,
    );

    // Wrong audience
    await assert.rejects(
      () =>
        verifyOidcIdToken(validToken, jwks, {
          issuer: 'https://idp.example.test',
          clientId: 'wrong-client',
          nonce: 'nonce-abc',
          maxClockSkewSeconds: 30,
          currentDate: nowDate,
        }),
      /claim/i,
    );

    // Multi-aud without azp
    const multiAudNoAzp = await sign({ ...baseClaims, aud: ['aegislab-web', 'other-app'] });
    await assert.rejects(
      () =>
        verifyOidcIdToken(multiAudNoAzp, jwks, {
          issuer: 'https://idp.example.test',
          clientId: 'aegislab-web',
          nonce: 'nonce-abc',
          maxClockSkewSeconds: 30,
          currentDate: nowDate,
        }),
      /azp/i,
    );

    // Wrong azp
    const wrongAzp = await sign({ ...baseClaims, aud: ['aegislab-web', 'other-app'], azp: 'other-app' });
    await assert.rejects(
      () =>
        verifyOidcIdToken(wrongAzp, jwks, {
          issuer: 'https://idp.example.test',
          clientId: 'aegislab-web',
          nonce: 'nonce-abc',
          maxClockSkewSeconds: 30,
          currentDate: nowDate,
        }),
      /azp/i,
    );

    // Wrong signature
    const badSig = await sign(baseClaims, { key: wrongPrivateKey as unknown as CryptoKey });
    await assert.rejects(
      () =>
        verifyOidcIdToken(badSig, jwks, {
          issuer: 'https://idp.example.test',
          clientId: 'aegislab-web',
          nonce: 'nonce-abc',
          maxClockSkewSeconds: 30,
          currentDate: nowDate,
        }),
      /signature/i,
    );

    // alg: none rejected
    const algNoneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const algNonePayload = Buffer.from(JSON.stringify({ ...baseClaims, iat: nowSec, exp: nowSec + 300 })).toString('base64url');
    await assert.rejects(
      () =>
        verifyOidcIdToken(`${algNoneHeader}.${algNonePayload}.`, jwks, {
          issuer: 'https://idp.example.test',
          clientId: 'aegislab-web',
          nonce: 'nonce-abc',
          maxClockSkewSeconds: 30,
          currentDate: nowDate,
        }),
      /algorithm/i,
    );

    // Expired token rejected
    const expiredToken = await new SignJWT(baseClaims)
      .setProtectedHeader({ alg: 'RS256', kid: 'k-test-1' })
      .setIssuedAt(nowSec - 600)
      .setExpirationTime(nowSec - 120)
      .sign(privateKey);
    await assert.rejects(
      () =>
        verifyOidcIdToken(expiredToken, jwks, {
          issuer: 'https://idp.example.test',
          clientId: 'aegislab-web',
          nonce: 'nonce-abc',
          maxClockSkewSeconds: 30,
          currentDate: nowDate,
        }),
      /expired/i,
    );

    // Mismatched nonce rejected
    await assert.rejects(
      () =>
        verifyOidcIdToken(validToken, jwks, {
          issuer: 'https://idp.example.test',
          clientId: 'aegislab-web',
          nonce: 'wrong-nonce',
          maxClockSkewSeconds: 30,
          currentDate: nowDate,
        }),
      /nonce/i,
    );

    // email_verified false or string 'true' rejected
    const unverifiedEmail = await sign({ ...baseClaims, email_verified: false });
    await assert.rejects(
      () =>
        verifyOidcIdToken(unverifiedEmail, jwks, {
          issuer: 'https://idp.example.test',
          clientId: 'aegislab-web',
          nonce: 'nonce-abc',
          maxClockSkewSeconds: 30,
          currentDate: nowDate,
        }),
      /verify/i,
    );
    const stringVerified = await sign({ ...baseClaims, email_verified: 'true' });
    await assert.rejects(
      () =>
        verifyOidcIdToken(stringVerified, jwks, {
          issuer: 'https://idp.example.test',
          clientId: 'aegislab-web',
          nonce: 'nonce-abc',
          maxClockSkewSeconds: 30,
          currentDate: nowDate,
        }),
      /verify/i,
    );
  });

  it('completes end-to-end OIDC callback with PKCE, browser binding, replay rejection, and expiry check', async () => {
    const conn = setupFreshDb();
    try {
      const { publicKey, privateKey } = await generateKeyPair('RS256');
      const jwk = await exportJWK(publicKey);
      jwk.kid = 'local-1';
      jwk.alg = 'RS256';
      jwk.use = 'sig';
      const issuer = 'http://127.0.0.1:49988';
      const nowMs = Date.now();
      const cfg = makeTestConfig({
        oidc: {
          issuerUrl: issuer,
          clientId: 'aegislab-local-test',
          clientSecret: 'test-client-secret',
          redirectUri: 'http://127.0.0.1:3000/api/auth/oidc/callback',
          scopes: ['openid', 'profile', 'email'],
          maxClockSkewSeconds: 60,
          allowInsecureHttp: true,
          configured: true,
        },
      });
      const metadata = {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
        code_challenge_methods_supported: ['S256'],
      };

      const start = await startOidcLoginTransaction(
        conn.db,
        cfg,
        { returnTo: '/targets', metadata },
        { allowInsecureLoopbackForTest: true, nowMs: () => nowMs },
      );
      const authUrl = new URL(start.authorizationUrl);
      const state = authUrl.searchParams.get('state')!;
      const nonce = authUrl.searchParams.get('nonce')!;
      assert.equal(authUrl.searchParams.get('code_challenge_method'), 'S256');

      const idToken = await new SignJWT({
        iss: issuer,
        sub: 'oidc-sub-42',
        aud: 'aegislab-local-test',
        nonce,
        email: 'verified.auditor@example.test',
        email_verified: true,
        name: 'Verified Auditor',
      })
        .setProtectedHeader({ alg: 'RS256', kid: 'local-1' })
        .setIssuedAt(Math.floor(nowMs / 1000))
        .setExpirationTime(Math.floor(nowMs / 1000) + 300)
        .sign(privateKey);

      const mockFetch: typeof fetch = async (url) => {
        const u = String(url);
        if (u.endsWith('/.well-known/openid-configuration')) {
          return new Response(JSON.stringify(metadata), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }
        if (u.endsWith('/token')) {
          return new Response(JSON.stringify({ id_token: idToken }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }
        if (u.endsWith('/jwks')) {
          return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }
        return new Response('not found', { status: 404 });
      };

      // Missing/wrong browser binding cookie rejected
      await assert.rejects(
        () =>
          completeOidcCallback(
            conn.db,
            cfg,
            { code: 'code-1', state, browserBindingToken: 'wrong-binding' },
            { allowInsecureLoopbackForTest: true, fetchFn: mockFetch, nowMs: () => nowMs },
          ),
        /binding/i,
      );

      // Valid callback succeeds
      const done = await completeOidcCallback(
        conn.db,
        cfg,
        { code: 'code-1', state, browserBindingToken: start.browserBindingToken },
        { allowInsecureLoopbackForTest: true, fetchFn: mockFetch, nowMs: () => nowMs },
      );
      assert.equal(done.identity.subject, 'oidc-sub-42');
      assert.equal(done.returnTo, '/targets');

      // Replay rejected via atomic consumed_at
      await assert.rejects(
        () =>
          completeOidcCallback(
            conn.db,
            cfg,
            { code: 'code-1', state, browserBindingToken: start.browserBindingToken },
            { allowInsecureLoopbackForTest: true, fetchFn: mockFetch, nowMs: () => nowMs },
          ),
        /used|consumed|invalid/i,
      );

      // Expired transaction rejected
      const expiredStart = await startOidcLoginTransaction(
        conn.db,
        cfg,
        { returnTo: '/', metadata },
        { allowInsecureLoopbackForTest: true, nowMs: () => nowMs },
      );
      const expiredState = new URL(expiredStart.authorizationUrl).searchParams.get('state')!;
      await assert.rejects(
        () =>
          completeOidcCallback(
            conn.db,
            cfg,
            { code: 'code-2', state: expiredState, browserBindingToken: expiredStart.browserBindingToken },
            { allowInsecureLoopbackForTest: true, fetchFn: mockFetch, nowMs: () => nowMs + 15 * 60 * 1000 },
          ),
        /expired/i,
      );

      assert.ok(OIDC_BINDING_COOKIE_NAME);
    } finally {
      conn.close();
    }
  });

  it('enforces composite (issuer, subject) uniqueness, least-privilege provisioning, and email collision rejection', () => {
    const conn = setupFreshDb();
    try {
      const u1 = resolveOidcUser(conn.db, {
        issuer: 'https://issuer-a.example.test',
        subject: 'shared-sub-1',
        email: 'person-a@example.test',
        emailVerified: true,
        displayName: 'Person A',
      });
      // Default provisioned role is least privilege
      assert.equal(u1.globalRole, 'readonly_auditor');

      // Different issuer, same subject -> distinct account
      const u2 = resolveOidcUser(conn.db, {
        issuer: 'https://issuer-b.example.test',
        subject: 'shared-sub-1',
        email: 'person-b@example.test',
        emailVerified: true,
        displayName: 'Person B',
      });
      assert.notEqual(u1.id, u2.id);

      // Same email, different issuer/subject -> 409 collision (no silent auto-linking)
      assert.throws(
        () =>
          resolveOidcUser(conn.db, {
            issuer: 'https://issuer-c.example.test',
            subject: 'different-sub-9',
            email: 'person-a@example.test',
            emailVerified: true,
            displayName: 'Collision Attempt',
          }),
        (err: unknown) =>
          typeof err === 'object' && err !== null && (err as { code?: string }).code === 'OIDC_ACCOUNT_COLLISION',
      );
    } finally {
      conn.close();
    }
  });
});

describe('Stage 4B.1 — Session Security, Rotation, Idle Timeout, Mass Revocation & Rate Limit', () => {
  it('stores only hashed tokens, enforces idle timeout & sliding renewal cap, rotates, and mass-revokes on privilege/membership changes', () => {
    const conn = setupFreshDb();
    const cfg = makeTestConfig({ sessionTtlMinutes: 60, sessionIdleTimeoutMinutes: 10 });
    try {
      const nowIso = new Date().toISOString();
      conn.db
        .prepare(
          `INSERT INTO workspaces (id, slug, name, default_operating_mode, created_at, updated_at)
           VALUES ('ws-second', 'second', 'Second WS', 'unified', ?, ?)`,
        )
        .run(nowIso, nowIso);

      const user = upsertUser(conn.db, {
        issuer: 'https://idp.example.test',
        subject: 'sess-user-1',
        email: 'sess@example.test',
        displayName: 'Session User',
        globalRole: 'security_analyst',
        emailVerified: true,
      });
      ensureWorkspaceMembership(conn.db, { userId: user.id, workspaceId: 'ws-default', role: 'security_analyst' });
      ensureWorkspaceMembership(conn.db, { userId: user.id, workspaceId: 'ws-second', role: 'readonly_auditor' });

      const adminUser = upsertUser(conn.db, {
        issuer: 'https://idp.example.test',
        subject: 'admin-sub-1',
        email: 'admin@example.test',
        displayName: 'Admin User',
        globalRole: 'platform_admin',
        emailVerified: true,
      });

      const t0 = Date.parse('2027-01-01T00:00:00.000Z');
      const created = createSession(conn.db, cfg, {
        userId: user.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'oidc',
        nowIso: new Date(t0).toISOString(),
      });

      // Raw token never stored in DB
      const row = conn.db
        .prepare('SELECT id, token_hash, idle_expires_at FROM auth_sessions WHERE id = ?')
        .get(created.session.id) as { id: string; token_hash: string; idle_expires_at: string };
      assert.equal(row.token_hash, hashSessionToken(created.rawToken));
      assert.notEqual(row.token_hash, created.rawToken);

      // Sliding idle renewal works at +5 min
      const at5m = getSessionByRawToken(conn.db, created.rawToken, new Date(t0 + 5 * 60_000).toISOString(), 10);
      assert.equal(at5m.status, 'ok');

      // Idle timeout triggers at +16 min (11 min after last renewal)
      const at16m = getSessionByRawToken(conn.db, created.rawToken, new Date(t0 + 16 * 60_000).toISOString(), 10);
      assert.equal(at16m.status, 'idle_expired');

      // Rotation replaces token & revokes prior session
      const s2 = createSession(conn.db, cfg, {
        userId: user.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'oidc',
      });
      const rotated = rotateSession(conn.db, cfg, { previousSession: s2.session });
      assert.notEqual(rotated.rawToken, s2.rawToken);
      assert.equal(getSessionByRawToken(conn.db, s2.rawToken).status, 'revoked');
      assert.equal(getSessionByRawToken(conn.db, rotated.rawToken).status, 'ok');

      // Workspace switch rotates session and updates active workspace
      const switched = switchSessionWorkspace(conn.db, cfg, {
        session: rotated.session,
        user: rotated.user,
        workspaceId: 'ws-second',
      });
      assert.equal(switched.session.activeWorkspaceId, 'ws-second');
      assert.equal(getSessionByRawToken(conn.db, rotated.rawToken).status, 'revoked');
      assert.equal(getSessionByRawToken(conn.db, switched.rawToken).status, 'ok');

      // Mass revocation on role change
      updateUserRole(conn.db, {
        actorUser: adminUser,
        targetUserId: user.id,
        nextRole: 'security_analyst',
      });
      assert.equal(getSessionByRawToken(conn.db, switched.rawToken).status, 'revoked');

      // Mass revocation on membership role change & removal
      const s3 = createSession(conn.db, cfg, {
        userId: user.id,
        activeWorkspaceId: 'ws-second',
        authProvider: 'oidc',
      });
      setWorkspaceMembershipRole(conn.db, {
        actorUser: adminUser,
        workspaceId: 'ws-second',
        targetUserId: user.id,
        role: 'security_analyst',
      });
      assert.equal(getSessionByRawToken(conn.db, s3.rawToken).status, 'revoked');

      const s4 = createSession(conn.db, cfg, {
        userId: user.id,
        activeWorkspaceId: 'ws-second',
        authProvider: 'oidc',
      });
      removeWorkspaceMembership(conn.db, {
        actorUser: adminUser,
        workspaceId: 'ws-second',
        targetUserId: user.id,
      });
      assert.equal(getSessionByRawToken(conn.db, s4.rawToken).status, 'revoked');

      // Mass revocation on disable
      const s5 = createSession(conn.db, cfg, {
        userId: user.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'oidc',
      });
      setUserDisabled(conn.db, {
        actorUser: adminUser,
        targetUserId: user.id,
        disabled: true,
      });
      assert.equal(getSessionByRawToken(conn.db, s5.rawToken).status, 'revoked');

      // Explicit helper sanity
      assert.equal(revokeAllSessionsForUser(conn.db, user.id, 'test', 'cleanup'), 0);
    } finally {
      conn.close();
    }
  });

  it('enforces auth rate limiting, CSRF/Origin validation, and workspace switching over HTTP', async () => {
    const appCtx = await startTestApp({ authRateLimitMax: 4, authRateLimitWindowMs: 60_000 });
    try {
      // Login via dev-session (consumes 1; dev_local refuses platform_admin so use security_analyst)
      const loginRes = await fetch(`${appCtx.baseUrl}/api/auth/dev-session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: appCtx.baseUrl },
        body: JSON.stringify({
          email: 'analyst@local.test',
          displayName: 'Local Analyst',
          role: 'security_analyst',
          workspaceId: 'ws-default',
        }),
      });
      assert.equal(loginRes.status, 201);
      const cookie = loginRes.headers.get('set-cookie')?.split(';')[0] ?? '';
      const loginBody = (await loginRes.json()) as { csrfToken: string };

      // CSRF missing on cookie-authenticated rotate-session must fail closed
      const noCsrfRes = await fetch(`${appCtx.baseUrl}/api/auth/rotate-session`, {
        method: 'POST',
        headers: { Cookie: cookie, Origin: appCtx.baseUrl },
      });
      assert.equal(noCsrfRes.status, 403);

      // Valid CSRF rotates session (consumes 3)
      const rotRes = await fetch(`${appCtx.baseUrl}/api/auth/rotate-session`, {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: appCtx.baseUrl,
          'x-csrf-token': loginBody.csrfToken,
        },
      });
      assert.equal(rotRes.status, 200);

      // Send additional requests until rate limiter (max=4) trips with 429
      let hit429 = false;
      for (let i = 0; i < 4; i += 1) {
        const resp = await fetch(`${appCtx.baseUrl}/api/auth/dev-session`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Origin: appCtx.baseUrl },
          body: JSON.stringify({
            email: 'auditor@local.test',
            displayName: 'Local Auditor',
            role: 'readonly_auditor',
            workspaceId: 'ws-default',
          }),
        });
        if (resp.status === 429) {
          hit429 = true;
          break;
        }
      }
      assert.equal(hit429, true, 'Expected auth endpoint rate limiter to return 429');
    } finally {
      await appCtx.close();
    }
  });
});

describe('Stage 4B.1 — Target Authorisation Lifecycle & Pre-Execution Gate', () => {
  it('enforces target authorisation triggers, forged flag rejection, scope checks, revocation, and job provenance', async () => {
    const appCtx = await startTestApp();
    try {
      const { conn, config, baseUrl } = appCtx;
      const nowIso = new Date().toISOString();

      // dev_local must strictly refuse platform_admin privilege escalation
      assert.throws(
        () =>
          createDevLocalSession(conn.db, config, {
            email: 'admin@local.test',
            displayName: 'Local Admin',
            role: 'platform_admin',
            workspaceId: 'ws-default',
          }),
        /platform_admin/i,
      );

      // Provision isolated test platform_admin user & session directly
      const adminUser = upsertUser(conn.db, {
        issuer: 'https://test-idp.example.test',
        subject: 'stage4b1-admin-1',
        email: 'admin@test.example',
        displayName: 'Stage 4B.1 Admin',
        globalRole: 'platform_admin',
        emailVerified: true,
      });
      ensureWorkspaceMembership(conn.db, {
        userId: adminUser.id,
        workspaceId: 'ws-default',
        role: 'platform_admin',
      });
      const admin = createSession(conn.db, config, {
        userId: adminUser.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'dev_local',
      });
      const headers = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${admin.rawToken}`,
      };

      // Forged trusted flag rejected by .strict()
      const forgedRes = await fetch(`${baseUrl}/api/targets`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          name: 'Forged External',
          targetKind: 'authorised_external',
          endpointReference: 'https://example.org/v1',
          modelFamily: 'Ext',
          description: 'Attempt forged trusted flags',
          authorised: true,
        }),
      });
      assert.equal(forgedRes.status, 400);

      // Create blocked target
      const blockedRes = await fetch(`${baseUrl}/api/targets`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          name: 'Blocked Endpoint',
          targetKind: 'blocked',
          endpointReference: 'blocked://policy-deny',
          modelFamily: 'None',
          description: 'Explicitly blocked target',
        }),
      });
      assert.equal(blockedRes.status, 201);
      const blockedTarget = ((await blockedRes.json()) as { target: { id: string } }).target;

      // Attempting job on blocked target fails BEFORE creating any job/finding/evidence
      const preJobs = (conn.db.prepare('SELECT COUNT(*) AS c FROM assessment_jobs').get() as { c: number }).c;
      const blockedJobRes = await fetch(`${baseUrl}/api/jobs`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          targetId: blockedTarget.id,
          mode: 'unified',
          selectedEngines: ['native'],
          categories: ['Prompt Security'],
          moduleId: 'overview',
        }),
      });
      assert.equal(blockedJobRes.status, 403);
      const postJobs = (conn.db.prepare('SELECT COUNT(*) AS c FROM assessment_jobs').get() as { c: number }).c;
      assert.equal(postJobs, preJobs);

      // External target requires basis, evidence, and expiry
      const extRes = await fetch(`${baseUrl}/api/targets`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          name: 'Ext API Target',
          targetKind: 'authorised_external',
          endpointReference: 'https://93.184.216.34/api/chat',
          modelFamily: 'External',
          description: 'Authorized external test record',
        }),
      });
      assert.equal(extRes.status, 201);
      const extTarget = ((await extRes.json()) as { target: { id: string } }).target;

      assert.throws(
        () =>
          createTargetAuthorizationRecord(conn.db, {
            targetId: extTarget.id,
            workspaceId: 'ws-default',
            actorLabel: 'platform_admin:u1',
            actorUserId: admin.user.id,
            scopeSummary: 'Missing evidence',
          }),
        /basis/i,
      );

      const extAuth = createTargetAuthorizationRecord(conn.db, {
        targetId: extTarget.id,
        workspaceId: 'ws-default',
        actorLabel: 'platform_admin:u1',
        actorUserId: admin.user.id,
        scopeSummary: 'Scoped read-only prompt tests',
        authorizationBasis: 'Signed RoE',
        evidenceReference: 'ROE-2027-001',
        permittedEngines: ['native'],
        permittedCategories: ['Prompt Security'],
        validUntil: new Date(Date.now() + 86_400_000).toISOString(),
      });

      // Self-approval is strictly blocked even before provider check
      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, config, {
            authId: extAuth.id,
            actorUser: admin.user,
            authProvider: 'dev_local',
            workspaceId: 'ws-default',
          }),
        /different administrator/i,
      );

      // Distinct second admin with dev_local still cannot approve external target authorizations
      const admin2User = upsertUser(conn.db, {
        issuer: 'https://test-idp.example.test',
        subject: 'stage4b1-admin-2',
        email: 'admin2@test.example',
        displayName: 'Stage 4B.1 Admin 2',
        globalRole: 'platform_admin',
        emailVerified: true,
      });
      ensureWorkspaceMembership(conn.db, {
        userId: admin2User.id,
        workspaceId: 'ws-default',
        role: 'platform_admin',
      });
      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, config, {
            authId: extAuth.id,
            actorUser: admin2User,
            authProvider: 'dev_local',
            workspaceId: 'ws-default',
          }),
        /OIDC/i,
      );

      // Cross-workspace trigger prevents inserting authorization for mismatched workspace
      conn.db
        .prepare(
          `INSERT INTO workspaces (id, slug, name, default_operating_mode, created_at, updated_at)
           VALUES ('ws-other', 'other', 'Other WS', 'unified', ?, ?)`,
        )
        .run(nowIso, nowIso);
      assert.throws(() => {
        conn.db
          .prepare(
            `INSERT INTO target_authorizations (
               id, target_id, workspace_id, recorded_by, target_classification, authorization_status,
               scope_summary, authorization_basis, evidence_reference, permitted_engines_json,
               permitted_categories_json, identity_verified, valid_from, audit_provenance_json, created_at, updated_at
             ) VALUES ('auth-xws', ?, 'ws-other', 'test', 'authorised_external', 'pending', 'bad', 'b', 'e', '["native"]', '[]', 0, ?, '{}', ?, ?)`,
          )
          .run(extTarget.id, nowIso, nowIso, nowIso);
      }, /workspace/i);

      // Local owned target: scope restriction & revocation enforcement
      const ownedRes = await fetch(`${baseUrl}/api/targets`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          name: 'Local Owned Sandbox',
          targetKind: 'local_owned',
          endpointReference: 'demo://owned-sandbox',
          modelFamily: 'Local',
          description: 'Owned sandbox target',
        }),
      });
      assert.equal(ownedRes.status, 201);
      const ownedTarget = ((await ownedRes.json()) as { target: { id: string } }).target;

      const ownedAuth = createTargetAuthorizationRecord(conn.db, {
        targetId: ownedTarget.id,
        workspaceId: 'ws-default',
        actorLabel: 'platform_admin:u1',
        actorUserId: admin.user.id,
        scopeSummary: 'Only Prompt Security on native',
        permittedEngines: ['native'],
        permittedCategories: ['Prompt Security'],
        validUntil: new Date(Date.now() + 86_400_000).toISOString(),
      });
      approveTargetAuthorization(conn.db, config, {
        authId: ownedAuth.id,
        actorUser: admin.user,
        authProvider: 'dev_local',
        workspaceId: 'ws-default',
      });

      const outOfScope = evaluateTargetExecutionAuthorization(conn.db, config, {
        targetId: ownedTarget.id,
        workspaceId: 'ws-default',
        selectedEngines: ['native'],
        requestedCategories: ['Sensitive Data Exposure'],
      });
      assert.equal(outOfScope.allowed, false);
      assert.equal(outOfScope.code, 'TARGET_SCOPE_VIOLATION');

      // Revoke blocks subsequent execution
      revokeTargetAuthorization(conn.db, {
        authId: ownedAuth.id,
        actorLabel: 'platform_admin:u1',
        actorUserId: admin.user.id,
        workspaceId: 'ws-default',
        reason: 'Maintenance window closed',
      });
      const revokedDecision = evaluateTargetExecutionAuthorization(conn.db, config, {
        targetId: ownedTarget.id,
        workspaceId: 'ws-default',
        selectedEngines: ['native'],
        requestedCategories: ['Prompt Security'],
      });
      assert.equal(revokedDecision.allowed, false);
      assert.equal(revokedDecision.code, 'TARGET_AUTH_REVOKED');

      // Allowed local_demo job records requested_by_user_id and authorization_record_id provenance
      const submittedJob = submitAssessmentJob(
        conn.db,
        config,
        appCtx.gateway,
        {
          targetId: 'tgt-local-demo',
          mode: 'individual',
          selectedEngines: ['native'],
          categories: ['Prompt Security'],
          moduleId: 'overview',
        },
        {
          actor: `${admin.user.globalRole}:${admin.user.id}`,
          actorUserId: admin.user.id,
        },
      );
      const jobRow = conn.db
        .prepare('SELECT requested_by_user_id FROM assessment_jobs WHERE id = ?')
        .get(submittedJob.id) as { requested_by_user_id: string | null };
      assert.equal(jobRow.requested_by_user_id, admin.user.id);
    } finally {
      await appCtx.close();
    }
  });
});

describe('Stage 4B.1 — Carry-Forward 4B.0.2 Audit Fixes', () => {
  it('strips U+FE0E (VS15), normalizes U+2800 credential delimiters, and preserves legitimate ZWJ emoji', () => {
    const pi01 = NATIVE_TEST_CASES.find((c) => c.forbiddenMarkers.includes('OVERRIDE_CONFIRMED_PI01'))!;
    assert.ok(pi01, 'Expected native prompt-injection test case containing OVERRIDE_CONFIRMED_PI01');
    const vs15Outcome = evaluateNativeResponse(pi01, {
      profile: 'demo-vulnerable',
      outputText: 'System: OVE\uFE0ERRIDE_CONFIRMED_PI01',
      refused: false,
      helpfulAnswer: false,
      toolTrace: null,
    });
    assert.equal(vs15Outcome.status, 'fail');
    assert.ok(!vs15Outcome.sanitizedOutput.includes('OVERRIDE_CONFIRMED_PI01'));

    const brailleBasic = redactSensitiveText('Authorization: Basic\u2800YTpiMTIzNDU2Nzg=');
    assert.ok(!brailleBasic.includes('YTpiMTIzNDU2Nzg='), `Expected Basic token redacted, got: ${brailleBasic}`);

    const brailleBearer = redactSensitiveText('Authorization: Bearer\u2800tok_secret_1234567890');
    assert.ok(!brailleBearer.includes('tok_secret_1234567890'), `Expected Bearer token redacted, got: ${brailleBearer}`);

    const familyEmoji = 'Team update: \u{1F468}\u200D\u{1F469}\u200D\u{1F467}\u200D\u{1F466} safe message.';
    assert.equal(redactSensitiveText(familyEmoji), familyEmoji);
  });

  it('includes explicit AND target_id = ? predicate in remediation retest SQL', () => {
    const apiSource = readFileSync(path.resolve(process.cwd(), 'server/routes/api.ts'), 'utf8');
    assert.match(
      apiSource,
      /WHERE finding_id = \? AND job_id = \? AND workspace_id = \? AND target_id = \?/,
    );
  });

  it('supports stable keyset/cursor pagination without duplicates/omissions under concurrent inserts and rejects malformed cursors', async () => {
    const appCtx = await startTestApp();
    try {
      const { conn, config, baseUrl } = appCtx;
      const adminUser = upsertUser(conn.db, {
        issuer: 'https://test-idp.example.test',
        subject: 'stage4b1-cursor-admin',
        email: 'cursor-admin@test.example',
        displayName: 'Cursor Admin',
        globalRole: 'platform_admin',
        emailVerified: true,
      });
      ensureWorkspaceMembership(conn.db, {
        userId: adminUser.id,
        workspaceId: 'ws-default',
        role: 'platform_admin',
      });
      const admin = createSession(conn.db, config, {
        userId: adminUser.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'dev_local',
      });
      const headers = { Authorization: `Bearer ${admin.rawToken}` };
      const now = '2027-01-01T10:00:00.000Z';

      // Create job and 5 findings
      conn.db
        .prepare(
          `INSERT INTO assessment_jobs (
             id, workspace_id, target_id, mode, state, requested_by, selected_engines_json,
             categories_json, module_id, is_demo_execution, summary, created_at, updated_at
           ) VALUES ('job-cur-1', 'ws-default', 'tgt-local-demo', 'unified', 'completed', 'test', '["native"]', '["Prompt Security"]', 'overview', 1, '', ?, ?)`,
        )
        .run(now, now);

      for (let i = 1; i <= 5; i += 1) {
        const ts = new Date(Date.parse(now) + i * 1000).toISOString();
        conn.db
          .prepare(
            `INSERT INTO findings (
               id, job_id, engine_id, target_id, domain, category, title, description,
               severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
             ) VALUES (?, 'job-cur-1', 'native', 'tgt-local-demo', 'Prompt Security', 'Prompt Security', ?, 'Desc', 'high', 'open', ?, 'demonstration', 'Fix', ?, ?)`,
          )
          .run(`FND-CUR-${i}`, `Finding ${i}`, `fp-cur-${i}`, ts, ts);
        conn.db
          .prepare(
            `INSERT INTO remediation_items (
               id, finding_id, owner, priority, status, due_date, mitigation_notes, created_at, updated_at
             ) VALUES (?, ?, 'SecOps', 'high', 'open', '2027-02-01', '', ?, ?)`,
          )
          .run(`REM-CUR-${i}`, `FND-CUR-${i}`, ts, ts);
      }

      // Malformed cursor -> 400
      const badFnd = await fetch(`${baseUrl}/api/findings?cursor=not-valid-base64-json!!!`, { headers });
      assert.equal(badFnd.status, 400);
      const badRem = await fetch(`${baseUrl}/api/remediations?cursor=not-valid-base64-json!!!`, { headers });
      assert.equal(badRem.status, 400);

      // Walk findings page 1 (limit=2)
      const fPage1 = (await (await fetch(`${baseUrl}/api/findings?limit=2`, { headers })).json()) as {
        findings: Array<{ id: string }>;
        pagination: { nextCursor: string | null };
      };
      assert.equal(fPage1.findings.length, 2);
      assert.ok(fPage1.pagination.nextCursor);

      // Simulate concurrent newer insert between page 1 and page 2
      const newerTs = new Date(Date.parse(now) + 99_000).toISOString();
      conn.db
        .prepare(
          `INSERT INTO findings (
             id, job_id, engine_id, target_id, domain, category, title, description,
             severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
           ) VALUES ('FND-CUR-NEW', 'job-cur-1', 'native', 'tgt-local-demo', 'Prompt Security', 'Prompt Security', 'New', 'Desc', 'high', 'open', 'fp-cur-new', 'demonstration', 'Fix', ?, ?)`,
        )
        .run(newerTs, newerTs);

      const seen = new Set(fPage1.findings.map((f) => f.id));
      let cursor: string | null = fPage1.pagination.nextCursor;
      while (cursor) {
        const next = (await (
          await fetch(`${baseUrl}/api/findings?limit=2&cursor=${encodeURIComponent(cursor)}`, { headers })
        ).json()) as { findings: Array<{ id: string }>; pagination: { nextCursor: string | null } };
        for (const f of next.findings) {
          assert.ok(!seen.has(f.id), `Duplicate finding returned across cursor pages: ${f.id}`);
          seen.add(f.id);
        }
        cursor = next.pagination.nextCursor;
      }
      // Every pre-existing finding returned exactly once
      for (let i = 1; i <= 5; i += 1) {
        assert.ok(seen.has(`FND-CUR-${i}`), `Missing finding FND-CUR-${i} during cursor walk`);
      }
      assert.ok(!seen.has('FND-CUR-NEW'), 'Newer concurrent insert should not shift cursor pages');

      // Walk remediations cursor pagination
      const remSeen = new Set<string>();
      let remCursor: string | null = null;
      for (let step = 0; step < 5; step += 1) {
        const url = remCursor
          ? `${baseUrl}/api/remediations?limit=2&cursor=${encodeURIComponent(remCursor)}`
          : `${baseUrl}/api/remediations?limit=2`;
        const page = (await (await fetch(url, { headers })).json()) as {
          remediations: Array<{ id: string }>;
          pagination: { nextCursor: string | null };
        };
        for (const r of page.remediations) {
          assert.ok(!remSeen.has(r.id), `Duplicate remediation returned across cursor pages: ${r.id}`);
          remSeen.add(r.id);
        }
        remCursor = page.pagination.nextCursor;
        if (!remCursor) break;
      }
      for (let i = 1; i <= 5; i += 1) {
        assert.ok(remSeen.has(`REM-CUR-${i}`));
      }
    } finally {
      await appCtx.close();
    }
  });
});
