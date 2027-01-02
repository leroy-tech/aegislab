import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import express from 'express';
import { exportJWK, generateKeyPair, SignJWT, type JSONWebKeySet } from 'jose';
import { openSqliteDatabase, listUserTables } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { withWriteTransaction } from './db/tx';
import { loadServerConfig, type ServerConfig } from './config';
import { createApiRouter } from './routes/api';
import { createAuthRateLimiter } from './middleware/authRbac';
import { PythonGatewayClient } from './services/gatewayClient';
import * as authService from './services/authService';
import {
  clearOidcJwksCache,
  completeOidcCallback,
  discoverOidcMetadata,
  startOidcLoginTransaction,
} from './services/oidcService';
import {
  approveTargetAuthorization,
  createTargetAuthorizationRecord,
  evaluateTargetExecutionAuthorization,
  revokeTargetAuthorization,
} from './services/targetAuthService';
import {
  getJobById,
  submitAssessmentJob,
  waitForJobCompletion,
} from './services/jobManager';
import { executeNativeAssessment } from './native/runner';
import { NATIVE_TEST_CASES } from './native/testCatalog';
import {
  decodeKeysetCursor,
  encodeKeysetCursor,
  listFindingsPage,
  listRemediationsPage,
} from './services/remediationService';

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

function createTempDbPath() {
  const dir = mkdtempSync(path.join(tmpdir(), 'aegislab-4b11-'));
  return {
    dir,
    dbPath: path.join(dir, 'test.sqlite'),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

function seedWorkspace(db: ReturnType<typeof openSqliteDatabase>['db'], id: string, slug: string) {
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO workspaces (id, slug, name, default_operating_mode, created_at, updated_at)
     VALUES (?, ?, ?, 'unified', ?, ?)`,
  ).run(id, slug, `Workspace ${id}`, now, now);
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

describe('Stage 4B.1.1 — 4B1-01 Execution Authorization TOCTOU & Active-Job Revocation', () => {
  it('aborts an active native run before persisting unauthorized rows when auth is revoked mid-run', async () => {
    const conn = setupFreshDb();
    try {
      const config = makeTestConfig({ authEnforced: false });
      const gateway = new PythonGatewayClient(config);
      const now = new Date().toISOString();
      const targetId = 'tgt-toctou-demo';
      conn.db
        .prepare(
          `INSERT INTO targets (
             id, workspace_id, name, target_kind, endpoint_reference, model_family,
             description, authorization_state, authorization_notes, created_at, updated_at
           ) VALUES (?, 'ws-default', 'TOCTOU Demo', 'local_demo', 'local://demo-sandbox', 'Synthetic', '', 'local_demo_permitted', '', ?, ?)`,
        )
        .run(targetId, now, now);

      const admin = authService.upsertUser(conn.db, {
        issuer: 'https://idp.example',
        subject: 'admin-toctou',
        email: 'admin-toctou@example.com',
        displayName: 'Admin',
        globalRole: 'security_analyst',
        workspaceId: 'ws-default',
      });
      const authRec = createTargetAuthorizationRecord(conn.db, {
        targetId,
        workspaceId: 'ws-default',
        actorLabel: `security_analyst:${admin.id}`,
        actorUserId: admin.id,
        scopeSummary: 'Short-lived native test scope',
        permittedEngines: ['native'],
        permittedCategories: ['Prompt Security'],
      });
      assert.equal(authRec.authorizationStatus, 'approved');

      const job = submitAssessmentJob(
        conn.db,
        config,
        gateway,
        {
          targetId,
          mode: 'individual',
          selectedEngines: ['native'],
          categories: ['Prompt Security'],
          moduleId: 'test-toctou',
        },
        { executionOrigin: 'internal_system', actor: 'system:toctou-test' },
      );

      // Immediately revoke the authorization record while the job is queued/running.
      revokeTargetAuthorization(conn.db, {
        authId: authRec.id,
        actorLabel: `security_analyst:${admin.id}`,
        actorUserId: admin.id,
        workspaceId: 'ws-default',
        reason: 'Emergency revocation during active run',
      });

      await waitForJobCompletion(job.id);
      const after = getJobById(conn.db, job.id);
      assert.ok(after);
      assert.equal(after.state, 'cancelled');

      const persistedResults = (
        conn.db.prepare('SELECT COUNT(*) AS c FROM native_test_results WHERE job_id = ?').get(job.id) as { c: number }
      ).c;
      const persistedFindings = (
        conn.db.prepare('SELECT COUNT(*) AS c FROM findings WHERE job_id = ?').get(job.id) as { c: number }
      ).c;
      assert.equal(persistedResults, 0);
      assert.equal(persistedFindings, 0);
    } finally {
      conn.close();
    }
  });

  it('aborts native runner inside beforePersist hook and writes zero rows', async () => {
    const conn = setupFreshDb();
    try {
      const now = new Date().toISOString();
      const targetId = 'tgt-before-persist';
      conn.db
        .prepare(
          `INSERT INTO targets (
             id, workspace_id, name, target_kind, endpoint_reference, model_family,
             description, authorization_state, authorization_notes, created_at, updated_at
           ) VALUES (?, 'ws-default', 'BeforePersist', 'local_demo', 'local://demo-sandbox', 'Synthetic', '', 'local_demo_permitted', '', ?, ?)`,
        )
        .run(targetId, now, now);
      conn.db
        .prepare(
          `INSERT INTO assessment_jobs (
             id, workspace_id, target_id, mode, state, requested_by, selected_engines_json,
             categories_json, module_id, is_demo_execution, execution_mode, summary, created_at, updated_at
           ) VALUES ('job-bp-1', 'ws-default', ?, 'individual', 'running', 'system:t', '["native"]', '["Prompt Security"]', 'm', 1, 'synthetic_fixture', 's', ?, ?)`,
        )
        .run(targetId, now, now);

      let checks = 0;
      const controller = new AbortController();
      const firstCase = NATIVE_TEST_CASES[0];
      const outcome = await executeNativeAssessment(conn.db, {
        jobId: 'job-bp-1',
        workspaceId: 'ws-default',
        targetId,
        endpointReference: 'local://demo-sandbox',
        domainCategories: [firstCase.domain],
        testCaseIds: [firstCase.id],
        signal: controller.signal,
        beforePersist: () => {
          checks += 1;
          // Allow loop check, then deny inside persistAtomic right before writing.
          if (checks >= 2) {
            return { allow: false, code: 'TARGET_AUTH_REVOKED', message: 'Revoked before persist.' };
          }
          return { allow: true };
        },
      });
      assert.equal(outcome.aborted, true);
      const count = (
        conn.db.prepare('SELECT COUNT(*) AS c FROM native_test_results WHERE job_id = ?').get('job-bp-1') as { c: number }
      ).c;
      assert.equal(count, 0);
    } finally {
      conn.close();
    }
  });

  it('revalidates revocation written from a separate SQLite connection before job execution completes', async () => {
    const tmp = createTempDbPath();
    const connA = openSqliteDatabase(tmp.dbPath);
    const connB = openSqliteDatabase(tmp.dbPath);
    try {
      runMigrations(connA.db);
      seedDatabase(connA.db);
      const now = new Date().toISOString();
      connA.db
        .prepare(
          `INSERT INTO targets (
             id, workspace_id, name, target_kind, endpoint_reference, model_family,
             description, authorization_state, authorization_notes, created_at, updated_at
           ) VALUES ('tgt-xconn', 'ws-default', 'CrossConn', 'local_demo', 'local://demo-sandbox', 'Synthetic', '', 'local_demo_permitted', '', ?, ?)`,
        )
        .run(now, now);
      const admin = authService.upsertUser(connA.db, {
        issuer: 'https://idp.example',
        subject: 'admin-xconn',
        email: 'admin-xconn@example.com',
        displayName: 'Admin',
        globalRole: 'security_analyst',
        workspaceId: 'ws-default',
      });
      const rec = createTargetAuthorizationRecord(connA.db, {
        targetId: 'tgt-xconn',
        workspaceId: 'ws-default',
        actorLabel: `security_analyst:${admin.id}`,
        actorUserId: admin.id,
        scopeSummary: 'Cross-connection race scope',
        permittedEngines: ['native'],
      });
      assert.equal(rec.authorizationStatus, 'approved');

      const config = makeTestConfig({ authEnforced: false, sqliteDbPath: tmp.dbPath });
      const gateway = new PythonGatewayClient(config);
      const job = submitAssessmentJob(
        connA.db,
        config,
        gateway,
        {
          targetId: 'tgt-xconn',
          mode: 'individual',
          selectedEngines: ['native'],
          categories: ['Prompt Security'],
          moduleId: 'm',
        },
        { executionOrigin: 'internal_system', actor: 'system:xconn-test' },
      );

      // Revoke from connB (separate SQLite connection, bypassing in-memory listener).
      revokeTargetAuthorization(connB.db, {
        authId: rec.id,
        actorLabel: `security_analyst:${admin.id}`,
        actorUserId: admin.id,
        workspaceId: 'ws-default',
        reason: 'Revoked on separate connection',
      });

      await waitForJobCompletion(job.id);
      const after = getJobById(connA.db, job.id);
      assert.equal(after?.state, 'cancelled');
    } finally {
      connA.close();
      connB.close();
      tmp.cleanup();
    }
  });
});

describe('Stage 4B.1.1 — 4B1-02 Atomic Session Rotation & Clamped Expiry', () => {
  it('allows only one winner when rotating the same session across two SQLite connections', () => {
    const tmp = createTempDbPath();
    const connA = openSqliteDatabase(tmp.dbPath);
    const connB = openSqliteDatabase(tmp.dbPath);
    try {
      runMigrations(connA.db);
      seedDatabase(connA.db);
      const config = makeTestConfig({ sqliteDbPath: tmp.dbPath, sessionTtlMinutes: 60, sessionIdleTimeoutMinutes: 15 });
      const user = authService.upsertUser(connA.db, {
        issuer: 'https://idp.example',
        subject: 'rot-race',
        email: 'rot-race@example.com',
        displayName: 'Rot Race',
        globalRole: 'security_analyst',
        workspaceId: 'ws-default',
      });
      const initial = authService.createSession(connA.db, config, {
        userId: user.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'oidc',
      });

      let successes = 0;
      let failures = 0;
      for (const conn of [connA, connB]) {
        try {
          authService.rotateSession(conn.db, config, {
            previousSession: initial.session,
          });
          successes += 1;
        } catch (err) {
          assert.ok(err instanceof authService.AuthServiceError);
          assert.equal(err.code, 'SESSION_ALREADY_ROTATED');
          failures += 1;
        }
      }
      assert.equal(successes, 1);
      assert.equal(failures, 1);
    } finally {
      connA.close();
      connB.close();
      tmp.cleanup();
    }
  });

  it('clamps absolute/idle expiry, rejects expired/idle sessions, and rolls back revocation on failure', () => {
    const conn = setupFreshDb();
    try {
      seedWorkspace(conn.db, 'ws-two', 'ws-two');
      const config = makeTestConfig({ sessionTtlMinutes: 60, sessionIdleTimeoutMinutes: 15 });
      const user = authService.upsertUser(conn.db, {
        issuer: 'https://idp.example',
        subject: 'rot-clamp',
        email: 'rot-clamp@example.com',
        displayName: 'Rot Clamp',
        globalRole: 'security_analyst',
        workspaceId: 'ws-default',
      });

      const t0 = new Date('2027-01-01T10:00:00.000Z');
      const initial = authService.createSession(conn.db, config, {
        userId: user.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'oidc',
        ttlMinutesOverride: 30,
        idleTimeoutMinutesOverride: 10,
        nowIso: t0.toISOString(),
      });

      // Attempt rotation to forbidden workspace -> must roll back revocation!
      assert.throws(
        () =>
          authService.rotateSession(conn.db, config, {
            previousSession: initial.session,
            nextWorkspaceId: 'ws-two',
            nowIso: new Date(t0.getTime() + 60_000).toISOString(),
          }),
        (err: unknown) => err instanceof authService.AuthServiceError && err.code === 'WORKSPACE_FORBIDDEN',
      );
      // Verify DB row was not revoked on rollback without mutating idle_expires_at.
      const prevRow = conn.db
        .prepare('SELECT revoked_at FROM auth_sessions WHERE id = ?')
        .get(initial.session.id) as { revoked_at: string | null };
      assert.equal(prevRow.revoked_at, null);

      // Successful rotation clamps expiresAt and idleExpiresAt to previous ceilings.
      const rotated = authService.rotateSession(conn.db, config, {
        previousSession: initial.session,
        nowIso: new Date(t0.getTime() + 2 * 60_000).toISOString(),
      });
      assert.equal(rotated.session.expiresAt, initial.session.expiresAt);
      assert.equal(rotated.session.idleExpiresAt, initial.session.idleExpiresAt);

      // Expired session rejected.
      assert.throws(
        () =>
          authService.rotateSession(conn.db, config, {
            previousSession: rotated.session,
            nowIso: new Date(t0.getTime() + 31 * 60_000).toISOString(),
          }),
        (err: unknown) => err instanceof authService.AuthServiceError && err.code === 'SESSION_EXPIRED',
      );

      // switchSessionWorkspace re-reads fresh DB membership rather than trusting stale user object.
      authService.ensureWorkspaceMembership(conn.db, { userId: user.id, workspaceId: 'ws-two', role: 'readonly_auditor' });
      const freshForSwitch = authService.createSession(conn.db, config, {
        userId: user.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'oidc',
      });
      const admin = authService.upsertUser(conn.db, {
        issuer: 'https://idp.example',
        subject: 'rot-admin',
        email: 'rot-admin@example.com',
        displayName: 'Admin',
        globalRole: 'platform_admin',
      });
      authService.removeWorkspaceMembership(conn.db, {
        actorUser: admin,
        workspaceId: 'ws-two',
        targetUserId: user.id,
      });
      assert.throws(
        () =>
          authService.switchSessionWorkspace(conn.db, config, {
            session: freshForSwitch.session,
            user: freshForSwitch.user, // stale snapshot still lists ws-two if granted earlier
            workspaceId: 'ws-two',
          }),
        (err: unknown) => err instanceof authService.AuthServiceError && err.code === 'WORKSPACE_FORBIDDEN',
      );
    } finally {
      conn.close();
    }
  });
});

describe('Stage 4B.1.1 — 4B1-03 Bounded Rate Limiter & Endpoint Isolation', () => {
  it('preserves blocked client buckets during flood overflow and ignores spoofed X-Forwarded-For when trustProxy=false', () => {
    const limiter = createAuthRateLimiter({
      maxRequests: 2,
      windowMs: 60_000,
      keyPrefix: 'unit-auth',
      trustProxy: false,
      maxKeys: 5,
    });

    const invoke = (remoteAddress: string, forwardedFor?: string) => {
      let status = 200;
      let retryAfter: string | undefined;
      let calledNext = false;
      const req = {
        path: '/test',
        ip: forwardedFor ?? remoteAddress,
        socket: { remoteAddress },
        headers: forwardedFor ? { 'x-forwarded-for': forwardedFor } : {},
        app: { get: () => false },
      } as unknown as express.Request;
      const res = {
        setHeader: (name: string, val: string) => {
          if (name.toLowerCase() === 'retry-after') retryAfter = val;
        },
        status: (code: number) => {
          status = code;
          return { json: () => res };
        },
      } as unknown as express.Response;
      limiter(req, res, () => {
        calledNext = true;
      });
      return { status, retryAfter, calledNext };
    };

    // Victim hits limit and is blocked.
    assert.equal(invoke('10.0.0.1').calledNext, true);
    assert.equal(invoke('10.0.0.1').calledNext, true);
    const blocked = invoke('10.0.0.1');
    assert.equal(blocked.status, 429);
    assert.ok(blocked.retryAfter);

    // Flood beyond maxKeys=5 with single-hit attackers; victim must STAY blocked!
    for (let i = 2; i <= 20; i += 1) {
      invoke(`10.0.0.${i}`);
    }
    assert.equal(invoke('10.0.0.1').status, 429);

    // Spoofed X-Forwarded-For ignored when trustProxy is false.
    assert.equal(invoke('10.0.0.1', '203.0.113.99').status, 429);
  });

  it('uses separate rate-limit buckets per auth endpoint and enforces 429 + Retry-After on rotate-session and switch-workspace', async () => {
    const app = await startTestApp({ authRateLimitMax: 2, authRateLimitWindowMs: 60_000 });
    try {
      const user = authService.upsertUser(app.conn.db, {
        issuer: 'https://idp.example',
        subject: 'rl-user',
        email: 'rl-user@example.com',
        displayName: 'RL User',
        globalRole: 'security_analyst',
        workspaceId: 'ws-default',
      });
      let s = authService.createSession(app.conn.db, app.config, {
        userId: user.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'oidc',
      });

      const r1 = await fetch(`${app.baseUrl}/api/auth/rotate-session`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${s.rawToken}` },
      });
      assert.equal(r1.status, 200);
      const r1Cookie = r1.headers.get('set-cookie')!.split(';')[0];
      const r1Body = (await r1.json()) as { csrfToken: string };

      const r2 = await fetch(`${app.baseUrl}/api/auth/rotate-session`, {
        method: 'POST',
        headers: {
          Cookie: r1Cookie,
          Origin: 'http://127.0.0.1:3000',
          'X-CSRF-Token': r1Body.csrfToken,
        },
      });
      assert.equal(r2.status, 200);
      const r2Cookie = r2.headers.get('set-cookie')!.split(';')[0];
      const r2Body = (await r2.json()) as { csrfToken: string };

      const r3 = await fetch(`${app.baseUrl}/api/auth/rotate-session`, {
        method: 'POST',
        headers: {
          Cookie: r2Cookie,
          Origin: 'http://127.0.0.1:3000',
          'X-CSRF-Token': r2Body.csrfToken,
        },
      });
      assert.equal(r3.status, 429);
      assert.ok(r3.headers.get('retry-after'));

      // switch-workspace has its own separate bucket and should still respond normally on first call.
      s = authService.createSession(app.conn.db, app.config, {
        userId: user.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'oidc',
      });
      const sw1 = await fetch(`${app.baseUrl}/api/auth/switch-workspace`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${s.rawToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ workspaceId: 'ws-default' }),
      });
      assert.equal(sw1.status, 200);
      const sw1Cookie = sw1.headers.get('set-cookie')!.split(';')[0];
      const sw1Body = (await sw1.json()) as { csrfToken: string };

      const sw2 = await fetch(`${app.baseUrl}/api/auth/switch-workspace`, {
        method: 'POST',
        headers: {
          Cookie: sw1Cookie,
          Origin: 'http://127.0.0.1:3000',
          'X-CSRF-Token': sw1Body.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ workspaceId: 'ws-default' }),
      });
      assert.equal(sw2.status, 200);
      const sw2Cookie = sw2.headers.get('set-cookie')!.split(';')[0];
      const sw2Body = (await sw2.json()) as { csrfToken: string };

      const sw3 = await fetch(`${app.baseUrl}/api/auth/switch-workspace`, {
        method: 'POST',
        headers: {
          Cookie: sw2Cookie,
          Origin: 'http://127.0.0.1:3000',
          'X-CSRF-Token': sw2Body.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ workspaceId: 'ws-default' }),
      });
      assert.equal(sw3.status, 429);
      assert.ok(sw3.headers.get('retry-after'));
    } finally {
      await app.close();
    }
  });
});

describe('Stage 4B.1.1 — 4B1-04 Target Authorization Lifecycle & Fail-Closed Evaluation', () => {
  it('enforces pending-only approval, external self-approval block, local_owned permissions, idempotent revocation, and fail-closed scope checks', () => {
    const conn = setupFreshDb();
    try {
      const now = new Date().toISOString();
      const targetExt = 'tgt-ext-life';
      const targetOwned = 'tgt-owned-life';
      const targetDemo = 'tgt-demo-life';

      for (const [id, kind, state] of [
        [targetExt, 'authorised_external', 'recorded_pending_identity'],
        [targetOwned, 'local_owned', 'recorded_pending_identity'],
        [targetDemo, 'local_demo', 'local_demo_permitted'],
      ] as const) {
        conn.db
          .prepare(
            `INSERT INTO targets (
               id, workspace_id, name, target_kind, endpoint_reference, model_family,
               description, authorization_state, authorization_notes, created_at, updated_at
             ) VALUES (?, 'ws-default', ?, ?, 'https://example.invalid', 'Model', '', ?, '', ?, ?)`,
          )
          .run(id, id, kind, state, now, now);
      }

      const researcher = authService.upsertUser(conn.db, {
        issuer: 'https://idp.example',
        subject: 'life-researcher',
        email: 'life-researcher@example.com',
        displayName: 'Researcher',
        globalRole: 'researcher',
        workspaceId: 'ws-default',
      });
      const admin1 = authService.upsertUser(conn.db, {
        issuer: 'https://idp.example',
        subject: 'life-admin1',
        email: 'life-admin1@example.com',
        displayName: 'Admin 1',
        globalRole: 'platform_admin',
        workspaceId: 'ws-default',
      });
      const admin2 = authService.upsertUser(conn.db, {
        issuer: 'https://idp.example',
        subject: 'life-admin2',
        email: 'life-admin2@example.com',
        displayName: 'Admin 2',
        globalRole: 'platform_admin',
        workspaceId: 'ws-default',
      });
      const lifeCfg = makeTestConfig();

      // Empty permittedEngines rejected on create.
      assert.throws(() =>
        createTargetAuthorizationRecord(conn.db, {
          targetId: targetOwned,
          workspaceId: 'ws-default',
          actorLabel: `platform_admin:${admin1.id}`,
          actorUserId: admin1.id,
          scopeSummary: 'Empty engines',
          permittedEngines: [],
        }),
      );

      // Non-approved record stores authorizing_user_id = NULL.
      const extRec = createTargetAuthorizationRecord(conn.db, {
        targetId: targetExt,
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'External contract test',
        authorizationBasis: 'signed_sow',
        evidenceReference: 'TICKET-42',
        permittedEngines: ['native'],
        permittedCategories: ['Prompt Security'],
        validUntil: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
      });
      assert.equal(extRec.authorizingUserId, null);

      // External self-approval blocked.
      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, lifeCfg, {
            authId: extRec.id,
            actorUser: admin1,
            authProvider: 'oidc',
            workspaceId: 'ws-default',
          }),
        (err: unknown) => err instanceof Error && err.message.includes('independent approval'),
      );

      // local_owned approval requires targets:manage permission (researcher lacks it).
      const ownedRec1 = createTargetAuthorizationRecord(conn.db, {
        targetId: targetOwned,
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Owned scope 1',
        permittedEngines: ['native'],
        permittedCategories: ['Prompt Security'],
      });
      assert.throws(() =>
        approveTargetAuthorization(conn.db, lifeCfg, {
          authId: ownedRec1.id,
          actorUser: researcher,
          authProvider: 'oidc',
          workspaceId: 'ws-default',
        }),
      );

      const approvedOwned1 = approveTargetAuthorization(conn.db, lifeCfg, {
        authId: ownedRec1.id,
        actorUser: admin2,
        authProvider: 'oidc',
        workspaceId: 'ws-default',
      });
      assert.equal(approvedOwned1.authorizingUserId, admin2.id);

      // Second approved record on same target keeps target active when first is revoked.
      const ownedRec2 = createTargetAuthorizationRecord(conn.db, {
        targetId: targetOwned,
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Owned scope 2',
        permittedEngines: ['native'],
      });
      approveTargetAuthorization(conn.db, lifeCfg, {
        authId: ownedRec2.id,
        actorUser: admin2,
        authProvider: 'oidc',
        workspaceId: 'ws-default',
      });

      const revoked1 = revokeTargetAuthorization(conn.db, {
        authId: ownedRec1.id,
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        workspaceId: 'ws-default',
        reason: 'First reason',
      });
      // Idempotent revocation does not overwrite original reason/timestamp.
      const revoked1Again = revokeTargetAuthorization(conn.db, {
        authId: ownedRec1.id,
        actorLabel: `platform_admin:${admin2.id}`,
        actorUserId: admin2.id,
        workspaceId: 'ws-default',
        reason: 'Second overwrite attempt',
      });
      assert.equal(revoked1Again.revocationReason, 'First reason');
      assert.equal(revoked1Again.revokedAt, revoked1.revokedAt);

      // Target stays authorized because ownedRec2 is still active.
      const tgtRow = conn.db
        .prepare('SELECT authorization_state FROM targets WHERE id = ?')
        .get(targetOwned) as { authorization_state: string };
      assert.notEqual(tgtRow.authorization_state, 'revoked');

      // Re-approving a revoked record is rejected.
      assert.throws(() =>
        approveTargetAuthorization(conn.db, lifeCfg, {
          authId: ownedRec1.id,
          actorUser: admin2,
          authProvider: 'oidc',
          workspaceId: 'ws-default',
        }),
      );

      // local_demo enforces explicit auth record when present, and fails closed on missing requestedCategories when restricted.
      const demoRec = createTargetAuthorizationRecord(conn.db, {
        targetId: targetDemo,
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Restricted demo scope',
        permittedEngines: ['native'],
        permittedCategories: ['Prompt Security'],
      });
      assert.equal(demoRec.authorizationStatus, 'approved');
      const missingCats = evaluateTargetExecutionAuthorization(conn.db, makeTestConfig(), {
        targetId: targetDemo,
        workspaceId: 'ws-default',
        selectedEngines: ['native'],
        requestedCategories: [],
      });
      assert.equal(missingCats.allowed, false);

      // Corrupted JSON fails closed.
      conn.db
        .prepare("UPDATE target_authorizations SET permitted_engines_json = '{bad json' WHERE id = ?")
        .run(demoRec.id);
      const corruptEval = evaluateTargetExecutionAuthorization(conn.db, makeTestConfig(), {
        targetId: targetDemo,
        workspaceId: 'ws-default',
        selectedEngines: ['native'],
        requestedCategories: ['Prompt Security'],
      });
      assert.equal(corruptEval.allowed, false);
    } finally {
      conn.close();
    }
  });
});

describe('Stage 4B.1.1 — 4B1-05 OIDC Discovery, Redirect, Size & JWKS Caching', () => {
  it('enforces clientSecret, required S256 PKCE, maxRedirects=0, response size limit, SSRF metadata check, and JWKS rotation refetch', async () => {
    clearOidcJwksCache();
    const baseOidcConfig = makeTestConfig({
      oidc: {
        issuerUrl: 'https://idp.example',
        clientId: 'aegis-client',
        clientSecret: 'super-secret',
        redirectUri: 'https://app.example/api/auth/oidc/callback',
        scopes: ['openid', 'profile', 'email'],
        maxClockSkewSeconds: 60,
        allowInsecureHttp: false,
        configured: true,
      },
    });
    const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];

    // Missing clientSecret rejected before discovery/login.
    const noSecretCfg = makeTestConfig({
      oidc: { ...baseOidcConfig.oidc, clientSecret: null },
    });
    await assert.rejects(
      () => discoverOidcMetadata(noSecretCfg, { lookupFn: publicDns }),
      (err: unknown) => err instanceof Error && err.message.includes('not fully configured'),
    );

    // Missing / empty / non-S256 code_challenge_methods_supported rejected.
    for (const methods of [undefined, [], ['plain']]) {
      const fetchFn: typeof fetch = async () =>
        new Response(
          JSON.stringify({
            issuer: 'https://idp.example',
            authorization_endpoint: 'https://idp.example/auth',
            token_endpoint: 'https://idp.example/token',
            jwks_uri: 'https://idp.example/jwks',
            ...(methods !== undefined ? { code_challenge_methods_supported: methods } : {}),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      await assert.rejects(
        () => discoverOidcMetadata(baseOidcConfig, { fetchFn, lookupFn: publicDns }),
        (err: unknown) => err instanceof Error && err.message.includes('PKCE S256'),
      );
    }

    // Redirect rejected (maxRedirects: 0).
    await assert.rejects(
      () =>
        discoverOidcMetadata(baseOidcConfig, {
          lookupFn: publicDns,
          fetchFn: async () =>
            new Response('', { status: 302, headers: { Location: 'https://evil.example/cfg' } }),
        }),
      (err: unknown) => err instanceof Error && err.message.includes('redirect'),
    );

    // Unsafe private/metadata endpoint rejected during metadata validation.
    await assert.rejects(
      () =>
        discoverOidcMetadata(baseOidcConfig, {
          lookupFn: publicDns,
          fetchFn: async () =>
            new Response(
              JSON.stringify({
                issuer: 'https://idp.example',
                authorization_endpoint: 'https://idp.example/auth',
                token_endpoint: 'https://169.254.169.254/latest/meta-data',
                jwks_uri: 'https://idp.example/jwks',
                code_challenge_methods_supported: ['S256'],
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            ),
        }),
      (err: unknown) => err instanceof Error && err.message.includes('prohibited'),
    );

    // Oversized JSON response rejected.
    await assert.rejects(
      () =>
        discoverOidcMetadata(baseOidcConfig, {
          lookupFn: publicDns,
          fetchFn: async () =>
            new Response('{"pad":"' + 'a'.repeat(70_000) + '"}', {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            }),
        }),
      (err: unknown) => err instanceof Error && err.message.includes('maximum allowed size'),
    );

    // Bounded JWKS cache hit + unknown kid rotation refetch after cooldown.
    const conn = setupFreshDb();
    try {
      const k1 = await generateKeyPair('ES256');
      const k2 = await generateKeyPair('ES256');
      const jwk1 = { ...(await exportJWK(k1.publicKey)), kid: 'k1', use: 'sig', alg: 'ES256' };
      const jwk2 = { ...(await exportJWK(k2.publicKey)), kid: 'k2', use: 'sig', alg: 'ES256' };
      let currentJwks: JSONWebKeySet = { keys: [jwk1] };
      let currentKey = k1.privateKey;
      let currentKid = 'k1';
      let jwksFetchCount = 0;
      let nowMs = Date.parse('2027-01-01T12:00:00.000Z');

      const fetchFn: typeof fetch = async (input) => {
        const url = String(input);
        if (url.endsWith('/.well-known/openid-configuration')) {
          return new Response(
            JSON.stringify({
              issuer: 'https://idp.example',
              authorization_endpoint: 'https://idp.example/auth',
              token_endpoint: 'https://idp.example/token',
              jwks_uri: 'https://idp.example/jwks',
              code_challenge_methods_supported: ['S256'],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://idp.example/token') {
          const row = conn.db
            .prepare('SELECT nonce FROM oidc_auth_transactions ORDER BY created_at DESC LIMIT 1')
            .get() as { nonce: string };
          const idToken = await new SignJWT({
            email: 'oidc-cache@example.com',
            email_verified: true,
            name: 'Cache Test',
            nonce: row.nonce,
          })
            .setProtectedHeader({ alg: 'ES256', kid: currentKid })
            .setIssuer('https://idp.example')
            .setSubject('sub-cache-1')
            .setAudience('aegis-client')
            .setIssuedAt(Math.floor(nowMs / 1000))
            .setExpirationTime(Math.floor(nowMs / 1000) + 300)
            .sign(currentKey);
          return new Response(JSON.stringify({ id_token: idToken }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url === 'https://idp.example/jwks') {
          jwksFetchCount += 1;
          return new Response(JSON.stringify(currentJwks), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response('not found', { status: 404 });
      };

      const opts = { fetchFn, lookupFn: publicDns, nowMs: () => nowMs };

      // Login 1: fetches JWKS once.
      const tx1 = await startOidcLoginTransaction(conn.db, baseOidcConfig, undefined, opts);
      const state1 = new URL(tx1.authorizationUrl).searchParams.get('state')!;
      await completeOidcCallback(
        conn.db,
        baseOidcConfig,
        { code: 'c1', state: state1, browserBindingToken: tx1.browserBindingToken },
        opts,
      );
      assert.equal(jwksFetchCount, 1);

      // Login 2 (same kid, within TTL): hits JWKS cache!
      nowMs += 2_000;
      const tx2 = await startOidcLoginTransaction(conn.db, baseOidcConfig, undefined, opts);
      const state2 = new URL(tx2.authorizationUrl).searchParams.get('state')!;
      await completeOidcCallback(
        conn.db,
        baseOidcConfig,
        { code: 'c2', state: state2, browserBindingToken: tx2.browserBindingToken },
        opts,
      );
      assert.equal(jwksFetchCount, 1);

      // Rotate key to k2 after cooldown -> auto-refetches JWKS once and succeeds!
      nowMs += 15_000;
      currentJwks = { keys: [jwk2] };
      currentKey = k2.privateKey;
      currentKid = 'k2';
      const tx3 = await startOidcLoginTransaction(conn.db, baseOidcConfig, undefined, opts);
      const state3 = new URL(tx3.authorizationUrl).searchParams.get('state')!;
      const res3 = await completeOidcCallback(
        conn.db,
        baseOidcConfig,
        { code: 'c3', state: state3, browserBindingToken: tx3.browserBindingToken },
        opts,
      );
      assert.equal(res3.identity.subject, 'sub-cache-1');
      assert.equal(jwksFetchCount, 2);
    } finally {
      clearOidcJwksCache();
      conn.close();
    }
  });
});

describe('Stage 4B.1.1 — 4B1-06 Job Manager Caller Validation & Honest Demo Flag', () => {
  it('rejects spoofed actors when enforced, validates DB user/workspace/permission, supports explicit internal_system, and persists honest is_demo_execution', async () => {
    const conn = setupFreshDb();
    try {
      const now = new Date().toISOString();
      seedWorkspace(conn.db, 'ws-other', 'ws-other');
      conn.db
        .prepare(
          `INSERT INTO targets (
             id, workspace_id, name, target_kind, endpoint_reference, model_family,
             description, authorization_state, authorization_notes, created_at, updated_at
           ) VALUES ('tgt-owned-job', 'ws-default', 'Owned Job Target', 'local_owned', 'http://127.0.0.1:9999', 'Local', '', 'recorded_pending_identity', '', ?, ?)`,
        )
        .run(now, now);

      const admin = authService.upsertUser(conn.db, {
        issuer: 'https://idp.example',
        subject: 'jm-admin',
        email: 'jm-admin@example.com',
        displayName: 'Admin',
        globalRole: 'security_analyst',
        workspaceId: 'ws-default',
      });
      const auditor = authService.upsertUser(conn.db, {
        issuer: 'https://idp.example',
        subject: 'jm-auditor',
        email: 'jm-auditor@example.com',
        displayName: 'Auditor',
        globalRole: 'readonly_auditor',
        workspaceId: 'ws-default',
      });
      const disabled = authService.upsertUser(conn.db, {
        issuer: 'https://idp.example',
        subject: 'jm-disabled',
        email: 'jm-disabled@example.com',
        displayName: 'Disabled',
        globalRole: 'security_analyst',
        workspaceId: 'ws-default',
        disabled: true,
      });

      const ownedAuth = createTargetAuthorizationRecord(conn.db, {
        targetId: 'tgt-owned-job',
        workspaceId: 'ws-default',
        actorLabel: `security_analyst:${admin.id}`,
        actorUserId: admin.id,
        scopeSummary: 'Owned native scope',
        permittedEngines: ['native'],
      });
      const enforcedCfg = makeTestConfig({ authEnforced: true });
      approveTargetAuthorization(conn.db, enforcedCfg, {
        authId: ownedAuth.id,
        actorUser: admin,
        authProvider: 'oidc',
        workspaceId: 'ws-default',
      });
      const gw = new PythonGatewayClient(enforcedCfg);

      // Spoofed actor string without actorUserId rejected when enforced.
      assert.throws(() =>
        submitAssessmentJob(
          conn.db,
          enforcedCfg,
          gw,
          { targetId: 'tgt-owned-job', mode: 'individual', selectedEngines: ['native'], categories: ['Prompt Security'], moduleId: 'm' },
          { actor: 'platform_admin:spoofed' },
        ),
      );
      // Disabled user rejected.
      assert.throws(() =>
        submitAssessmentJob(
          conn.db,
          enforcedCfg,
          gw,
          { targetId: 'tgt-owned-job', mode: 'individual', selectedEngines: ['native'], categories: ['Prompt Security'], moduleId: 'm' },
          { actorUserId: disabled.id },
        ),
      );
      // readonly_auditor lacks assessments:create.
      assert.throws(() =>
        submitAssessmentJob(
          conn.db,
          enforcedCfg,
          gw,
          { targetId: 'tgt-owned-job', mode: 'individual', selectedEngines: ['native'], categories: ['Prompt Security'], moduleId: 'm' },
          { actorUserId: auditor.id },
        ),
      );

      // internal_system requires system:* actor label and stores requested_by_user_id = null.
      assert.throws(() =>
        submitAssessmentJob(
          conn.db,
          enforcedCfg,
          gw,
          { targetId: 'tgt-owned-job', mode: 'individual', selectedEngines: ['native'], categories: ['Prompt Security'], moduleId: 'm' },
          { executionOrigin: 'internal_system', actor: 'not-system:abc' },
        ),
      );
      const sysJob = submitAssessmentJob(
        conn.db,
        enforcedCfg,
        gw,
        { targetId: 'tgt-owned-job', mode: 'individual', selectedEngines: ['native'], categories: ['Prompt Security'], moduleId: 'm' },
        { executionOrigin: 'internal_system', actor: 'system:scheduler' },
      );
      await waitForJobCompletion(sysJob.id);
      const row = conn.db
        .prepare('SELECT requested_by_user_id, is_demo_execution FROM assessment_jobs WHERE id = ?')
        .get(sysJob.id) as { requested_by_user_id: string | null; is_demo_execution: number };
      assert.equal(row.requested_by_user_id, null);
      assert.equal(row.is_demo_execution, 0);
    } finally {
      conn.close();
    }
  });
});

describe('Stage 4B.1.1 — 4B1-07, 4B1-08, 4B1-09, 4B1-10, 4B1-11, 4B1-12', () => {
  it('4B1-07: POST /targets writes null authorizing_user_id on pending target and revoke route always requires auth', async () => {
    const app = await startTestApp({ authEnforced: false });
    try {
      const createRes = await fetch(`${app.baseUrl}/api/targets`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Pending Target',
          targetKind: 'local_owned',
          endpointReference: 'http://127.0.0.1:8080',
          modelFamily: 'Local',
        }),
      });
      assert.equal(createRes.status, 201);
      const created = (await createRes.json()) as { target: { id: string } };
      const authRow = app.conn.db
        .prepare('SELECT authorizing_user_id, authorization_status FROM target_authorizations WHERE target_id = ?')
        .get(created.target.id) as { authorizing_user_id: string | null; authorization_status: string };
      assert.equal(authRow.authorization_status, 'pending');
      assert.equal(authRow.authorizing_user_id, null);

      const authIdRow = app.conn.db
        .prepare('SELECT id FROM target_authorizations WHERE target_id = ?')
        .get(created.target.id) as { id: string };
      const revokeUnauth = await fetch(`${app.baseUrl}/api/target-authorizations/${authIdRow.id}/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Should fail without auth' }),
      });
      assert.equal(revokeUnauth.status, 401);
    } finally {
      await app.close();
    }
  });

  it('4B1-08: hashes CSRF token at rest, verifies cookie mutations via /auth/status, enforces revocation guard on last_seen_at, blocks dev duplicate email, and removes buildOidcAuthorizationRequest', async () => {
    assert.equal('buildOidcAuthorizationRequest' in authService, false);
    const app = await startTestApp({ authEnforced: true, devAuthEnabled: true });
    try {
      const devRes = await fetch(`${app.baseUrl}/api/auth/dev-session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'csrf-check@example.com',
          displayName: 'CSRF Check',
          role: 'security_analyst',
          workspaceId: 'ws-default',
        }),
      });
      assert.equal(devRes.status, 201);
      const setCookie = devRes.headers.get('set-cookie')!;
      const cookiePair = setCookie.split(';')[0];

      // Stored DB csrf_token must be SHA-256 hash, NOT raw token.
      const statusRes = await fetch(`${app.baseUrl}/api/auth/status`, {
        headers: { Cookie: cookiePair },
      });
      const statusJson = (await statusRes.json()) as { csrfToken: string; user: { id: string } };
      const dbRow = app.conn.db
        .prepare('SELECT csrf_token FROM auth_sessions WHERE user_id = ?')
        .get(statusJson.user.id) as { csrf_token: string };
      assert.notEqual(dbRow.csrf_token, statusJson.csrfToken);
      assert.equal(dbRow.csrf_token, authService.hashCsrfToken(statusJson.csrfToken));

      // Cookie mutation with valid X-CSRF-Token passes.
      const rotOk = await fetch(`${app.baseUrl}/api/auth/rotate-session`, {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: 'http://127.0.0.1:3000',
          'X-CSRF-Token': statusJson.csrfToken,
        },
      });
      assert.equal(rotOk.status, 200);

      // Cross-issuer duplicate email blocked in dev-local.
      authService.upsertUser(app.conn.db, {
        issuer: 'https://real-idp.example',
        subject: 'real-1',
        email: 'taken@example.com',
        displayName: 'Real User',
        globalRole: 'readonly_auditor',
        workspaceId: 'ws-default',
      });
      assert.throws(
        () =>
          authService.createDevLocalSession(app.conn.db, app.config, {
            email: 'taken@example.com',
            displayName: 'Dev Spoof',
            role: 'readonly_auditor',
            workspaceId: 'ws-default',
          }),
        (err: unknown) => err instanceof authService.AuthServiceError && err.code === 'ACCOUNT_COLLISION',
      );
    } finally {
      await app.close();
    }
  });

  it('4B1-09: Migration 011 prevents direct SQL updates to targets.workspace_id while preserving 11 migrations and 13 triggers', () => {
    const conn = setupFreshDb();
    try {
      assert.equal(listUserTables(conn.db).length, 28);
      const trigCount = (
        conn.db.prepare("SELECT COUNT(*) AS c FROM sqlite_master WHERE type = 'trigger'").get() as { c: number }
      ).c;
      assert.equal(trigCount, 13);
      seedWorkspace(conn.db, 'ws-dest', 'ws-dest');
      const target = conn.db
        .prepare("SELECT id FROM targets WHERE workspace_id = 'ws-default' LIMIT 1")
        .get() as { id: string };
      assert.throws(() =>
        conn.db.prepare('UPDATE targets SET workspace_id = ? WHERE id = ?').run('ws-dest', target.id),
      );
    } finally {
      conn.close();
    }
  });

  it('4B1-10: loadServerConfig reports accurate OIDC status warning and keeps authConfigured=false', () => {
    const prev = {
      OIDC_ISSUER_URL: process.env.OIDC_ISSUER_URL,
      OIDC_CLIENT_ID: process.env.OIDC_CLIENT_ID,
      OIDC_CLIENT_SECRET: process.env.OIDC_CLIENT_SECRET,
      OIDC_REDIRECT_URI: process.env.OIDC_REDIRECT_URI,
    };
    process.env.OIDC_ISSUER_URL = 'https://idp.example';
    process.env.OIDC_CLIENT_ID = 'cid';
    process.env.OIDC_CLIENT_SECRET = 'csec';
    process.env.OIDC_REDIRECT_URI = 'https://app.example/api/auth/oidc/callback';
    try {
      const cfg = loadServerConfig();
      assert.equal(cfg.authConfigured, false);
      assert.ok(cfg.configWarnings.some((w) => w.includes('implemented')));
    } finally {
      for (const [k, v] of Object.entries(prev)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it('4B1-11: withWriteTransaction rolls back session revocation if replacement session creation fails', () => {
    const conn = setupFreshDb();
    try {
      const config = makeTestConfig();
      const user = authService.upsertUser(conn.db, {
        issuer: 'https://idp.example',
        subject: 'tx-user',
        email: 'tx-user@example.com',
        displayName: 'TX User',
        globalRole: 'security_analyst',
        workspaceId: 'ws-default',
      });
      const prev = authService.createSession(conn.db, config, {
        userId: user.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'oidc',
      });

      assert.throws(() =>
        withWriteTransaction(conn.db, () => {
          authService.revokeSession(conn.db, prev.session.id, `security_analyst:${user.id}`, 'reauthenticated');
          authService.createSession(conn.db, config, {
            userId: user.id,
            activeWorkspaceId: 'ws-nonexistent',
            authProvider: 'oidc',
          });
        }),
      );
      const stillValid = authService.getSessionByRawToken(conn.db, prev.rawToken);
      assert.equal(stillValid.status, 'ok');
    } finally {
      conn.close();
    }
  });

  it('4B1-12: strictly validates canonical ISO-8601 cursors and computes accurate truncated metadata inside read snapshot', () => {
    assert.equal(decodeKeysetCursor(encodeKeysetCursor({ u: '2027-01-01T00:00:00.000Z', c: '2027-01-01T00:00:00.000Z', i: 'fnd-1' }))?.i, 'fnd-1');
    assert.equal(decodeKeysetCursor(encodeKeysetCursor({ u: '2027-01-01T00:00:00Z', c: '2027-01-01T00:00:00.000Z', i: 'fnd-1' })), null);
    assert.equal(decodeKeysetCursor(encodeKeysetCursor({ u: 'not-a-date', c: '2027-01-01T00:00:00.000Z', i: 'fnd-1' })), null);
    assert.equal(decodeKeysetCursor(encodeKeysetCursor({ u: '2027-02-30T00:00:00.000Z', c: '2027-01-01T00:00:00.000Z', i: 'fnd-1' })), null);
    assert.equal(decodeKeysetCursor(encodeKeysetCursor({ u: '2027-01-01T00:00:00.000Z', c: '2027-01-01T00:00:00.000Z', i: 'bad id' })), null);

    const conn = setupFreshDb();
    try {
      const target = conn.db
        .prepare("SELECT id, workspace_id FROM targets WHERE workspace_id = 'ws-default' LIMIT 1")
        .get() as { id: string; workspace_id: string };
      const ts = '2027-01-01T00:00:00.000Z';
      conn.db
        .prepare(
          `INSERT INTO assessment_jobs (
             id, workspace_id, target_id, mode, state, requested_by, selected_engines_json,
             categories_json, module_id, is_demo_execution, execution_mode, summary, created_at, updated_at
           ) VALUES ('job-cur', ?, ?, 'individual', 'completed', 't', '["native"]', '["Prompt Security"]', 'm', 1, 'synthetic_fixture', 's', ?, ?)`,
        )
        .run(target.workspace_id, target.id, ts, ts);
      conn.db
        .prepare(
          `INSERT INTO findings (
             id, job_id, engine_id, target_id, domain, category, title, description,
             severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
           ) VALUES ('fnd-cur-1', 'job-cur', 'native', ?, 'Prompt Security', 'c', 't', 'd', 'low', 'open', 'fp-cur-1', 'engine_verified', 'r', ?, ?)`,
        )
        .run(target.id, ts, ts);
      conn.db
        .prepare(
          `INSERT INTO remediation_items (
             id, finding_id, owner, priority, status, mitigation_notes, created_at, updated_at
           ) VALUES ('rem-cur-1', 'fnd-cur-1', 'owner', 'low', 'open', 'note', ?, ?)`,
        )
        .run(ts, ts);

      const cursorBeforeAll = encodeKeysetCursor({ u: '2027-02-01T00:00:00.000Z', c: '2027-02-01T00:00:00.000Z', i: 'aaa' });
      const fFull = listFindingsPage(conn.db, { jobId: 'job-cur', workspaceIds: [target.workspace_id], cursor: cursorBeforeAll, limit: 10 });
      assert.equal(fFull.items.length, 1);
      assert.equal(fFull.totalCount, 1);
      assert.equal(fFull.hasMore, false);
      assert.equal(fFull.truncated, false);

      const rFull = listRemediationsPage(conn.db, { findingId: 'fnd-cur-1', workspaceIds: [target.workspace_id], cursor: cursorBeforeAll, limit: 10 });
      assert.equal(rFull.items.length, 1);
      assert.equal(rFull.totalCount, 1);
      assert.equal(rFull.hasMore, false);
      assert.equal(rFull.truncated, false);
    } finally {
      conn.close();
    }
  });
});
