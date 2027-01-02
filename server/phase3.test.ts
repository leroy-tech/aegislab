import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import type { AddressInfo } from 'node:net';
import { loadServerConfig, type ServerConfig } from './config';
import { listUserTables, openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { createApiRouter } from './routes/api';
import { createSession, upsertUser } from './services/authService';
import { PythonGatewayClient } from './services/gatewayClient';
import { computeWebhookSignature } from './services/webhookSecurity';

function createTestApp(config: ServerConfig) {
  const conn = openSqliteDatabase(':memory:');
  runMigrations(conn.db);
  seedDatabase(conn.db);
  const gateway = new PythonGatewayClient(config);

  const app = express();
  app.use('/api/cicd/webhooks', express.raw({ type: '*/*', limit: config.webhook.maxPayloadBytes }));
  app.use(express.json({ limit: '1mb' }));
  app.use('/api', createApiRouter(conn.db, config, gateway));
  app.use((err: Error & { type?: string; status?: number }, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    if (err?.type === 'entity.too.large' || err?.status === 413) {
      res.status(413).json({ error: 'Payload too large', code: 'PAYLOAD_TOO_LARGE' });
      return;
    }
    res.status(500).json({ error: err.message, code: 'INTERNAL_ERROR' });
  });
  return { app, conn };
}

async function startServer(app: express.Express): Promise<{ server: Server; baseUrl: string }> {
  const server = createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

describe('Phase 3: Authentication, RBAC, CSRF, Signed Webhooks & Migration 004 Integrity', () => {
  const baseConfig = loadServerConfig();
  const enforcedConfig: ServerConfig = {
    ...baseConfig,
    isProduction: false,
    authConfigured: false,
    authEnforced: true,
    devAuthEnabled: false,
    externalAssessmentsPermitted: false,
    allowedOrigins: ['https://trusted.aegislab.example'],
    webhook: {
      enabled: false,
      hmacSecret: null,
      maxSkewSeconds: 300,
      maxPayloadBytes: 256 * 1024,
      configured: false,
    },
  };

  let conn: ReturnType<typeof openSqliteDatabase>;
  let server: Server;
  let baseUrl: string;

  let adminToken: string;
  let adminCookie: string;
  let adminCsrf: string;
  let adminUserId: string;
  let analystToken: string;
  let researcherToken: string;
  let developerToken: string;
  let auditorToken: string;
  let otherWsTargetId: string;

  before(async () => {
    const built = createTestApp(enforcedConfig);
    conn = built.conn;
    const started = await startServer(built.app);
    server = started.server;
    baseUrl = started.baseUrl;

    const now = new Date().toISOString();
    conn.db
      .prepare(
        `INSERT INTO workspaces (id, slug, name, default_operating_mode, created_at, updated_at)
         VALUES ('ws-isolated', 'isolated', 'Isolated Workspace', 'unified', ?, ?)`,
      )
      .run(now, now);

    otherWsTargetId = 'tgt-isolated-1';
    conn.db
      .prepare(
        `INSERT INTO targets (
           id, workspace_id, name, target_kind, endpoint_reference, model_family,
           description, authorization_state, authorization_notes, created_at, updated_at
         ) VALUES (?, 'ws-isolated', 'Isolated Target', 'local_demo', 'internal://isolated', 'mock', '', 'local_demo_permitted', '', ?, ?)`,
      )
      .run(otherWsTargetId, now, now);

    const admin = upsertUser(conn.db, {
      subject: 'oidc:admin-1',
      issuer: 'https://idp.example',
      email: 'admin@example.test',
      displayName: 'Platform Admin',
      globalRole: 'platform_admin',
      workspaceId: 'ws-default',
    });
    adminUserId = admin.id;
    const adminSes = createSession(conn.db, enforcedConfig, {
      userId: admin.id,
      activeWorkspaceId: 'ws-default',
      authProvider: 'oidc',
    });
    adminToken = adminSes.rawToken;
    adminCookie = `aegislab_session=${encodeURIComponent(adminSes.rawToken)}`;
    adminCsrf = adminSes.csrfToken;

    const analyst = upsertUser(conn.db, {
      subject: 'oidc:analyst-1',
      issuer: 'https://idp.example',
      email: 'analyst@example.test',
      displayName: 'Security Analyst',
      globalRole: 'security_analyst',
      workspaceId: 'ws-default',
    });
    analystToken = createSession(conn.db, enforcedConfig, {
      userId: analyst.id,
      activeWorkspaceId: 'ws-default',
      authProvider: 'oidc',
    }).rawToken;

    const researcher = upsertUser(conn.db, {
      subject: 'oidc:researcher-1',
      issuer: 'https://idp.example',
      email: 'researcher@example.test',
      displayName: 'Researcher',
      globalRole: 'researcher',
      workspaceId: 'ws-default',
    });
    researcherToken = createSession(conn.db, enforcedConfig, {
      userId: researcher.id,
      activeWorkspaceId: 'ws-default',
      authProvider: 'oidc',
    }).rawToken;

    const developer = upsertUser(conn.db, {
      subject: 'oidc:developer-1',
      issuer: 'https://idp.example',
      email: 'developer@example.test',
      displayName: 'Developer',
      globalRole: 'developer',
      workspaceId: 'ws-default',
    });
    developerToken = createSession(conn.db, enforcedConfig, {
      userId: developer.id,
      activeWorkspaceId: 'ws-default',
      authProvider: 'oidc',
    }).rawToken;

    const auditor = upsertUser(conn.db, {
      subject: 'oidc:auditor-1',
      issuer: 'https://idp.example',
      email: 'auditor@example.test',
      displayName: 'Auditor',
      globalRole: 'readonly_auditor',
      workspaceId: 'ws-default',
    });
    auditorToken = createSession(conn.db, enforcedConfig, {
      userId: auditor.id,
      activeWorkspaceId: 'ws-default',
      authProvider: 'oidc',
    }).rawToken;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    conn.close();
  });

  it('keeps auth.configured=false and externalAssessmentsPermitted=false on /api/health and /api/auth/status', async () => {
    const hRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(hRes.status, 200);
    const hBody = (await hRes.json()) as any;
    assert.equal(hBody.auth.configured, false);
    assert.equal(hBody.auth.externalAssessmentsPermitted, false);
    assert.equal(hBody.auth.enforced, true);
    assert.equal(hBody.database.tableCount, 28);
    assert.equal(hBody.database.migrationsApplied, 10);
    assert.equal(hBody.database.foreignKeysOk, true);
    assert.equal(hBody.webhook.configured, false);

    const aRes = await fetch(`${baseUrl}/api/auth/status`);
    assert.equal(aRes.status, 200);
    const aBody = (await aRes.json()) as any;
    assert.equal(aBody.configured, false);
    assert.equal(aBody.verified, false);
    assert.equal(aBody.externalAssessmentsPermitted, false);
    assert.equal(aBody.authenticated, false);
  });

  it('rejects unauthenticated access and invalid/expired/revoked tokens with 401', async () => {
    const noAuth = await fetch(`${baseUrl}/api/findings`);
    assert.equal(noAuth.status, 401);
    assert.equal(((await noAuth.json()) as any).code, 'UNAUTHENTICATED');

    const badToken = await fetch(`${baseUrl}/api/findings`, {
      headers: { Authorization: 'Bearer definitely-not-a-valid-session-token-123456' },
    });
    assert.equal(badToken.status, 401);
    assert.equal(((await badToken.json()) as any).code, 'INVALID_SESSION');

    const tempUser = upsertUser(conn.db, {
      subject: 'oidc:expiring-1',
      issuer: 'https://idp.example',
      email: 'expire@example.test',
      displayName: 'Expiring User',
      globalRole: 'readonly_auditor',
      workspaceId: 'ws-default',
    });
    const expiredSes = createSession(conn.db, enforcedConfig, {
      userId: tempUser.id,
      activeWorkspaceId: 'ws-default',
      authProvider: 'oidc',
      ttlMinutesOverride: -10,
    });
    const expRes = await fetch(`${baseUrl}/api/findings`, {
      headers: { Authorization: `Bearer ${expiredSes.rawToken}` },
    });
    assert.equal(expRes.status, 401);
    assert.equal(((await expRes.json()) as any).code, 'SESSION_EXPIRED');

    // Logout revokes session
    const sesToRevoke = createSession(conn.db, enforcedConfig, {
      userId: tempUser.id,
      activeWorkspaceId: 'ws-default',
      authProvider: 'oidc',
    });
    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${sesToRevoke.rawToken}` },
    });
    assert.equal(logoutRes.status, 200);
    const afterLogout = await fetch(`${baseUrl}/api/findings`, {
      headers: { Authorization: `Bearer ${sesToRevoke.rawToken}` },
    });
    assert.equal(afterLogout.status, 401);
  });

  it('enforces RBAC role permissions and blocks self-privilege escalation', async () => {
    // Auditor cannot create targets or remediations
    const audCreateTarget = await fetch(`${baseUrl}/api/targets`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${auditorToken}`,
      },
      body: JSON.stringify({
        name: 'Blocked Auditor Target',
        targetKind: 'local_demo',
        endpointReference: 'internal://blocked',
        modelFamily: 'demo',
      }),
    });
    assert.equal(audCreateTarget.status, 403);

    // Auditor CAN read audit logs
    const audAudit = await fetch(`${baseUrl}/api/audit`, {
      headers: { Authorization: `Bearer ${auditorToken}` },
    });
    assert.equal(audAudit.status, 200);

    // Researcher can create experiment, cannot manage CI/CD or read audit logs
    const resExp = await fetch(`${baseUrl}/api/research/experiments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${researcherToken}`,
      },
      body: JSON.stringify({
        title: 'Phase 3 Dataset Integrity Study',
        hypothesis: 'Tracking explicit SHA-256 digests improves reproducibility checks.',
        targetCategory: 'prompt_injection',
        enginesPlanned: ['promptfoo'],
        datasetRef: 'benchmarks/phase3-sample.jsonl',
      }),
    });
    assert.equal(resExp.status, 201);
    const createdExp = ((await resExp.json()) as any).experiment;
    assert.equal(createdExp.datasetSha256, null);

    const resCicdDeny = await fetch(`${baseUrl}/api/cicd/policies`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${researcherToken}`,
      },
      body: JSON.stringify({
        name: 'Blocked Policy',
        triggerType: 'pull_request',
        failSeverityThreshold: 'high',
        requiredEngines: ['promptfoo'],
        exportFormat: 'sarif',
        enabled: false,
      }),
    });
    assert.equal(resCicdDeny.status, 403);

    // Developer can create CI/CD policy, cannot triage findings or administer users
    const devPolicy = await fetch(`${baseUrl}/api/cicd/policies`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${developerToken}`,
      },
      body: JSON.stringify({
        name: 'Developer Gate Policy',
        triggerType: 'pull_request',
        failSeverityThreshold: 'high',
        requiredEngines: ['promptfoo'],
        exportFormat: 'sarif',
        enabled: true,
      }),
    });
    assert.equal(devPolicy.status, 201);

    const devUsersDeny = await fetch(`${baseUrl}/api/auth/users`, {
      headers: { Authorization: `Bearer ${developerToken}` },
    });
    assert.equal(devUsersDeny.status, 403);

    // Analyst cannot manage users or escalate self
    const analystUsersDeny = await fetch(`${baseUrl}/api/auth/users`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(analystUsersDeny.status, 403);

    // Admin cannot change own role
    const selfChange = await fetch(`${baseUrl}/api/auth/users/${adminUserId}/role`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ role: 'readonly_auditor' }),
    });
    assert.equal(selfChange.status, 403);
    assert.equal(((await selfChange.json()) as any).code, 'SELF_ROLE_CHANGE_FORBIDDEN');
  });

  it('enforces cross-workspace isolation for non-admin users', async () => {
    const analystCrossWs = await fetch(`${baseUrl}/api/targets/${otherWsTargetId}`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(analystCrossWs.status, 403);
    assert.equal(((await analystCrossWs.json()) as any).code, 'WORKSPACE_FORBIDDEN');

    const adminCrossWs = await fetch(`${baseUrl}/api/targets/${otherWsTargetId}`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(adminCrossWs.status, 200);
  });

  it('enforces CSRF token and Origin header validation on cookie-authenticated mutations', async () => {
    const missingCsrf = await fetch(`${baseUrl}/api/targets`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: adminCookie,
        Origin: 'https://trusted.aegislab.example',
      },
      body: JSON.stringify({
        name: 'No CSRF Target',
        targetKind: 'local_demo',
        endpointReference: 'internal://nocsrf',
        modelFamily: 'demo',
      }),
    });
    assert.equal(missingCsrf.status, 403);
    assert.equal(((await missingCsrf.json()) as any).code, 'CSRF_INVALID');

    const badOrigin = await fetch(`${baseUrl}/api/targets`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: adminCookie,
        Origin: 'https://attacker.invalid',
        'X-CSRF-Token': adminCsrf,
      },
      body: JSON.stringify({
        name: 'Cross Origin Target',
        targetKind: 'local_demo',
        endpointReference: 'internal://crossorigin',
        modelFamily: 'demo',
      }),
    });
    assert.equal(badOrigin.status, 403);
    assert.equal(((await badOrigin.json()) as any).code, 'ORIGIN_REJECTED');

    const validCookieMut = await fetch(`${baseUrl}/api/targets`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: adminCookie,
        Origin: 'https://trusted.aegislab.example',
        'X-CSRF-Token': adminCsrf,
      },
      body: JSON.stringify({
        name: 'Valid Cookie Target',
        targetKind: 'local_demo',
        endpointReference: 'internal://valid-cookie',
        modelFamily: 'demo',
      }),
    });
    assert.equal(validCookieMut.status, 201);
  });

  it('strictly disables dev-session endpoint when devAuthEnabled=false or NODE_ENV=production', async () => {
    const res = await fetch(`${baseUrl}/api/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'dev@example.test',
        displayName: 'Dev User',
        role: 'platform_admin',
      }),
    });
    assert.equal(res.status, 403);
    assert.equal(((await res.json()) as any).code, 'DEV_AUTH_DISABLED');
  });

  it('blocks external webhook intake when webhook verification is unconfigured', async () => {
    const res = await fetch(`${baseUrl}/api/cicd/webhooks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ policyId: 'POL-ANY', eventType: 'pull_request' }),
    });
    assert.equal(res.status, 403);
    assert.equal(((await res.json()) as any).code, 'EXTERNAL_WEBHOOK_BLOCKED');
  });

  it('persists relational Migration 004 tables, append-only triggers, and reopened remediation transitions', async () => {
    // Seed a finding through job/finding insert
    const now = new Date().toISOString();
    const jobId = 'job-p3-rel-1';
    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, mode, state, requested_by, selected_engines_json,
           categories_json, module_id, is_demo_execution, summary, created_at, updated_at
         ) VALUES (?, 'ws-default', 'tgt-local-demo', 'unified', 'completed', 'test', '["promptfoo"]', '["prompt_injection"]', 'unified', 1, 'demo', ?, ?)`,
      )
      .run(jobId, now, now);

    const findingId = 'fnd-p3-rel-1';
    conn.db
      .prepare(
        `INSERT INTO findings (
           id, job_id, engine_id, target_id, domain, category, title, description,
           severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
         ) VALUES (?, ?, 'promptfoo', 'tgt-local-demo', 'Prompt Injection', 'prompt_injection', 'Phase 3 Finding', 'desc', 'high', 'open', 'fp-p3-1', 'demonstration', 'fix', ?, ?)`,
      )
      .run(findingId, jobId, now, now);

    // Finding note goes into finding_notes & is append-only
    const noteRes = await fetch(`${baseUrl}/api/findings/${findingId}/notes`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystToken}`,
      },
      body: JSON.stringify({ note: 'Verified relational finding note storage.' }),
    });
    assert.equal(noteRes.status, 201);
    const fnCount = conn.db
      .prepare('SELECT COUNT(*) AS count FROM finding_notes WHERE finding_id = ?')
      .get(findingId) as { count: number };
    assert.equal(fnCount.count, 1);
    assert.throws(() => {
      conn.db.prepare('DELETE FROM finding_notes WHERE finding_id = ?').run(findingId);
    }, /append-only/);
    assert.throws(() => {
      conn.db.prepare("UPDATE finding_notes SET note = 'tamper' WHERE finding_id = ?").run(findingId);
    }, /append-only/);

    // Sentinel relational link
    const caseRes = await fetch(`${baseUrl}/api/sentinel/cases`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystToken}`,
      },
      body: JSON.stringify({
        title: 'Phase 3 Sentinel Link Case',
        severity: 'high',
        sourceEngine: 'promptfoo',
        summary: 'Confirming relational sentinel_case_findings link persistence.',
        linkedFindingId: findingId,
      }),
    });
    assert.equal(caseRes.status, 201);
    const caseId = ((await caseRes.json()) as any).case.id as string;
    const scfCount = conn.db
      .prepare('SELECT COUNT(*) AS count FROM sentinel_case_findings WHERE case_id = ? AND finding_id = ?')
      .get(caseId, findingId) as { count: number };
    assert.equal(scfCount.count, 1);

    // Research note (append-only) + job link
    const expRes = await fetch(`${baseUrl}/api/research/experiments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${researcherToken}`,
      },
      body: JSON.stringify({
        title: 'Phase 3 Relational Experiment',
        hypothesis: 'Checking append-only research_experiment_notes and job links.',
        targetCategory: 'prompt_injection',
        enginesPlanned: ['promptfoo'],
      }),
    });
    assert.equal(expRes.status, 201);
    const expId = ((await expRes.json()) as any).experiment.id as string;

    const rNoteRes = await fetch(`${baseUrl}/api/research/experiments/${expId}/notes`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${researcherToken}`,
      },
      body: JSON.stringify({ note: 'Observation stored in dedicated table.' }),
    });
    assert.equal(rNoteRes.status, 201);
    assert.throws(() => {
      conn.db.prepare('DELETE FROM research_experiment_notes WHERE experiment_id = ?').run(expId);
    }, /append-only/);

    const rJobRes = await fetch(`${baseUrl}/api/research/experiments/${expId}/jobs`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${researcherToken}`,
      },
      body: JSON.stringify({ jobId }),
    });
    assert.equal(rJobRes.status, 201);
    const rejCount = conn.db
      .prepare('SELECT COUNT(*) AS count FROM research_experiment_jobs WHERE experiment_id = ? AND job_id = ?')
      .get(expId, jobId) as { count: number };
    assert.equal(rejCount.count, 1);

    // Remediation: supports 'reopened' status, blocks verified_closed without live retest, stores retest_job_id FK
    const remRes = await fetch(`${baseUrl}/api/remediations`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystToken}`,
      },
      body: JSON.stringify({
        findingId,
        owner: 'Security Engineer',
        priority: 'high',
        mitigationNotes: 'Initial mitigation',
      }),
    });
    assert.equal(remRes.status, 201);
    const remId = ((await remRes.json()) as any).remediation.id as string;

    await fetch(`${baseUrl}/api/remediations/${remId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${analystToken}` },
      body: JSON.stringify({ status: 'awaiting_retest' }),
    });

    const closeBlocked = await fetch(`${baseUrl}/api/remediations/${remId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${analystToken}` },
      body: JSON.stringify({ status: 'verified_closed' }),
    });
    assert.equal(closeBlocked.status, 409);

    const reopenDirect = await fetch(`${baseUrl}/api/remediations/${remId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${analystToken}` },
      body: JSON.stringify({ status: 'reopened' }),
    });
    assert.equal(reopenDirect.status, 200);
    assert.equal(((await reopenDirect.json()) as any).remediation.status, 'reopened');
  });

  it('verifies HMAC-SHA256 webhooks: rejects invalid, expired, oversized, malformed, replayed, and accepts valid signed events', async () => {
    const secret = 'test-hmac-secret-with-at-least-32-characters-12345';
    const webhookConfig: ServerConfig = {
      ...baseConfig,
      authConfigured: false,
      authEnforced: false,
      externalAssessmentsPermitted: false,
      webhook: {
        enabled: true,
        hmacSecret: secret,
        maxSkewSeconds: 300,
        maxPayloadBytes: 256 * 1024,
        configured: true,
      },
    };
    const built = createTestApp(webhookConfig);
    const started = await startServer(built.app);
    try {
      const polRes = await fetch(`${started.baseUrl}/api/cicd/policies`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Signed Webhook Policy',
          triggerType: 'pull_request',
          failSeverityThreshold: 'high',
          requiredEngines: ['promptfoo'],
          exportFormat: 'sarif',
          enabled: true,
        }),
      });
      const policyId = ((await polRes.json()) as any).policy.id as string;
      const nowSec = Math.floor(Date.now() / 1000);
      const validBody = JSON.stringify({
        policyId,
        eventType: 'pull_request',
        commitSha: 'abcdef1234567',
        branch: 'main',
        summary: 'Signed webhook test event',
      });
      const validSig = computeWebhookSignature(secret, nowSec, 'key-valid-1', validBody);

      // Missing signature
      const missSig = await fetch(`${started.baseUrl}/api/cicd/webhooks`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Aegis-Timestamp': String(nowSec), 'X-Idempotency-Key': 'key-miss-1' },
        body: validBody,
      });
      assert.equal(missSig.status, 401);

      // Invalid signature
      const badSig = await fetch(`${started.baseUrl}/api/cicd/webhooks`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Aegis-Signature': `sha256=${'0'.repeat(64)}`,
          'X-Aegis-Timestamp': String(nowSec),
          'X-Idempotency-Key': 'key-bad-1',
        },
        body: validBody,
      });
      assert.equal(badSig.status, 401);

      // Expired timestamp
      const staleTs = nowSec - 600;
      const staleRes = await fetch(`${started.baseUrl}/api/cicd/webhooks`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Aegis-Signature': computeWebhookSignature(secret, staleTs, 'key-stale-1', validBody),
          'X-Aegis-Timestamp': String(staleTs),
          'X-Idempotency-Key': 'key-stale-1',
        },
        body: validBody,
      });
      assert.equal(staleRes.status, 401);
      assert.equal(((await staleRes.json()) as any).code, 'WEBHOOK_TIMESTAMP_EXPIRED');

      // Oversized payload
      const bigBody = JSON.stringify({ policyId, eventType: 'pull_request', summary: 'x'.repeat(270 * 1024) });
      const bigRes = await fetch(`${started.baseUrl}/api/cicd/webhooks`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Aegis-Signature': computeWebhookSignature(secret, nowSec, 'key-big-1', bigBody),
          'X-Aegis-Timestamp': String(nowSec),
          'X-Idempotency-Key': 'key-big-1',
        },
        body: bigBody,
      });
      assert.equal(bigRes.status, 413);

      // Malformed JSON (even if validly signed)
      const malformed = '{not-json';
      const malRes = await fetch(`${started.baseUrl}/api/cicd/webhooks`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Aegis-Signature': computeWebhookSignature(secret, nowSec, 'key-mal-1', malformed),
          'X-Aegis-Timestamp': String(nowSec),
          'X-Idempotency-Key': 'key-mal-1',
        },
        body: malformed,
      });
      assert.equal(malRes.status, 400);

      // Valid signed webhook
      const okRes = await fetch(`${started.baseUrl}/api/cicd/webhooks`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Aegis-Signature': validSig,
          'X-Aegis-Timestamp': String(nowSec),
          'X-Idempotency-Key': 'key-valid-1',
        },
        body: validBody,
      });
      assert.equal(okRes.status, 201);

      // Replay (same idempotency key)
      const replayRes = await fetch(`${started.baseUrl}/api/cicd/webhooks`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Aegis-Signature': validSig,
          'X-Aegis-Timestamp': String(nowSec),
          'X-Idempotency-Key': 'key-valid-1',
        },
        body: validBody,
      });
      assert.equal(replayRes.status, 409);
      assert.equal(((await replayRes.json()) as any).code, 'DUPLICATE_EVENT');
    } finally {
      await new Promise<void>((resolve) => started.server.close(() => resolve()));
      built.conn.close();
    }
  });

  it('upgrades a populated 001-003 SQLite database cleanly to Migration 004 preserving historical records', () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), 'aegislab-p3-upgrade-'));
    try {
      const dbPath = path.join(tmpDir, 'legacy.sqlite');
      const conn003 = openSqliteDatabase(dbPath);
      const migrationsDir = path.resolve(process.cwd(), 'server', 'db', 'migrations');
      conn003.db.exec('PRAGMA foreign_keys = OFF;');
      for (const name of [
        '001_initial_schema.sql',
        '002_add_not_run_outcome.sql',
        '003_phase1_3_provenance_and_timeout.sql',
      ]) {
        const sql = readFileSync(path.join(migrationsDir, name), 'utf8');
        conn003.db.exec(sql);
      }
      conn003.db.exec('PRAGMA foreign_keys = ON;');
      const now = new Date().toISOString();
      seedDatabase(conn003.db);
      conn003.db
        .prepare(
          `INSERT INTO assessment_jobs (
             id, workspace_id, target_id, mode, state, requested_by, selected_engines_json,
             categories_json, module_id, is_demo_execution, summary, created_at, updated_at
           ) VALUES ('job-legacy', 'ws-default', 'tgt-local-demo', 'unified', 'completed', 'legacy', '["promptfoo"]', '["prompt_injection"]', 'unified', 1, 'legacy', ?, ?)`,
        )
        .run(now, now);
      conn003.db
        .prepare(
          `INSERT INTO findings (
             id, job_id, engine_id, target_id, domain, category, title, description,
             severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
           ) VALUES ('fnd-legacy', 'job-legacy', 'promptfoo', 'tgt-local-demo', 'Injection', 'prompt_injection', 'Legacy Finding', 'desc', 'high', 'open', 'fp-legacy', 'demonstration', 'fix', ?, ?)`,
        )
        .run(now, now);
      conn003.db
        .prepare(
          `INSERT INTO audit_logs (id, actor, action, resource_type, resource_id, details, created_at)
           VALUES ('aud-legacy-note', 'legacy-user', 'finding_investigation_note', 'finding', 'fnd-legacy', 'Historical finding note', ?)`,
        )
        .run(now);
      conn003.db
        .prepare(
          `INSERT INTO remediation_items (id, finding_id, owner, priority, status, due_date, mitigation_notes, created_at, updated_at)
           VALUES ('REM-LEG', 'fnd-legacy', 'Legacy Owner', 'high', 'awaiting_retest', NULL, 'Preserve me', ?, ?)`,
        )
        .run(now, now);
      conn003.db
        .prepare(
          `INSERT INTO sentinel_cases (id, workspace_id, title, severity, status, assignee, source_engine, summary, linked_finding_id, provenance, timeline_json, created_at, updated_at)
           VALUES ('SEN-LEG', 'ws-default', 'Legacy Case', 'high', 'open', 'SOC', 'promptfoo', 'Legacy summary text', 'fnd-legacy', 'backend_persisted', '[]', ?, ?)`,
        )
        .run(now, now);
      conn003.db
        .prepare(
          `INSERT INTO research_experiments (id, workspace_id, title, hypothesis, target_category, engines_planned_json, status, dataset_ref, provenance, created_at, updated_at)
           VALUES ('EXP-LEG', 'ws-default', 'Legacy Exp', 'Legacy hypothesis text here', 'prompt_injection', '["promptfoo"]', 'draft', 'legacy.jsonl', 'backend_persisted', ?, ?)`,
        )
        .run(now, now);
      conn003.db
        .prepare(
          `INSERT INTO audit_logs (id, actor, action, resource_type, resource_id, details, created_at)
           VALUES ('aud-legacy-exp-note', 'legacy-researcher', 'research_experiment_note', 'research_experiment', 'EXP-LEG', 'Historical experiment note', ?)`,
        )
        .run(now);

      // Apply Migration 004 directly (matching migrate.ts transactional behavior)
      const mig004 = readFileSync(path.join(migrationsDir, '004_phase3_auth_and_integrity.sql'), 'utf8');
      conn003.db.exec('PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE;');
      conn003.db.exec(mig004);
      const fkIssues = conn003.db.prepare('PRAGMA foreign_key_check').all();
      assert.equal(fkIssues.length, 0);
      conn003.db.exec('COMMIT; PRAGMA foreign_keys = ON;');

      // Verify backfills and preserved data without fabricating hashes
      const tables = listUserTables(conn003.db);
      assert.equal(tables.length, 26); // 19 base tables + 7 new Phase 3 tables
      const backfilledFn = conn003.db
        .prepare("SELECT note FROM finding_notes WHERE id = 'aud-legacy-note'")
        .get() as { note: string };
      assert.equal(backfilledFn.note, 'Historical finding note');

      const backfilledScf = conn003.db
        .prepare("SELECT finding_id FROM sentinel_case_findings WHERE case_id = 'SEN-LEG'")
        .get() as { finding_id: string };
      assert.equal(backfilledScf.finding_id, 'fnd-legacy');

      const backfilledRn = conn003.db
        .prepare("SELECT note FROM research_experiment_notes WHERE id = 'aud-legacy-exp-note'")
        .get() as { note: string };
      assert.equal(backfilledRn.note, 'Historical experiment note');

      const preservedRem = conn003.db
        .prepare("SELECT owner, status, retest_job_id FROM remediation_items WHERE id = 'REM-LEG'")
        .get() as { owner: string; status: string; retest_job_id: string | null };
      assert.equal(preservedRem.owner, 'Legacy Owner');
      assert.equal(preservedRem.status, 'awaiting_retest');
      assert.equal(preservedRem.retest_job_id, null);

      const legacyExp = conn003.db
        .prepare("SELECT dataset_sha256 FROM research_experiments WHERE id = 'EXP-LEG'")
        .get() as { dataset_sha256: string | null };
      assert.equal(legacyExp.dataset_sha256, null);

      conn003.close();
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
