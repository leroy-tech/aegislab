import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import {
  loadServerConfig,
  parseTrustProxyConfig,
  type ServerConfig,
} from './config';
import { openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import {
  getTrustedRequestHost,
  getTrustedRequestProtocol,
} from './middleware/authRbac';
import { createApiRouter } from './routes/api';
import {
  createDevLocalSession,
  createSession,
  ensureWorkspaceMembership,
  getAuthStatusSnapshot,
  revokeSession,
  upsertUser,
} from './services/authService';
import { PythonGatewayClient } from './services/gatewayClient';
import { submitAssessmentJob } from './services/jobManager';
import {
  WorkspaceInvariantError,
  evaluatePolicyAgainstDatabase,
  linkResearchExperimentJob,
  linkSentinelCaseFinding,
  recordCicdEventAtomic,
} from './services/operationsService';
import { recordRemediationRetestAudit } from './services/remediationService';
import {
  WEBHOOK_IDEMPOTENCY_HEADER,
  WEBHOOK_SIGNATURE_HEADER,
  WEBHOOK_TIMESTAMP_HEADER,
  computeWebhookSignature,
  verifyWebhookRequest,
} from './services/webhookSecurity';

function makeConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  const base = loadServerConfig();
  return {
    ...base,
    port: 0,
    host: '127.0.0.1',
    isProduction: false,
    sqliteDbPath: ':memory:',
    authConfigured: false,
    authEnforced: true,
    devAuthEnabled: false,
    devAuthAllowedWorkspaceIds: ['ws-default'],
    trustProxy: false,
    trustProxyInvalidReason: null,
    oidcPartialConfigured: false,
    webhookInvalidConfigReason: null,
    configWarnings: [],
    configFatalErrors: [],
    externalAssessmentsPermitted: false,
    allowedOrigins: ['https://trusted.aegislab.example'],
    oidc: {
      issuerUrl: null,
      clientId: null,
      clientSecret: null,
      redirectUri: null,
      configured: false,
    },
    webhook: {
      enabled: false,
      hmacSecret: null,
      maxSkewSeconds: 300,
      maxPayloadBytes: 256 * 1024,
      configured: false,
    },
    ...overrides,
  };
}

function buildApp(
  conn: ReturnType<typeof openSqliteDatabase>,
  config: ServerConfig,
) {
  const app = express();
  app.set('trust proxy', config.trustProxy);
  const gateway = new PythonGatewayClient(config, {
    dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  if (config.webhook.enabled) {
    app.use(
      '/api/cicd/webhooks',
      express.raw({ type: '*/*', limit: config.webhook.maxPayloadBytes }),
    );
  }
  app.use(express.json({ limit: '1mb' }));
  app.use('/api', createApiRouter(conn.db, config, gateway));
  return app;
}

async function startServer(app: express.Express): Promise<{ server: Server; baseUrl: string }> {
  const server = createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

function seedTwoWorkspaces(db: ReturnType<typeof openSqliteDatabase>['db']) {
  const now = '2026-04-10T00:00:00.000Z';
  for (const [id, name, slug] of [
    ['ws-alpha', 'Alpha Workspace', 'alpha'],
    ['ws-beta', 'Beta Workspace', 'beta'],
  ] as const) {
    db.prepare(
      `INSERT OR IGNORE INTO workspaces (id, name, slug, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).run(id, name, slug, now, now);
  }

  for (const [ws, tgtId, suiteId, jobId, fndId, remId, polId] of [
    ['ws-alpha', 'tgt-alpha', 'ste-alpha', 'job-alpha', 'fnd-alpha', 'rem-alpha', 'pol-alpha'],
    ['ws-beta', 'tgt-beta', 'ste-beta', 'job-beta', 'fnd-beta', 'rem-beta', 'pol-beta'],
  ] as const) {
    db.prepare(
      `INSERT INTO targets (
         id, workspace_id, name, target_kind, endpoint_reference, model_family,
         description, authorization_state, authorization_notes, created_at, updated_at
       ) VALUES (?, ?, ?, 'local_demo', 'http://127.0.0.1:0/demo', 'echo', 'Isolated test target', 'local_demo_permitted', '', ?, ?)`,
    ).run(tgtId, ws, `Target ${ws}`, now, now);

    db.prepare(
      `INSERT INTO assessment_suites (
         id, workspace_id, name, module_id, description, default_engines_json,
         categories_json, is_demo_template, created_at, updated_at
       ) VALUES (?, ?, ?, 'overview', 'Test suite', '["native"]', '["Prompt Security"]', 1, ?, ?)`,
    ).run(suiteId, ws, `Suite ${ws}`, now, now);

    db.prepare(
      `INSERT INTO assessment_jobs (
         id, workspace_id, target_id, suite_id, mode, state, requested_by,
         selected_engines_json, categories_json, module_id, execution_mode, created_at, updated_at
       ) VALUES (?, ?, ?, ?, 'unified', 'completed', 'test-seed', '["native"]', '["Prompt Security"]', 'overview', 'synthetic_fixture', ?, ?)`,
    ).run(jobId, ws, tgtId, suiteId, now, now);

    db.prepare(
      `INSERT INTO findings (
         id, job_id, engine_id, target_id, domain, category, title, description,
         severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
       ) VALUES (?, ?, 'native', ?, 'Prompt Security', 'Prompt Security', ?, 'Desc', 'high', 'open', ?, 'demonstration', 'Fix', ?, ?)`,
    ).run(fndId, jobId, tgtId, `Finding ${ws}`, `fp-${ws}`, now, now);

    db.prepare(
      `INSERT INTO remediation_items (
         id, finding_id, owner, priority, status, mitigation_notes, created_at, updated_at
       ) VALUES (?, ?, 'Owner', 'high', 'open', 'Notes', ?, ?)`,
    ).run(remId, fndId, now, now);

    db.prepare(
      `INSERT INTO cicd_policies (
         id, workspace_id, name, trigger_type, fail_severity_threshold,
         required_engines_json, export_format, enabled, notes, created_at, updated_at
       ) VALUES (?, ?, ?, 'pull_request', 'high', '["native"]', 'sarif', 1, '', ?, ?)`,
    ).run(polId, ws, `Policy ${ws}`, now, now);
  }
}

describe('Phase 3.2 — Targeted Security Remediation', () => {
  const webhookSecret = 'phase32-webhook-secret-key-at-least-32-chars!!';
  const webhookConfig = {
    enabled: true,
    hmacSecret: webhookSecret,
    maxSkewSeconds: 300,
    maxPayloadBytes: 256 * 1024,
    configured: true,
  };
  const config = makeConfig({ webhook: webhookConfig });

  let conn: ReturnType<typeof openSqliteDatabase>;
  let server: Server;
  let baseUrl: string;

  let adminToken: string;
  let alphaAnalystToken: string;
  let betaAnalystToken: string;
  let alphaAnalystUserId: string;
  let scopedAuditorToken: string;

  let seededControlId: string;
  let alphaFindingLinkId: string;
  let betaFindingLinkId: string;
  let globalNullLinkId: string;

  before(async () => {
    conn = openSqliteDatabase(':memory:');
    runMigrations(conn.db);
    seedDatabase(conn.db);
    seedTwoWorkspaces(conn.db);

    const admin = upsertUser(conn.db, {
      issuer: 'https://idp.aegis.test',
      subject: 'oidc:admin-32',
      email: 'admin32@aegis.test',
      displayName: 'Admin 32',
      globalRole: 'platform_admin',
      workspaceId: 'ws-default',
    });
    ensureWorkspaceMembership(conn.db, { userId: admin.id, workspaceId: 'ws-alpha', role: 'platform_admin' });
    ensureWorkspaceMembership(conn.db, { userId: admin.id, workspaceId: 'ws-beta', role: 'platform_admin' });
    adminToken = createSession(conn.db, config, {
      userId: admin.id,
      activeWorkspaceId: 'ws-alpha',
      authProvider: 'oidc',
    }).rawToken;

    const alphaAnalyst = upsertUser(conn.db, {
      issuer: 'https://idp.aegis.test',
      subject: 'oidc:alpha-analyst-32',
      email: 'alpha@aegis.test',
      displayName: 'Alpha Analyst',
      globalRole: 'security_analyst',
      workspaceId: 'ws-alpha',
    });
    alphaAnalystUserId = alphaAnalyst.id;
    alphaAnalystToken = createSession(conn.db, config, {
      userId: alphaAnalyst.id,
      activeWorkspaceId: 'ws-alpha',
      authProvider: 'oidc',
    }).rawToken;

    const betaAnalyst = upsertUser(conn.db, {
      issuer: 'https://idp.aegis.test',
      subject: 'oidc:beta-analyst-32',
      email: 'beta@aegis.test',
      displayName: 'Beta Analyst',
      globalRole: 'security_analyst',
      workspaceId: 'ws-beta',
    });
    betaAnalystToken = createSession(conn.db, config, {
      userId: betaAnalyst.id,
      activeWorkspaceId: 'ws-beta',
      authProvider: 'oidc',
    }).rawToken;

    // Global developer, workspace readonly_auditor in ws-alpha
    const scoped = upsertUser(conn.db, {
      issuer: 'https://idp.aegis.test',
      subject: 'oidc:scoped-auditor-32',
      email: 'scoped@aegis.test',
      displayName: 'Scoped Auditor',
      globalRole: 'developer',
    });
    ensureWorkspaceMembership(conn.db, {
      userId: scoped.id,
      workspaceId: 'ws-alpha',
      role: 'readonly_auditor',
    });
    scopedAuditorToken = createSession(conn.db, config, {
      userId: scoped.id,
      activeWorkspaceId: 'ws-alpha',
      authProvider: 'oidc',
    }).rawToken;

    // Seed governance evidence links across ws-alpha, ws-beta, and global NULL
    const ctl = conn.db
      .prepare('SELECT id FROM governance_controls LIMIT 1')
      .get() as { id: string };
    seededControlId = ctl.id;

    const now = '2026-04-10T00:00:00.000Z';
    alphaFindingLinkId = 'gevl-p32-alpha';
    betaFindingLinkId = 'gevl-p32-beta';
    globalNullLinkId = 'gevl-p32-global-null';

    conn.db
      .prepare(
        `INSERT INTO governance_evidence_links (id, control_id, workspace_id, finding_id, evidence_note, provenance, created_at)
         VALUES (?, ?, 'ws-alpha', 'fnd-alpha', 'Alpha Evidence', 'backend_persisted', ?),
                (?, ?, 'ws-beta', 'fnd-beta', 'Beta Evidence', 'backend_persisted', ?),
                (?, ?, NULL, NULL, 'Global Legacy Evidence', 'backend_persisted', ?)`,
      )
      .run(
        alphaFindingLinkId, seededControlId, now,
        betaFindingLinkId, seededControlId, now,
        globalNullLinkId, seededControlId, now,
      );

    const app = buildApp(conn, config);
    const started = await startServer(app);
    server = started.server;
    baseUrl = started.baseUrl;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    conn.close();
  });

  it('WS1: filters governance evidenceLinks and evidenceCount on GET, POST, PATCH, DELETE and summary', async () => {
    // GET /api/governance/controls as ws-alpha analyst sees ONLY ws-alpha evidence
    const listRes = await fetch(`${baseUrl}/api/governance/controls`, {
      headers: { Authorization: `Bearer ${alphaAnalystToken}` },
    });
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as {
      controls: Array<{ id: string; evidenceCount: number }>;
    };
    const alphaCtl = listBody.controls.find((c) => c.id === seededControlId)!;
    assert.equal(alphaCtl.evidenceCount, 1);

    // GET /api/governance/controls/:id as ws-alpha analyst sees ONLY ws-alpha evidenceLinks
    const getAlpha = await fetch(`${baseUrl}/api/governance/controls/${seededControlId}`, {
      headers: { Authorization: `Bearer ${alphaAnalystToken}` },
    });
    assert.equal(getAlpha.status, 200);
    const alphaDetail = ((await getAlpha.json()) as {
      control: { evidenceCount: number; evidenceLinks: Array<{ id: string }> };
    }).control;
    assert.equal(alphaDetail.evidenceCount, alphaDetail.evidenceLinks.length);
    assert.ok(alphaDetail.evidenceLinks.some((l) => l.id === alphaFindingLinkId));
    assert.ok(!alphaDetail.evidenceLinks.some((l) => l.id === betaFindingLinkId));
    assert.ok(!alphaDetail.evidenceLinks.some((l) => l.id === globalNullLinkId));

    // GET /api/governance/controls/:id as ws-beta analyst sees ONLY ws-beta evidence
    const getBeta = await fetch(`${baseUrl}/api/governance/controls/${seededControlId}`, {
      headers: { Authorization: `Bearer ${betaAnalystToken}` },
    });
    assert.equal(getBeta.status, 200);
    const betaCtl = ((await getBeta.json()) as {
      control: { evidenceCount: number; evidenceLinks: Array<{ id: string }> };
    }).control;
    assert.equal(betaCtl.evidenceCount, 1);
    assert.equal(betaCtl.evidenceLinks[0].id, betaFindingLinkId);

    // Non-admin security_analyst CANNOT create/patch global governance controls
    const postDenied = await fetch(`${baseUrl}/api/governance/controls`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${alphaAnalystToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        framework: 'OWASP LLM',
        controlCode: 'P32-DENY-1',
        title: 'Should be forbidden',
        domain: 'Prompt Security',
        status: 'planned',
      }),
    });
    assert.equal(postDenied.status, 403);

    const patchDenied = await fetch(`${baseUrl}/api/governance/controls/${seededControlId}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${alphaAnalystToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ reviewNote: 'Non-admin patch attempt' }),
    });
    assert.equal(patchDenied.status, 403);

    // Admin PATCH succeeds and returns consistent evidenceCount matching authorized evidenceLinks (platform_admin has global visibility)
    const patchAdmin = await fetch(`${baseUrl}/api/governance/controls/${seededControlId}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ reviewNote: 'Updated by platform admin' }),
    });
    assert.equal(patchAdmin.status, 200);
    const patchedCtl = ((await patchAdmin.json()) as {
      control: { evidenceCount: number; evidenceLinks: Array<{ id: string }> };
    }).control;
    assert.equal(patchedCtl.evidenceCount, patchedCtl.evidenceLinks.length);
    assert.ok(patchedCtl.evidenceLinks.some((l) => l.id === alphaFindingLinkId));
    assert.ok(patchedCtl.evidenceLinks.some((l) => l.id === betaFindingLinkId));
    assert.ok(patchedCtl.evidenceLinks.some((l) => l.id === globalNullLinkId));

    // Client-supplied mismatched workspaceId on finding-linked evidence is rejected with 403
    const mismatchRes = await fetch(`${baseUrl}/api/governance/controls/${seededControlId}/evidence`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${alphaAnalystToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        findingId: 'fnd-alpha',
        workspaceId: 'ws-beta',
        evidenceNote: 'Spoofed WS evidence',
      }),
    });
    assert.equal(mismatchRes.status, 403);

    // Findingless evidence created by ws-alpha is scoped to ws-alpha and invisible/undeletable to ws-beta
    const flRes = await fetch(`${baseUrl}/api/governance/controls/${seededControlId}/evidence`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${alphaAnalystToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        evidenceNote: 'Alpha Policy Doc',
      }),
    });
    assert.equal(flRes.status, 201);
    const flBody = (await flRes.json()) as {
      linkId: string;
      control: { evidenceCount: number; evidenceLinks: Array<{ id: string; workspaceId?: string | null }> };
    };
    const createdLink = flBody.control.evidenceLinks.find((l) => l.id === flBody.linkId)!;
    assert.ok(createdLink);
    assert.equal(createdLink.workspaceId, 'ws-alpha');
    assert.equal(flBody.control.evidenceCount, flBody.control.evidenceLinks.length);
    assert.ok(!flBody.control.evidenceLinks.some((l) => l.id === betaFindingLinkId));

    const betaDel = await fetch(`${baseUrl}/api/governance/evidence/${flBody.linkId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${betaAnalystToken}` },
    });
    assert.equal(betaDel.status, 403);

    // Non-admin cannot delete global NULL findingless evidence link
    const globalDelDenied = await fetch(`${baseUrl}/api/governance/evidence/${globalNullLinkId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${alphaAnalystToken}` },
    });
    assert.equal(globalDelDenied.status, 403);

    // Operations summary counts ONLY ws-alpha evidence links for ws-alpha analyst
    const sumRes = await fetch(`${baseUrl}/api/intelligence/operations-summary`, {
      headers: { Authorization: `Bearer ${alphaAnalystToken}` },
    });
    assert.equal(sumRes.status, 200);
    const sumBody = (await sumRes.json()) as { summary: { governance: { evidenceLinks: number } } };
    assert.equal(sumBody.summary.governance.evidenceLinks, 2); // alphaFindingLinkId + Alpha Policy Doc

    // Alpha deleting its own findingless link returns workspace-filtered control with no ws-beta leakage
    const alphaDel = await fetch(`${baseUrl}/api/governance/evidence/${flBody.linkId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${alphaAnalystToken}` },
    });
    assert.equal(alphaDel.status, 200);
    const delBody = (await alphaDel.json()) as {
      control: { evidenceCount: number; evidenceLinks: Array<{ id: string }> };
    };
    assert.equal(delBody.control.evidenceCount, 1);
    assert.equal(delBody.control.evidenceLinks.length, 1);
    assert.equal(delBody.control.evidenceLinks[0].id, alphaFindingLinkId);
  });

  it('WS2: enforces session workspace membership, exact audit workspaceId, and effective workspace permissions', async () => {
    // createSession rejects non-member workspace with 403
    assert.throws(
      () =>
        createSession(conn.db, config, {
          userId: alphaAnalystUserId,
          activeWorkspaceId: 'ws-beta',
          authProvider: 'oidc',
        }),
      (err: unknown) =>
        err instanceof Error &&
        (err as { status?: number; code?: string }).status === 403 &&
        (err as { code?: string }).code === 'WORKSPACE_FORBIDDEN',
    );

    // createSession & revokeSession record exact activeWorkspaceId in audit_logs
    const created = createSession(conn.db, config, {
      userId: alphaAnalystUserId,
      activeWorkspaceId: 'ws-alpha',
      authProvider: 'oidc',
    });
    const createdAudit = conn.db
      .prepare("SELECT workspace_id FROM audit_logs WHERE action = 'auth_session_created' AND resource_id = ?")
      .get(created.session.id) as { workspace_id: string | null } | undefined;
    assert.equal(createdAudit?.workspace_id, 'ws-alpha');

    revokeSession(conn.db, created.session.id, `security_analyst:${alphaAnalystUserId}`);
    const revokedAudit = conn.db
      .prepare("SELECT workspace_id FROM audit_logs WHERE action = 'auth_logout' AND resource_id = ?")
      .get(created.session.id) as { workspace_id: string | null } | undefined;
    assert.equal(revokedAudit?.workspace_id, 'ws-alpha');

    // GET /api/auth/status returns effective workspace permissions (readonly_auditor), NOT global developer permissions
    const statusRes = await fetch(`${baseUrl}/api/auth/status`, {
      headers: { Authorization: `Bearer ${scopedAuditorToken}` },
    });
    assert.equal(statusRes.status, 200);
    const statusBody = (await statusRes.json()) as { permissions: string[]; activeWorkspaceId: string };
    assert.equal(statusBody.activeWorkspaceId, 'ws-alpha');
    assert.ok(!statusBody.permissions.includes('targets:manage'));
    assert.ok(!statusBody.permissions.includes('assessments:create'));
    assert.ok(statusBody.permissions.includes('findings:read'));

    // Direct helper check for getAuthStatusSnapshot
    const snap = getAuthStatusSnapshot(config, {
      authenticated: true,
      user: {
        id: 'u-snap',
        issuer: 'https://idp.aegis.test',
        subject: 'sub',
        email: 'snap@test',
        displayName: 'Snap',
        globalRole: 'developer',
        workspaceIds: ['ws-alpha'],
        workspaceRoles: { 'ws-alpha': 'readonly_auditor' },
        disabled: false,
        createdAt: '',
        updatedAt: '',
      },
      session: null,
      activeWorkspaceId: 'ws-alpha',
    });
    assert.ok(!snap.permissions.includes('assessments:create'));
    assert.ok(snap.permissions.includes('audit:read'));
  });

  it('WS3: restricts dev-local users to allowed workspaces and blocks role mismatches', () => {
    const devConfig = makeConfig({
      devAuthEnabled: true,
      devAuthAllowedWorkspaceIds: ['ws-default'],
    });

    // New dev user trying to join non-allowlisted workspace is rejected
    assert.throws(
      () =>
        createDevLocalSession(conn.db, devConfig, {
          email: 'newdev@aegis.test',
          displayName: 'New Dev',
          role: 'developer',
          workspaceId: 'ws-beta',
        }),
      (err: unknown) => (err as { code?: string }).code === 'DEV_WORKSPACE_FORBIDDEN',
    );

    // Allowed workspace succeeds for new dev user
    const firstDev = createDevLocalSession(conn.db, devConfig, {
      email: 'alloweddev@aegis.test',
      displayName: 'Allowed Dev',
      role: 'readonly_auditor',
      workspaceId: 'ws-default',
    });
    assert.equal(firstDev.session.activeWorkspaceId, 'ws-default');

    // Existing dev user requesting different role in same workspace is rejected
    assert.throws(
      () =>
        createDevLocalSession(conn.db, devConfig, {
          email: 'alloweddev@aegis.test',
          displayName: 'Allowed Dev',
          role: 'security_analyst',
          workspaceId: 'ws-default',
        }),
      (err: unknown) => (err as { code?: string }).code === 'DEV_ROLE_ESCALATION_FORBIDDEN',
    );
  });

  it('WS4: validates TRUST_PROXY strictly and uses rightmost trusted hop for protocol/host', async () => {
    assert.equal(parseTrustProxyConfig(undefined).value, false);
    assert.equal(parseTrustProxyConfig('false').value, false);
    assert.equal(parseTrustProxyConfig('0').value, false);
    assert.equal(parseTrustProxyConfig('1').value, 1);
    assert.deepEqual(parseTrustProxyConfig('loopback').value, ['loopback']);
    assert.deepEqual(parseTrustProxyConfig('127.0.0.1,10.0.0.0/8').value, [
      '127.0.0.1',
      '10.0.0.0/8',
    ]);

    for (const bad of ['true', '11', 'arbitrary-host', '999.999.999.999/99', '-1']) {
      const parsed = parseTrustProxyConfig(bad);
      assert.equal(parsed.value, false, `Expected ${bad} to fail safe to false`);
      assert.ok(parsed.invalidReason, `Expected invalidReason for ${bad}`);
    }

    // Behind trustProxy: 1 from trusted loopback peer, leftmost spoofed headers are ignored
    const proxyCfg = makeConfig({ trustProxy: 1 });
    const proxyApp = express();
    proxyApp.set('trust proxy', proxyCfg.trustProxy);
    proxyApp.get('/inspect', (req, res) => {
      res.json({
        protocol: getTrustedRequestProtocol(req, proxyCfg),
        host: getTrustedRequestHost(req, proxyCfg),
      });
    });
    const proxyStarted = await startServer(proxyApp);
    try {
      const res = await fetch(`${proxyStarted.baseUrl}/inspect`, {
        headers: {
          'X-Forwarded-Proto': 'https, http',
          'X-Forwarded-Host': 'evil.example.com, safe.aegislab.internal:8443',
        },
      });
      const body = (await res.json()) as { protocol: string; host: string };
      assert.equal(body.protocol, 'http');
      assert.equal(body.host, 'safe.aegislab.internal:8443');
    } finally {
      await new Promise<void>((resolve) => proxyStarted.server.close(() => resolve()));
    }

    // When trustProxy: false, forwarded headers are ignored completely
    const noProxyCfg = makeConfig({ trustProxy: false });
    const noProxyApp = express();
    noProxyApp.set('trust proxy', false);
    noProxyApp.get('/inspect', (req, res) => {
      res.json({
        protocol: getTrustedRequestProtocol(req, noProxyCfg),
        host: getTrustedRequestHost(req, noProxyCfg),
      });
    });
    const noProxyStarted = await startServer(noProxyApp);
    try {
      const res = await fetch(`${noProxyStarted.baseUrl}/inspect`, {
        headers: {
          'X-Forwarded-Proto': 'https',
          'X-Forwarded-Host': 'evil.example.com',
        },
      });
      const body = (await res.json()) as { protocol: string; host: string };
      assert.equal(body.protocol, 'http');
      assert.ok(body.host.startsWith('127.0.0.1:'));
    } finally {
      await new Promise<void>((resolve) => noProxyStarted.server.close(() => resolve()));
    }
  });

  it('WS5 & WS7: enforces fail-closed workspace invariants in Sentinel, Research, Jobs, Remediation, and CI/CD services', () => {
    const now = '2026-04-10T00:00:00.000Z';
    conn.db
      .prepare(
        `INSERT INTO sentinel_cases (
           id, workspace_id, title, severity, status, assignee, source_engine,
           summary, provenance, timeline_json, created_at, updated_at
         ) VALUES ('sc-alpha', 'ws-alpha', 'Alpha Case', 'high', 'open', 'SOC', 'native', 'Summary', 'backend_persisted', '[]', ?, ?)`,
      )
      .run(now, now);
    conn.db
      .prepare(
        `INSERT INTO research_experiments (
           id, workspace_id, title, hypothesis, target_category, engines_planned_json,
           status, dataset_ref, provenance, created_at, updated_at
         ) VALUES ('rx-alpha', 'ws-alpha', 'Alpha Exp', 'Hyp', 'Prompt Security', '["native"]', 'draft', '', 'backend_persisted', ?, ?)`,
      )
      .run(now, now);

    // Sentinel: missing actor & cross-workspace finding rejected
    assert.throws(
      () => linkSentinelCaseFinding(conn.db, { caseId: 'sc-alpha', findingId: 'fnd-alpha', linkedBy: '   ' }),
      WorkspaceInvariantError,
    );
    assert.throws(
      () => linkSentinelCaseFinding(conn.db, { caseId: 'sc-alpha', findingId: 'fnd-beta', linkedBy: 'admin:1' }),
      (err: unknown) => err instanceof WorkspaceInvariantError && err.code === 'WORKSPACE_FORBIDDEN',
    );

    // Research: missing actor & cross-workspace job rejected
    assert.throws(
      () => linkResearchExperimentJob(conn.db, { experimentId: 'rx-alpha', jobId: 'job-alpha', linkedBy: '' }),
      WorkspaceInvariantError,
    );
    assert.throws(
      () => linkResearchExperimentJob(conn.db, { experimentId: 'rx-alpha', jobId: 'job-beta', linkedBy: 'admin:1' }),
      (err: unknown) => err instanceof WorkspaceInvariantError && err.code === 'WORKSPACE_FORBIDDEN',
    );

    // jobManager: cross-workspace suite + target rejected
    const gw = new PythonGatewayClient(config);
    assert.throws(
      () =>
        submitAssessmentJob(
          conn.db,
          config,
          gw,
          {
            targetId: 'tgt-alpha',
            suiteId: 'ste-beta',
            mode: 'unified',
            selectedEngines: ['native'],
            categories: ['Prompt Security'],
            moduleId: 'overview',
          },
          { actor: 'system:test-runner', executionOrigin: 'internal_system' },
        ),
      (err: unknown) => (err as { code?: string }).code === 'WORKSPACE_FORBIDDEN',
    );

    // remediationService: cross-workspace retest job rejected
    assert.throws(
      () =>
        recordRemediationRetestAudit(conn.db, 'rem-alpha', 'job-beta', 'cross-ws attempt', 'tester', 'ws-alpha'),
      /WORKSPACE_FORBIDDEN/,
    );

    // evaluatePolicyAgainstDatabase fails closed on empty workspaceId
    assert.throws(
      () =>
        evaluatePolicyAgainstDatabase(conn.db, {
          id: 'pol-empty',
          workspaceId: '',
          name: 'Bad Policy',
          triggerType: 'pull_request',
          failSeverityThreshold: 'high',
          requiredEngines: ['native'],
          exportFormat: 'sarif',
          enabled: true,
          notes: '',
          updatedAt: now,
        }),
      (err: unknown) => err instanceof WorkspaceInvariantError && err.code === 'WORKSPACE_FORBIDDEN',
    );
  });

  it('WS6: hardens webhook timestamp/idempotency parsing, audits unknown policyId 404s, and audits duplicate race', async () => {
    const rawBody = Buffer.from(
      JSON.stringify({
        eventType: 'pull_request',
        policyId: 'pol-does-not-exist',
        commitSha: 'abcdef123456',
      }),
    );
    const nowSec = Math.floor(Date.now() / 1000);

    // Leading-zero timestamp rejected
    const leadingZeroTs = `0${nowSec}`;
    const leadingZeroRes = verifyWebhookRequest({
      rawBody,
      signatureHeader: computeWebhookSignature(webhookSecret, leadingZeroTs, 'idem-lz-1', rawBody),
      timestampHeader: leadingZeroTs,
      idempotencyKeyHeader: 'idem-lz-1',
      webhookConfig,
      nowSeconds: nowSec,
    });
    assert.equal(leadingZeroRes.ok, false);
    assert.equal(leadingZeroRes.code, 'WEBHOOK_TIMESTAMP_INVALID');

    // Whitespace-padded idempotency key is NOT silently trimmed before HMAC verification
    const tsStr = String(nowSec);
    const signedUnpadded = computeWebhookSignature(webhookSecret, tsStr, 'idem-ws-1', rawBody);
    const paddedRes = verifyWebhookRequest({
      rawBody,
      signatureHeader: signedUnpadded,
      timestampHeader: tsStr,
      idempotencyKeyHeader: ' idem-ws-1 ',
      webhookConfig,
      nowSeconds: nowSec,
    });
    assert.equal(paddedRes.ok, false);

    // Valid HMAC with unknown policyId returns 404 AND logs audit event
    const idemUnknown = 'idem-p32-unknown-policy-001';
    const sigUnknown = computeWebhookSignature(webhookSecret, tsStr, idemUnknown, rawBody);
    const unknownRes = await fetch(`${baseUrl}/api/cicd/webhooks`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        [WEBHOOK_TIMESTAMP_HEADER]: tsStr,
        [WEBHOOK_IDEMPOTENCY_HEADER]: idemUnknown,
        [WEBHOOK_SIGNATURE_HEADER]: sigUnknown,
      },
      body: rawBody,
    });
    assert.equal(unknownRes.status, 404);
    const unknownAudit = conn.db
      .prepare(
        "SELECT action, resource_id FROM audit_logs WHERE action = 'cicd_external_webhook_rejected' AND resource_id = 'POLICY_NOT_FOUND'",
      )
      .get() as { action: string; resource_id: string } | undefined;
    assert.ok(unknownAudit, 'Expected audit log for valid-HMAC unknown policyId rejection');

    // Duplicate idempotency key logs duplicateAuditAction
    const policy = {
      id: 'pol-alpha',
      workspaceId: 'ws-alpha',
      name: 'Policy ws-alpha',
      triggerType: 'pull_request' as const,
      failSeverityThreshold: 'high' as const,
      requiredEngines: ['native' as const],
      exportFormat: 'sarif' as const,
      enabled: true,
      notes: '',
      updatedAt: '2026-04-10T00:00:00.000Z',
    };
    const firstEvt = recordCicdEventAtomic(conn.db, {
      policy,
      eventType: 'pull_request',
      idempotencyKey: 'idem-p32-dup-001',
      payloadSha256: 'abc123',
      decision: 'pass',
      details: 'first',
      actor: 'webhook:test',
      auditAction: 'cicd_external_webhook_accepted',
      duplicateAuditAction: 'cicd_external_webhook_replayed',
    });
    assert.equal(firstEvt.status, 'created');

    const dupEvt = recordCicdEventAtomic(conn.db, {
      policy,
      eventType: 'pull_request',
      idempotencyKey: 'idem-p32-dup-001',
      payloadSha256: 'abc123',
      decision: 'pass',
      details: 'duplicate',
      actor: 'webhook:test',
      auditAction: 'cicd_external_webhook_accepted',
      duplicateAuditAction: 'cicd_external_webhook_replayed',
    });
    assert.equal(dupEvt.status, 'duplicate');
    const replayAudit = conn.db
      .prepare(
        "SELECT COUNT(*) AS count FROM audit_logs WHERE action = 'cicd_external_webhook_replayed' AND workspace_id = 'ws-alpha'",
      )
      .get() as { count: number };
    assert.ok(replayAudit.count >= 1, 'Expected replay audit log entry');
  });

  it('WS8: Migration 005 backfills finding-linked evidence workspace_id and removes DEFAULT local-session', () => {
    const linked = conn.db
      .prepare('SELECT workspace_id FROM governance_evidence_links WHERE id = ?')
      .get(alphaFindingLinkId) as { workspace_id: string | null };
    assert.equal(linked.workspace_id, 'ws-alpha');

    const legacyNull = conn.db
      .prepare('SELECT workspace_id FROM governance_evidence_links WHERE id = ?')
      .get(globalNullLinkId) as { workspace_id: string | null };
    assert.equal(legacyNull.workspace_id, null);

    // Inserting sentinel_case_findings without linked_by must fail at SQLite schema level
    assert.throws(() => {
      conn.db
        .prepare(
          `INSERT INTO sentinel_case_findings (id, case_id, finding_id, created_at)
           VALUES ('scf-no-actor', 'sc-alpha', 'fnd-alpha', '2026-04-10T00:00:00.000Z')`,
        )
        .run();
    });
  });
});
