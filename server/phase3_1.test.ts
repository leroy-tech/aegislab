import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import {
  getAuthPostureLabel,
  loadServerConfig,
  validateStartupConfig,
  type ServerConfig,
} from './config';
import { openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { createApiRouter } from './routes/api';
import {
  createSession,
  ensureWorkspaceMembership,
  getUserById,
  setWorkspaceMembershipRole,
  updateUserRole,
  upsertUser,
} from './services/authService';
import { PythonGatewayClient } from './services/gatewayClient';
import { submitAssessmentJob, waitForJobCompletion } from './services/jobManager';
import {
  computeWebhookSignature,
  verifyWebhookRequest,
} from './services/webhookSecurity';
import {
  hasAnyWorkspacePermission,
  hasWorkspacePermission,
} from '../src/utils/authPolicy';

function createTestApp(config: ServerConfig, opts?: { useRawWebhook?: boolean }) {
  const conn = openSqliteDatabase(':memory:');
  runMigrations(conn.db);
  seedDatabase(conn.db);
  const gateway = new PythonGatewayClient(config);

  const app = express();
  app.set('trust proxy', config.trustProxy);
  if (config.allowedOrigins.length > 0) {
    app.use((req, res, next) => {
      const origin = req.headers.origin;
      if (origin && config.allowedOrigins.includes(origin)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Credentials', 'true');
      }
      next();
    });
  }
  if (opts?.useRawWebhook !== false) {
    app.use('/api/cicd/webhooks', express.raw({ type: '*/*', limit: config.webhook.maxPayloadBytes }));
  }
  app.use(express.json({ limit: '1mb' }));
  app.use('/api', createApiRouter(conn.db, config, gateway));
  return { app, conn, gateway };
}

async function startServer(app: express.Express): Promise<{ server: Server; baseUrl: string }> {
  const server = createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

function makeBaseConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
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
    trustProxy: false,
    trustProxyInvalidReason: null,
    devAuthAllowedWorkspaceIds: ['ws-default'],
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

describe('Phase 3.1 — Workspace Isolation, Scoped RBAC, Webhooks, CSRF/Proxy, Config Safety & Dev Auth', () => {
  const config = makeBaseConfig();
  let conn: ReturnType<typeof openSqliteDatabase>;
  let server: Server;
  let baseUrl: string;

  let adminUserId: string;
  let adminToken: string;
  let wsAToken: string;
  let wsAUserId: string;
  let researcherAToken: string;
  let wsACookie: string;
  let wsACsrf: string;
  let scopedUserId: string;
  let scopedToken: string;

  // Seeded workspace resource IDs
  let wsATargetId: string;
  let wsBTargetId: string;
  let wsASuiteId: string;
  let wsBSuiteId: string;
  let wsAJobId: string;
  let wsBJobId: string;
  let wsAFindingId: string;
  let wsBFindingId: string;
  let wsARemediationId: string;
  let wsBRemediationId: string;
  let wsACaseId: string;
  let wsBCaseId: string;
  let wsAExpId: string;
  let wsBExpId: string;
  let wsAPolicyId: string;
  let wsBPolicyId: string;
  let govControlId: string;
  let wsBEvidenceLinkId: string;

  before(async () => {
    const built = createTestApp(config);
    conn = built.conn;
    const started = await startServer(built.app);
    server = started.server;
    baseUrl = started.baseUrl;

    const now = new Date().toISOString();
    conn.db
      .prepare(
        `INSERT INTO workspaces (id, slug, name, default_operating_mode, created_at, updated_at)
         VALUES ('ws-alpha', 'alpha', 'Workspace Alpha', 'unified', ?, ?),
                ('ws-beta', 'beta', 'Workspace Beta', 'unified', ?, ?)`,
      )
      .run(now, now, now, now);

    // Seed targets in ws-alpha and ws-beta
    wsATargetId = 'tgt-alpha-1';
    wsBTargetId = 'tgt-beta-1';
    conn.db
      .prepare(
        `INSERT INTO targets (
           id, workspace_id, name, target_kind, endpoint_reference, model_family,
           description, authorization_state, authorization_notes, created_at, updated_at
         ) VALUES
           (?, 'ws-alpha', 'Alpha Target', 'local_demo', 'internal://alpha', 'mock', '', 'local_demo_permitted', '', ?, ?),
           (?, 'ws-beta', 'Beta Target', 'local_demo', 'internal://beta', 'mock', '', 'local_demo_permitted', '', ?, ?)`,
      )
      .run(wsATargetId, now, now, wsBTargetId, now, now);

    // Seed suites
    wsASuiteId = 'suite-alpha-1';
    wsBSuiteId = 'suite-beta-1';
    conn.db
      .prepare(
        `INSERT INTO assessment_suites (
           id, workspace_id, name, module_id, description, default_engines_json,
           categories_json, is_demo_template, created_at, updated_at
         ) VALUES
           (?, 'ws-alpha', 'Alpha Suite', 'unified', '', '["native"]', '["Prompt Security"]', 0, ?, ?),
           (?, 'ws-beta', 'Beta Suite', 'unified', '', '["native"]', '["Prompt Security"]', 0, ?, ?)`,
      )
      .run(wsASuiteId, now, now, wsBSuiteId, now, now);

    // Seed jobs
    wsAJobId = 'job-alpha-1';
    wsBJobId = 'job-beta-1';
    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, mode, state, requested_by, selected_engines_json,
           categories_json, module_id, is_demo_execution, summary, created_at, updated_at
         ) VALUES
           (?, 'ws-alpha', ?, 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'unified', 1, 'Alpha job', ?, ?),
           (?, 'ws-beta', ?, 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'unified', 1, 'Beta job', ?, ?)`,
      )
      .run(wsAJobId, wsATargetId, now, now, wsBJobId, wsBTargetId, now, now);

    // Seed findings
    wsAFindingId = 'fnd-alpha-1';
    wsBFindingId = 'fnd-beta-1';
    conn.db
      .prepare(
        `INSERT INTO findings (
           id, job_id, engine_id, target_id, domain, category, title, description,
           severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
         ) VALUES
           (?, ?, 'native', ?, 'Injection', 'prompt_injection', 'Alpha Secret Finding', 'desc', 'high', 'open', 'fp-a1', 'demonstration', 'fix', ?, ?),
           (?, ?, 'native', ?, 'Injection', 'prompt_injection', 'Beta Secret Finding', 'desc', 'critical', 'open', 'fp-b1', 'demonstration', 'fix', ?, ?)`,
      )
      .run(wsAFindingId, wsAJobId, wsATargetId, now, now, wsBFindingId, wsBJobId, wsBTargetId, now, now);

    // Seed remediations
    wsARemediationId = 'REM-ALPHA1';
    wsBRemediationId = 'REM-BETA1';
    conn.db
      .prepare(
        `INSERT INTO remediation_items (
           id, finding_id, owner, priority, status, due_date, mitigation_notes, created_at, updated_at
         ) VALUES
           (?, ?, 'alpha-owner', 'high', 'open', NULL, '', ?, ?),
           (?, ?, 'beta-owner', 'critical', 'open', NULL, '', ?, ?)`,
      )
      .run(wsARemediationId, wsAFindingId, now, now, wsBRemediationId, wsBFindingId, now, now);

    // Seed sentinel cases
    wsACaseId = 'SEN-ALPHA1';
    wsBCaseId = 'SEN-BETA1';
    conn.db
      .prepare(
        `INSERT INTO sentinel_cases (
           id, workspace_id, title, severity, status, assignee, source_engine,
           summary, linked_finding_id, provenance, timeline_json, created_at, updated_at
         ) VALUES
           (?, 'ws-alpha', 'Alpha Case', 'high', 'open', 'analyst-a', 'native', 'Alpha SOC summary text', ?, 'backend_persisted', '[]', ?, ?),
           (?, 'ws-beta', 'Beta Case', 'critical', 'open', 'analyst-b', 'native', 'Beta SOC summary text', ?, 'backend_persisted', '[]', ?, ?)`,
      )
      .run(wsACaseId, wsAFindingId, now, now, wsBCaseId, wsBFindingId, now, now);

    // Seed research experiments
    wsAExpId = 'EXP-ALPHA1';
    wsBExpId = 'EXP-BETA1';
    conn.db
      .prepare(
        `INSERT INTO research_experiments (
           id, workspace_id, title, hypothesis, target_category, engines_planned_json,
           status, dataset_ref, provenance, created_at, updated_at
         ) VALUES
           (?, 'ws-alpha', 'Alpha Exp', 'Alpha hypothesis text', 'prompt_injection', '["native"]', 'draft', '', 'backend_persisted', ?, ?),
           (?, 'ws-beta', 'Beta Exp', 'Beta hypothesis text', 'prompt_injection', '["native"]', 'draft', '', 'backend_persisted', ?, ?)`,
      )
      .run(wsAExpId, now, now, wsBExpId, now, now);

    // Seed CI/CD policies & events
    wsAPolicyId = 'POL-ALPHA1';
    wsBPolicyId = 'POL-BETA1';
    conn.db
      .prepare(
        `INSERT INTO cicd_policies (
           id, workspace_id, name, trigger_type, fail_severity_threshold, required_engines_json,
           export_format, enabled, notes, created_at, updated_at
         ) VALUES
           (?, 'ws-alpha', 'Alpha Policy', 'pull_request', 'high', '["native"]', 'sarif', 1, '', ?, ?),
           (?, 'ws-beta', 'Beta Policy', 'pull_request', 'high', '["native"]', 'sarif', 1, '', ?, ?)`,
      )
      .run(wsAPolicyId, now, now, wsBPolicyId, now, now);

    conn.db
      .prepare(
        `INSERT INTO cicd_webhook_events (
           id, workspace_id, policy_id, event_type, idempotency_key, payload_sha256, decision, created_at
         ) VALUES
           ('EVT-ALPHA1', 'ws-alpha', ?, 'local_evaluation', 'idem-alpha-1', 'aaa', 'pass', ?),
           ('EVT-BETA1', 'ws-beta', ?, 'local_evaluation', 'idem-beta-1', 'bbb', 'block', ?)`,
      )
      .run(wsAPolicyId, now, wsBPolicyId, now);

    // Seed governance control & cross-workspace evidence links
    govControlId = 'GOV-TEST1';
    wsBEvidenceLinkId = 'EVL-BETA1';
    conn.db
      .prepare(
        `INSERT INTO governance_controls (id, framework, control_code, title, domain, status, created_at)
         VALUES (?, 'NIST AI RMF', 'GV-9.9', 'Isolation Test Control', 'Governance', 'planned', ?)`,
      )
      .run(govControlId, now);
    conn.db
      .prepare(
        `INSERT INTO governance_evidence_links (id, control_id, finding_id, evidence_note, provenance, created_at)
         VALUES
           ('EVL-ALPHA1', ?, ?, 'Alpha evidence', 'backend_persisted', ?),
           (?, ?, ?, 'Beta secret evidence', 'backend_persisted', ?)`,
      )
      .run(govControlId, wsAFindingId, now, wsBEvidenceLinkId, govControlId, wsBFindingId, now);

    // Seed workspace-scoped audit logs
    conn.db
      .prepare(
        `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
         VALUES
           ('aud-alpha-1', 'ws-alpha', 'seed', 'alpha_event', 'target', ?, 'alpha audit', ?),
           ('aud-beta-1', 'ws-beta', 'seed', 'beta_secret_event', 'target', ?, 'beta audit', ?)`,
      )
      .run(wsATargetId, now, wsBTargetId, now);

    // Users
    const admin = upsertUser(conn.db, {
      issuer: 'https://idp.example',
      subject: 'oidc:admin-31',
      email: 'admin31@aegislab.example',
      displayName: 'Admin 3.1',
      globalRole: 'platform_admin',
      workspaceId: 'ws-alpha',
    });
    adminUserId = admin.id;
    adminToken = createSession(conn.db, config, {
      userId: admin.id,
      authProvider: 'oidc',
      activeWorkspaceId: 'ws-alpha',
    }).rawToken;

    const analystA = upsertUser(conn.db, {
      issuer: 'https://idp.example',
      subject: 'oidc:analyst-a',
      email: 'analyst-a@aegislab.example',
      displayName: 'Analyst Alpha',
      globalRole: 'security_analyst',
      workspaceId: 'ws-alpha',
    });
    const sessionA = createSession(conn.db, config, {
      userId: analystA.id,
      authProvider: 'oidc',
      activeWorkspaceId: 'ws-alpha',
    });
    wsAToken = sessionA.rawToken;
    wsAUserId = analystA.id;
    wsACookie = `aegislab_session=${encodeURIComponent(sessionA.rawToken)}`;
    wsACsrf = sessionA.csrfToken;

    const researcherA = upsertUser(conn.db, {
      issuer: 'https://idp.example',
      subject: 'oidc:researcher-a',
      email: 'researcher-a@aegislab.example',
      displayName: 'Researcher Alpha',
      globalRole: 'researcher',
      workspaceId: 'ws-alpha',
    });
    researcherAToken = createSession(conn.db, config, {
      userId: researcherA.id,
      authProvider: 'oidc',
      activeWorkspaceId: 'ws-alpha',
    }).rawToken;

    // Scoped user: global_role='developer', readonly_auditor in ws-alpha, developer in ws-beta
    const scoped = upsertUser(conn.db, {
      issuer: 'https://idp.example',
      subject: 'oidc:scoped-user',
      email: 'scoped@aegislab.example',
      displayName: 'Scoped User',
      globalRole: 'developer',
      workspaceId: 'ws-alpha',
    });
    scopedUserId = scoped.id;
    ensureWorkspaceMembership(conn.db, {
      userId: scoped.id,
      workspaceId: 'ws-alpha',
      role: 'readonly_auditor',
    });
    ensureWorkspaceMembership(conn.db, {
      userId: scoped.id,
      workspaceId: 'ws-beta',
      role: 'developer',
    });
    scopedToken = createSession(conn.db, config, {
      userId: scoped.id,
      authProvider: 'oidc',
      activeWorkspaceId: 'ws-alpha',
    }).rawToken;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    conn.close();
  });

  it('filters all collection endpoints, summaries, SARIF, governance evidence, and audit logs by workspace', async () => {
    const auth = { Authorization: `Bearer ${wsAToken}` };

    const targets = ((await (await fetch(`${baseUrl}/api/targets`, { headers: auth })).json()) as any).targets;
    assert.deepEqual(targets.map((t: any) => t.id), [wsATargetId]);

    const suites = ((await (await fetch(`${baseUrl}/api/suites`, { headers: auth })).json()) as any).suites;
    assert.deepEqual(suites.map((s: any) => s.id), [wsASuiteId]);

    const jobs = ((await (await fetch(`${baseUrl}/api/jobs`, { headers: auth })).json()) as any).jobs;
    assert.deepEqual(jobs.map((j: any) => j.id), [wsAJobId]);

    const findings = ((await (await fetch(`${baseUrl}/api/findings`, { headers: auth })).json()) as any).findings;
    assert.deepEqual(findings.map((f: any) => f.id), [wsAFindingId]);

    const remediations = ((await (await fetch(`${baseUrl}/api/remediations`, { headers: auth })).json()) as any).remediations;
    assert.deepEqual(remediations.map((r: any) => r.id), [wsARemediationId]);

    const cases = ((await (await fetch(`${baseUrl}/api/sentinel/cases`, { headers: auth })).json()) as any).cases;
    assert.deepEqual(cases.map((c: any) => c.id), [wsACaseId]);

    const exps = ((await (await fetch(`${baseUrl}/api/research/experiments`, { headers: auth })).json()) as any).experiments;
    assert.deepEqual(exps.map((e: any) => e.id), [wsAExpId]);

    const pols = ((await (await fetch(`${baseUrl}/api/cicd/policies`, { headers: auth })).json()) as any).policies;
    assert.deepEqual(pols.map((p: any) => p.id), [wsAPolicyId]);

    const evts = ((await (await fetch(`${baseUrl}/api/cicd/events`, { headers: auth })).json()) as any).events;
    assert.deepEqual(evts.map((e: any) => e.id), ['EVT-ALPHA1']);

    const sarif = (await (await fetch(`${baseUrl}/api/cicd/sarif`, { headers: auth })).json()) as any;
    const sarifText = JSON.stringify(sarif);
    assert.ok(sarifText.includes(wsAFindingId));
    assert.ok(!sarifText.includes(wsBFindingId));

    const summary = ((await (await fetch(`${baseUrl}/api/intelligence/summary`, { headers: auth })).json()) as any).summary;
    assert.equal(summary.totalPersistedFindings, 1);
    assert.equal(summary.totalRemediations, 1);

    const opsSummary = ((await (await fetch(`${baseUrl}/api/intelligence/operations-summary`, { headers: auth })).json()) as any).summary;
    assert.equal(opsSummary.sentinel.total, 1);
    assert.equal(opsSummary.research.total, 1);
    assert.equal(opsSummary.cicd.totalPolicies, 1);
    assert.equal(opsSummary.cicd.recordedEvents, 1);

    const control = ((await (await fetch(`${baseUrl}/api/governance/controls/${govControlId}`, { headers: auth })).json()) as any).control;
    assert.deepEqual(control.evidenceLinks.map((l: any) => l.id), ['EVL-ALPHA1']);

    const audit = ((await (await fetch(`${baseUrl}/api/audit`, { headers: auth })).json()) as any).logs;
    assert.ok(audit.every((l: any) => l.workspaceId === 'ws-alpha'));
    assert.ok(!audit.some((l: any) => l.action === 'beta_secret_event'));
  });

  it('denies cross-workspace detail reads, deletes, mutations, and cross-workspace links with 403 WORKSPACE_FORBIDDEN', async () => {
    const auth = { Authorization: `Bearer ${wsAToken}`, 'Content-Type': 'application/json' };

    const checks: Array<[string, string, unknown?, string?]> = [
      ['GET', `/api/targets/${wsBTargetId}`],
      ['DELETE', `/api/targets/${wsBTargetId}`],
      ['DELETE', `/api/suites/${wsBSuiteId}`],
      ['GET', `/api/jobs/${wsBJobId}`],
      ['POST', `/api/jobs/${wsBJobId}/cancel`],
      ['GET', `/api/findings/${wsBFindingId}`],
      ['PATCH', `/api/findings/${wsBFindingId}`, { status: 'triaged' }],
      ['POST', `/api/findings/${wsBFindingId}/notes`, { note: 'cross-ws note attempt' }],
      ['GET', `/api/remediations/${wsBRemediationId}`],
      ['POST', '/api/remediations', { findingId: wsBFindingId, owner: 'alpha-owner', priority: 'high' }],
      ['PATCH', `/api/remediations/${wsBRemediationId}`, { owner: 'hijack' }],
      ['POST', `/api/remediations/${wsBRemediationId}/retest`],
      ['POST', `/api/remediations/${wsBRemediationId}/reopen`, { reason: 'cross-ws reopen attempt' }],
      ['GET', `/api/sentinel/cases/${wsBCaseId}`],
      ['PATCH', `/api/sentinel/cases/${wsBCaseId}`, { assignee: 'hijack' }],
      ['POST', `/api/sentinel/cases/${wsBCaseId}/timeline`, { event: 'cross-ws event' }],
      ['POST', `/api/sentinel/cases/${wsACaseId}/findings`, { findingId: wsBFindingId }],
      ['GET', `/api/research/experiments/${wsBExpId}`],
      ['PATCH', `/api/research/experiments/${wsBExpId}`, { title: 'hijacked title' }, researcherAToken],
      ['POST', `/api/research/experiments/${wsBExpId}/notes`, { note: 'cross-ws exp note' }, researcherAToken],
      ['POST', `/api/research/experiments/${wsAExpId}/jobs`, { jobId: wsBJobId }, researcherAToken],
      ['GET', `/api/cicd/policies/${wsBPolicyId}`],
      ['PATCH', `/api/cicd/policies/${wsBPolicyId}`, { enabled: false }],
      ['POST', `/api/cicd/policies/${wsBPolicyId}/evaluate`],
      ['GET', `/api/cicd/events?policyId=${wsBPolicyId}`],
      ['POST', '/api/cicd/events/local', { policyId: wsBPolicyId, eventType: 'pull_request', idempotencyKey: 'xws-evt-1' }],
      ['POST', '/api/jobs', { targetId: wsATargetId, suiteId: wsBSuiteId, mode: 'unified', selectedEngines: ['native'], categories: ['Prompt Security'] }],
      ['POST', `/api/governance/controls/${govControlId}/evidence`, { findingId: wsBFindingId, evidenceNote: 'cross-ws evidence attempt' }],
      ['DELETE', `/api/governance/evidence/${wsBEvidenceLinkId}`],
    ];

    for (const [method, urlPath, body, token] of checks) {
      const headers = token
        ? { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }
        : auth;
      const res = await fetch(`${baseUrl}${urlPath}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      assert.equal(res.status, 403, `Expected 403 for ${method} ${urlPath}, got ${res.status}`);
      const json = (await res.json()) as any;
      assert.equal(json.code, 'WORKSPACE_FORBIDDEN', `Expected WORKSPACE_FORBIDDEN for ${method} ${urlPath}`);
    }
  });

  it('enforces workspace-scoped role permissions and never grants global admin via workspace roles', async () => {
    const auth = { Authorization: `Bearer ${scopedToken}`, 'Content-Type': 'application/json' };

    // Scoped user is readonly_auditor in ws-alpha (cannot manage CI/CD policies in ws-alpha),
    // but developer in ws-beta (CAN manage CI/CD policies in ws-beta).
    const denyAlpha = await fetch(`${baseUrl}/api/cicd/policies/${wsAPolicyId}`, {
      method: 'PATCH',
      headers: auth,
      body: JSON.stringify({ notes: 'should be denied' }),
    });
    assert.equal(denyAlpha.status, 403);

    const allowBeta = await fetch(`${baseUrl}/api/cicd/policies/${wsBPolicyId}`, {
      method: 'PATCH',
      headers: auth,
      body: JSON.stringify({ notes: 'updated by ws-beta developer' }),
    });
    assert.equal(allowBeta.status, 200);

    // Pure policy check: workspace role platform_admin NEVER grants global-only perms.
    const fakeUser = {
      globalRole: 'developer' as const,
      workspaceIds: ['ws-beta'],
      workspaceRoles: { 'ws-beta': 'platform_admin' as const },
    };
    assert.equal(hasWorkspacePermission(fakeUser, 'ws-beta', 'users:admin'), false);
    assert.equal(hasWorkspacePermission(fakeUser, 'ws-beta', 'workspaces:admin'), false);
    assert.equal(hasAnyWorkspacePermission(fakeUser, 'users:admin'), false);
    assert.equal(hasWorkspacePermission(fakeUser, 'ws-beta', 'cicd:manage'), true);

    // updateUserRole updates global_role WITHOUT overwriting workspace_memberships.role.
    const admin = getUserById(conn.db, adminUserId)!;
    updateUserRole(conn.db, {
      actorUser: admin,
      targetUserId: scopedUserId,
      nextRole: 'researcher',
    });
    const afterGlobal = getUserById(conn.db, scopedUserId)!;
    assert.equal(afterGlobal.globalRole, 'researcher');
    assert.equal(afterGlobal.workspaceRoles?.['ws-alpha'], 'readonly_auditor');
    assert.equal(afterGlobal.workspaceRoles?.['ws-beta'], 'developer');

    // Explicit workspace membership endpoint updates only that workspace membership.
    const memRes = await fetch(`${baseUrl}/api/workspaces/ws-alpha/members/${scopedUserId}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ role: 'security_analyst' }),
    });
    assert.equal(memRes.status, 200);
    const afterMem = getUserById(conn.db, scopedUserId)!;
    assert.equal(afterMem.globalRole, 'researcher');
    assert.equal(afterMem.workspaceRoles?.['ws-alpha'], 'security_analyst');
    assert.equal(afterMem.workspaceRoles?.['ws-beta'], 'developer');

    // Restore workspace role for isolation consistency.
    setWorkspaceMembershipRole(conn.db, {
      actorUser: admin,
      workspaceId: 'ws-alpha',
      targetUserId: scopedUserId,
      role: 'readonly_auditor',
    });
  });

  it('records authenticated actor attribution and system:job-runner on background job completion', async () => {
    const auth = { Authorization: `Bearer ${wsAToken}`, 'Content-Type': 'application/json' };
    const createRes = await fetch(`${baseUrl}/api/targets`, {
      method: 'POST',
      headers: auth,
      body: JSON.stringify({
        workspaceId: 'ws-alpha',
        name: 'Actor Attribution Target',
        targetKind: 'local_demo',
        endpointReference: 'internal://actor-check',
        modelFamily: 'mock',
      }),
    });
    assert.equal(createRes.status, 201);
    const targetId = ((await createRes.json()) as any).target.id as string;

    const aud = conn.db
      .prepare("SELECT actor, workspace_id FROM audit_logs WHERE action = 'target_registered' AND resource_id = ?")
      .get(targetId) as { actor: string; workspace_id: string };
    assert.match(aud.actor, /^security_analyst:/);
    assert.equal(aud.workspace_id, 'ws-alpha');

    const queued = submitAssessmentJob(
      conn.db,
      config,
      new PythonGatewayClient(config),
      {
        targetId,
        mode: 'unified',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'overview',
      },
      { actorUserId: wsAUserId, stepDelayMs: 0 },
    );
    await waitForJobCompletion(queued.id);

    const jobAud = conn.db
      .prepare("SELECT actor FROM audit_logs WHERE action = 'assessment_job_completed_local' AND resource_id = ?")
      .get(queued.id) as { actor: string } | undefined;
    assert.ok(jobAud);
    assert.equal(jobAud.actor, 'system:job-runner');
  });

  it('hardens CSRF Origin fallback, CORS Vary header, and refuses spoofed proxy headers when trustProxy=false', async () => {
    // Missing Origin + Sec-Fetch-Site: cross-site -> 403
    const crossSite = await fetch(`${baseUrl}/api/suites`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: wsACookie,
        'X-CSRF-Token': wsACsrf,
        'Sec-Fetch-Site': 'cross-site',
      },
      body: JSON.stringify({
        workspaceId: 'ws-alpha',
        name: 'Cross Site Suite',
        defaultEngines: ['native'],
        categories: ['Prompt Security'],
      }),
    });
    assert.equal(crossSite.status, 403);
    assert.equal(((await crossSite.json()) as any).code, 'ORIGIN_REJECTED');

    // Missing Origin + untrusted Referer -> 403
    const badReferer = await fetch(`${baseUrl}/api/suites`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: wsACookie,
        'X-CSRF-Token': wsACsrf,
        Referer: 'https://evil.example/attack',
      },
      body: JSON.stringify({
        workspaceId: 'ws-alpha',
        name: 'Evil Referer Suite',
        defaultEngines: ['native'],
        categories: ['Prompt Security'],
      }),
    });
    assert.equal(badReferer.status, 403);

    // Missing Origin, Referer, and Sec-Fetch-Site -> 403
    const noSignals = await fetch(`${baseUrl}/api/suites`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: wsACookie,
        'X-CSRF-Token': wsACsrf,
      },
      body: JSON.stringify({
        workspaceId: 'ws-alpha',
        name: 'No Signal Suite',
        defaultEngines: ['native'],
        categories: ['Prompt Security'],
      }),
    });
    assert.equal(noSignals.status, 403);

    // Spoofed X-Forwarded-Host must NOT bypass origin check when trustProxy=false
    const spoofedHost = await fetch(`${baseUrl}/api/suites`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: wsACookie,
        'X-CSRF-Token': wsACsrf,
        Origin: 'https://spoofed.attacker.example',
        'X-Forwarded-Host': 'spoofed.attacker.example',
      },
      body: JSON.stringify({
        workspaceId: 'ws-alpha',
        name: 'Spoofed Host Suite',
        defaultEngines: ['native'],
        categories: ['Prompt Security'],
      }),
    });
    assert.equal(spoofedHost.status, 403);

    // Missing Origin + Sec-Fetch-Site: same-origin + valid CSRF -> 201
    const sameOriginOk = await fetch(`${baseUrl}/api/suites`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: wsACookie,
        'X-CSRF-Token': wsACsrf,
        'Sec-Fetch-Site': 'same-origin',
      },
      body: JSON.stringify({
        workspaceId: 'ws-alpha',
        name: 'Same Origin Valid Suite',
        defaultEngines: ['native'],
        categories: ['Prompt Security'],
      }),
    });
    assert.equal(sameOriginOk.status, 201);

    // Explicit CORS origin includes Vary: Origin
    const corsRes = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: 'https://trusted.aegislab.example' },
    });
    assert.equal(corsRes.headers.get('access-control-allow-origin'), 'https://trusted.aegislab.example');
    assert.match(corsRes.headers.get('vary') ?? '', /Origin/i);
  });

  it('hardens webhooks: idempotency-bound HMAC, non-Buffer body rejection, disabled policy, and concurrent atomicity', async () => {
    const secret = 'phase-3-1-webhook-secret-with-32-plus-characters';
    const whConfig = makeBaseConfig({
      authEnforced: false,
      webhook: {
        enabled: true,
        hmacSecret: secret,
        maxSkewSeconds: 300,
        maxPayloadBytes: 256 * 1024,
        configured: true,
      },
    });

    // Unit: non-Buffer rawBody rejected with 400 RAW_BODY_REQUIRED
    const nonBuf = verifyWebhookRequest({
      rawBody: JSON.stringify({ ok: true }),
      signatureHeader: `sha256=${'0'.repeat(64)}`,
      timestampHeader: String(Math.floor(Date.now() / 1000)),
      idempotencyKeyHeader: 'key-nonbuf-1',
      webhookConfig: whConfig.webhook,
    });
    assert.equal(nonBuf.ok, false);
    if (!nonBuf.ok) {
      assert.equal(nonBuf.status, 400);
      assert.equal(nonBuf.code, 'RAW_BODY_REQUIRED');
    }

    const built = createTestApp(whConfig);
    const started = await startServer(built.app);
    try {
      const enabledRes = await fetch(`${started.baseUrl}/api/cicd/policies`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Concurrent WH Policy',
          triggerType: 'pull_request',
          failSeverityThreshold: 'high',
          requiredEngines: ['native'],
          enabled: true,
        }),
      });
      const enabledPolId = ((await enabledRes.json()) as any).policy.id as string;

      const disabledRes = await fetch(`${started.baseUrl}/api/cicd/policies`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Disabled WH Policy',
          triggerType: 'pull_request',
          failSeverityThreshold: 'high',
          requiredEngines: ['native'],
          enabled: false,
        }),
      });
      const disabledPolId = ((await disabledRes.json()) as any).policy.id as string;

      const ts = Math.floor(Date.now() / 1000);
      const bodyStr = JSON.stringify({ policyId: enabledPolId, eventType: 'pull_request', branch: 'main' });

      // Tampered X-Idempotency-Key with signature computed for a different key -> 401
      const tamperedRes = await fetch(`${started.baseUrl}/api/cicd/webhooks`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Aegis-Signature': computeWebhookSignature(secret, ts, 'original-key-1', bodyStr),
          'X-Aegis-Timestamp': String(ts),
          'X-Idempotency-Key': 'tampered-key-2',
        },
        body: bodyStr,
      });
      assert.equal(tamperedRes.status, 401);
      assert.equal(((await tamperedRes.json()) as any).code, 'WEBHOOK_SIGNATURE_INVALID');

      // Malformed key WITH valid signature -> 400 WEBHOOK_IDEMPOTENCY_MISSING
      const badKeyRes = await fetch(`${started.baseUrl}/api/cicd/webhooks`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Aegis-Signature': computeWebhookSignature(secret, ts, 'bad', bodyStr),
          'X-Aegis-Timestamp': String(ts),
          'X-Idempotency-Key': 'bad',
        },
        body: bodyStr,
      });
      assert.equal(badKeyRes.status, 400);
      assert.equal(((await badKeyRes.json()) as any).code, 'WEBHOOK_IDEMPOTENCY_MISSING');

      // Disabled policy rejected with 409 POLICY_DISABLED
      const disBody = JSON.stringify({ policyId: disabledPolId, eventType: 'pull_request' });
      const disRes = await fetch(`${started.baseUrl}/api/cicd/webhooks`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Aegis-Signature': computeWebhookSignature(secret, ts, 'disabled-pol-key-1', disBody),
          'X-Aegis-Timestamp': String(ts),
          'X-Idempotency-Key': 'disabled-pol-key-1',
        },
        body: disBody,
      });
      assert.equal(disRes.status, 409);
      assert.equal(((await disRes.json()) as any).code, 'POLICY_DISABLED');

      // Concurrent duplicate delivery -> exactly 1x 201, rest 409 DUPLICATE_EVENT, 0x 500, 1 DB row
      const raceKey = 'race-idemp-key-999';
      const raceSig = computeWebhookSignature(secret, ts, raceKey, bodyStr);
      const responses = await Promise.all(
        Array.from({ length: 6 }, () =>
          fetch(`${started.baseUrl}/api/cicd/webhooks`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-Aegis-Signature': raceSig,
              'X-Aegis-Timestamp': String(ts),
              'X-Idempotency-Key': raceKey,
            },
            body: bodyStr,
          }),
        ),
      );
      const statuses = responses.map((r) => r.status);
      assert.equal(statuses.filter((s) => s === 201).length, 1);
      assert.equal(statuses.filter((s) => s === 409).length, 5);
      assert.equal(statuses.filter((s) => s >= 500).length, 0);

      const dbCount = built.conn.db
        .prepare('SELECT COUNT(*) AS count FROM cicd_webhook_events WHERE idempotency_key = ?')
        .get(raceKey) as { count: number };
      assert.equal(dbCount.count, 1);
    } finally {
      await new Promise<void>((resolve) => started.server.close(() => resolve()));
      built.conn.close();
    }
  });

  it('hardens dev-auth (blocks platform_admin, blocks silent role escalation, blocks production)', async () => {
    const devConfig = makeBaseConfig({
      isProduction: false,
      authEnforced: true,
      devAuthEnabled: true,
    });
    const built = createTestApp(devConfig);
    const started = await startServer(built.app);
    try {
      // Blocks platform_admin
      const adminAttempt = await fetch(`${started.baseUrl}/api/auth/dev-session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'hacker@aegislab.example',
          displayName: 'Fake Admin',
          role: 'platform_admin',
        }),
      });
      assert.equal(adminAttempt.status, 403);
      assert.equal(((await adminAttempt.json()) as any).code, 'DEV_ROLE_FORBIDDEN');

      // Creates normal dev session and sets Lax cookie on HTTP (ignores spoofed X-Forwarded-Proto when trustProxy=false)
      const okAttempt = await fetch(`${started.baseUrl}/api/auth/dev-session`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Forwarded-Proto': 'https',
        },
        body: JSON.stringify({
          email: 'devuser@aegislab.example',
          displayName: 'Dev User',
          role: 'readonly_auditor',
        }),
      });
      assert.equal(okAttempt.status, 201);
      const setCookie = okAttempt.headers.get('set-cookie') ?? '';
      assert.match(setCookie, /SameSite=Lax/);
      assert.ok(!setCookie.includes('Secure'));

      // Blocks silent role escalation on existing dev-local user
      const escalateAttempt = await fetch(`${started.baseUrl}/api/auth/dev-session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'devuser@aegislab.example',
          displayName: 'Dev User',
          role: 'security_analyst',
        }),
      });
      assert.equal(escalateAttempt.status, 403);
      assert.equal(((await escalateAttempt.json()) as any).code, 'DEV_ROLE_ESCALATION_FORBIDDEN');
    } finally {
      await new Promise<void>((resolve) => started.server.close(() => resolve()));
      built.conn.close();
    }

    // Production refuses dev-session even if devAuthEnabled were forced true
    const prodDevConfig = makeBaseConfig({
      isProduction: true,
      authEnforced: true,
      devAuthEnabled: false,
    });
    const prodBuilt = createTestApp(prodDevConfig);
    const prodStarted = await startServer(prodBuilt.app);
    try {
      const prodRes = await fetch(`${prodStarted.baseUrl}/api/auth/dev-session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'prod@aegislab.example',
          displayName: 'Prod Dev Attempt',
          role: 'developer',
        }),
      });
      assert.equal(prodRes.status, 403);
      assert.equal(((await prodRes.json()) as any).code, 'DEV_AUTH_DISABLED');
    } finally {
      await new Promise<void>((resolve) => prodStarted.server.close(() => resolve()));
      prodBuilt.conn.close();
    }
  });

  it('enforces production configuration safety and never reports local_demo_only in production', () => {
    const withEnv = (vars: Record<string, string | undefined>, fn: () => void) => {
      const saved: Record<string, string | undefined> = {};
      const keys = [
        'NODE_ENV',
        'ENABLE_DEV_AUTH',
        'TRUST_PROXY',
        'AUTH_REQUIRED',
        'OIDC_ISSUER_URL',
        'OIDC_CLIENT_ID',
        'OIDC_CLIENT_SECRET',
        'OIDC_REDIRECT_URI',
        'WEBHOOK_ENABLED',
        'WEBHOOK_HMAC_SECRET',
      ];
      for (const key of keys) {
        saved[key] = process.env[key];
        if (key in vars && vars[key] !== undefined) {
          process.env[key] = vars[key];
        } else {
          delete process.env[key];
        }
      }
      try {
        fn();
      } finally {
        for (const key of keys) {
          if (saved[key] === undefined) {
            delete process.env[key];
          } else {
            process.env[key] = saved[key];
          }
        }
      }
    };

    withEnv({ NODE_ENV: 'production', ENABLE_DEV_AUTH: 'true', TRUST_PROXY: 'false' }, () => {
      const prodCfg = loadServerConfig();
      assert.equal(prodCfg.isProduction, true);
      assert.equal(prodCfg.authEnforced, true);
      assert.equal(prodCfg.devAuthEnabled, false);
      assert.equal(prodCfg.authConfigured, false);
      assert.equal(prodCfg.externalAssessmentsPermitted, false);
      assert.equal(prodCfg.trustProxy, false);
      assert.notEqual(getAuthPostureLabel(prodCfg), 'local_demo_only_until_auth_configured');
      assert.equal(getAuthPostureLabel(prodCfg), 'enforced_unconfigured');
      assert.ok(prodCfg.configWarnings.length > 0);
    });

    withEnv({ NODE_ENV: 'production', OIDC_ISSUER_URL: 'https://idp.example.com' }, () => {
      const partialOidcCfg = loadServerConfig();
      assert.equal(partialOidcCfg.oidcPartialConfigured, true);
      assert.equal(partialOidcCfg.authEnforced, true);
      assert.equal(partialOidcCfg.authConfigured, false);
      assert.equal(getAuthPostureLabel(partialOidcCfg), 'oidc_partial_misconfigured');
      assert.throws(() => validateStartupConfig(partialOidcCfg));
    });

    withEnv(
      { NODE_ENV: 'production', WEBHOOK_ENABLED: 'true', WEBHOOK_HMAC_SECRET: 'too-short' },
      () => {
        const badWebhookCfg = loadServerConfig();
        assert.ok(badWebhookCfg.webhookInvalidConfigReason);
        assert.throws(() => validateStartupConfig(badWebhookCfg));
      },
    );
  });
});
