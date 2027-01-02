import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import {
  loadServerConfig,
  parseDevAllowedWorkspaces,
  type ServerConfig,
} from './config';
import { openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import {
  getTrustedRequestHost,
  getTrustedRequestProtocol,
  isValidForwardedProto,
  isValidHostHeaderValue,
} from './middleware/authRbac';
import { createApiRouter } from './routes/api';
import {
  createDevLocalSession,
  createSession,
  ensureWorkspaceMembership,
  getAuthStatusSnapshot,
  upsertUser,
} from './services/authService';
import { PythonGatewayClient } from './services/gatewayClient';
import {
  JobExecutionError,
  cancelAssessmentJob,
  submitAssessmentJob,
} from './services/jobManager';
import {
  WorkspaceInvariantError,
  appendResearchExperimentNote,
  appendSentinelTimelineEntry,
  getSentinelCaseById,
  listSentinelCases,
  recordCicdEventAtomic,
  recordLocalCicdEvent,
} from './services/operationsService';
import {
  appendFindingInvestigationNote,
  getRemediationRetestHistory,
  recordRemediationRetestAudit,
} from './services/remediationService';
import {
  WEBHOOK_IDEMPOTENCY_HEADER,
  WEBHOOK_SIGNATURE_HEADER,
  WEBHOOK_TIMESTAMP_HEADER,
  computeWebhookSignature,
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

function seedFixture(db: ReturnType<typeof openSqliteDatabase>['db']) {
  const now = '2026-04-15T00:00:00.000Z';
  for (const [id, name, slug] of [
    ['ws-alpha', 'Alpha Workspace', 'alpha'],
    ['ws-beta', 'Beta Workspace', 'beta'],
  ] as const) {
    db.prepare(
      `INSERT OR IGNORE INTO workspaces (id, name, slug, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).run(id, name, slug, now, now);

    db.prepare(
      `INSERT INTO targets (
         id, workspace_id, name, target_kind, endpoint_reference, model_family,
         description, authorization_state, authorization_notes, created_at, updated_at
       ) VALUES (?, ?, ?, 'local_demo', 'http://127.0.0.1:0/demo', 'test-model', 'desc', 'local_demo_permitted', '', ?, ?)`,
    ).run(`tgt-${slug}`, id, `Target ${name}`, now, now);

    db.prepare(
      `INSERT INTO assessment_suites (
         id, workspace_id, name, module_id, description, default_engines_json,
         categories_json, is_demo_template, created_at, updated_at
       ) VALUES (?, ?, ?, 'unified-intelligence-core', 'desc', '["native"]', '["Prompt Security"]', 1, ?, ?)`,
    ).run(`ste-${slug}`, id, `Suite ${name}`, now, now);

    db.prepare(
      `INSERT INTO assessment_jobs (
         id, workspace_id, target_id, suite_id, mode, state, requested_by,
         selected_engines_json, categories_json, module_id, execution_mode, is_demo_execution,
         summary, created_at, updated_at
       ) VALUES (?, ?, ?, ?, 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'overview', 'synthetic_fixture', 1, 'done', ?, ?)`,
    ).run(`job-${slug}`, id, `tgt-${slug}`, `ste-${slug}`, now, now);

    db.prepare(
      `INSERT INTO findings (
         id, job_id, engine_id, target_id, domain, category, title, description,
         severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
       ) VALUES (?, ?, 'native', ?, 'Prompt Security', 'Prompt Security', ?, 'desc', 'high', 'open', ?, 'demonstration', 'fix', ?, ?)`,
    ).run(`fnd-${slug}`, `job-${slug}`, `tgt-${slug}`, `Finding ${name}`, `fp-${slug}`, now, now);

    db.prepare(
      `INSERT INTO remediation_items (
         id, finding_id, owner, priority, status, mitigation_notes, created_at, updated_at
       ) VALUES (?, ?, 'owner', 'high', 'awaiting_retest', '', ?, ?)`,
    ).run(`rem-${slug}`, `fnd-${slug}`, now, now);

    db.prepare(
      `INSERT OR IGNORE INTO cicd_policies (
         id, workspace_id, name, trigger_type, fail_severity_threshold, required_engines_json,
         export_format, enabled, notes, created_at, updated_at
       ) VALUES (?, ?, ?, 'pull_request', 'high', '["native"]', 'sarif', 1, '', ?, ?)`,
    ).run(`pol-${slug}`, id, `Policy ${name}`, now, now);

    db.prepare(
      `INSERT OR IGNORE INTO sentinel_cases (
         id, workspace_id, title, severity, status, assignee, source_engine,
         summary, linked_finding_id, provenance, timeline_json, created_at, updated_at
       ) VALUES (?, ?, ?, 'high', 'open', 'SOC', 'native', 'Summary', ?, 'backend_persisted', '[]', ?, ?)`,
    ).run(`sc-${slug}`, id, `Case ${name}`, `fnd-${slug}`, now, now);

    db.prepare(
      `INSERT OR IGNORE INTO research_experiments (
         id, workspace_id, title, hypothesis, target_category, engines_planned_json,
         status, dataset_ref, provenance, created_at, updated_at
       ) VALUES (?, ?, ?, 'Hyp', 'Prompt Security', '["native"]', 'draft', '', 'backend_persisted', ?, ?)`,
    ).run(`rx-${slug}`, id, `Exp ${name}`, now, now);
  }
}

describe('Phase 3.3 Targeted Security Hardening', () => {
  const webhookSecret = 'phase3-3-test-hmac-secret-minimum-32-chars!!';
  let conn: ReturnType<typeof openSqliteDatabase>;
  let config: ServerConfig;
  let server: Server;
  let baseUrl: string;
  let alphaToken: string;
  let betaToken: string;
  let dualRoleToken: string;

  before(async () => {
    conn = openSqliteDatabase(':memory:');
    runMigrations(conn.db);
    seedDatabase(conn.db);
    seedFixture(conn.db);

    config = makeConfig({
      webhook: {
        enabled: true,
        hmacSecret: webhookSecret,
        maxSkewSeconds: 300,
        maxPayloadBytes: 256 * 1024,
        configured: true,
      },
    });

    const alphaUser = upsertUser(conn.db, {
      subject: 'p33-alpha',
      issuer: 'https://idp.aegis.test',
      email: 'alpha@aegis.test',
      displayName: 'Alpha Analyst',
      globalRole: 'security_analyst',
      workspaceId: 'ws-alpha',
    });
    const betaUser = upsertUser(conn.db, {
      subject: 'p33-beta',
      issuer: 'https://idp.aegis.test',
      email: 'beta@aegis.test',
      displayName: 'Beta Analyst',
      globalRole: 'security_analyst',
      workspaceId: 'ws-beta',
    });
    const dualUser = upsertUser(conn.db, {
      subject: 'p33-dual',
      issuer: 'https://idp.aegis.test',
      email: 'dual@aegis.test',
      displayName: 'Dual User',
      globalRole: 'security_analyst',
      workspaceId: 'ws-alpha',
    });
    ensureWorkspaceMembership(conn.db, {
      userId: dualUser.id,
      workspaceId: 'ws-beta',
      role: 'readonly_auditor',
    });

    alphaToken = createSession(conn.db, config, {
      userId: alphaUser.id,
      activeWorkspaceId: 'ws-alpha',
      authProvider: 'oidc',
    }).rawToken;
    betaToken = createSession(conn.db, config, {
      userId: betaUser.id,
      activeWorkspaceId: 'ws-beta',
      authProvider: 'oidc',
    }).rawToken;
    dualRoleToken = createSession(conn.db, config, {
      userId: dualUser.id,
      activeWorkspaceId: 'ws-alpha',
      authProvider: 'oidc',
    }).rawToken;

    const app = buildApp(conn, config);
    const started = await startServer(app);
    server = started.server;
    baseUrl = started.baseUrl;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    conn.close();
  });

  it('LOW-1: prevents cross-workspace CI/CD duplicate event ID disclosure while preserving same-workspace duplicates and concurrency safety', async () => {
    const sharedKey = 'idem-p33-cross-ws-001';

    // Workspace A creates event
    const createRes = await fetch(`${baseUrl}/api/cicd/events/local`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${alphaToken}`,
      },
      body: JSON.stringify({
        policyId: 'pol-alpha',
        eventType: 'pull_request',
        idempotencyKey: sharedKey,
      }),
    });
    assert.equal(createRes.status, 201);
    const createdBody = (await createRes.json()) as { event: { id: string } };
    const alphaEventId = createdBody.event.id;
    assert.ok(alphaEventId.startsWith('EVT-'));

    // Workspace B submits same idempotency key via local event route -> independent 201 creation (no 409 oracle)
    const betaCreateRes = await fetch(`${baseUrl}/api/cicd/events/local`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${betaToken}`,
      },
      body: JSON.stringify({
        policyId: 'pol-beta',
        eventType: 'pull_request',
        idempotencyKey: sharedKey,
      }),
    });
    assert.equal(betaCreateRes.status, 201);
    const betaCreateText = await betaCreateRes.text();
    assert.ok(!betaCreateText.includes(alphaEventId), 'Workspace B response leaked Workspace A event ID');
    const betaCreateJson = JSON.parse(betaCreateText) as { event: { id: string } };
    const betaEventId = betaCreateJson.event.id;
    assert.notEqual(betaEventId, alphaEventId);

    // Repeating same key within Workspace B triggers same-workspace duplicate referencing ONLY betaEventId
    const betaDupRes = await fetch(`${baseUrl}/api/cicd/events/local`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${betaToken}`,
      },
      body: JSON.stringify({
        policyId: 'pol-beta',
        eventType: 'pull_request',
        idempotencyKey: sharedKey,
      }),
    });
    assert.equal(betaDupRes.status, 409);
    const betaDupText = await betaDupRes.text();
    assert.ok(!betaDupText.includes(alphaEventId), 'Workspace B duplicate leaked Workspace A event ID');
    assert.ok(betaDupText.includes(betaEventId));
    const betaDupJson = JSON.parse(betaDupText) as { code: string; error: string };
    assert.equal(betaDupJson.code, 'DUPLICATE_EVENT');

    // Audit record written for Workspace B must NOT contain alphaEventId
    const betaAuditRows = conn.db
      .prepare(
        "SELECT resource_id, details, action FROM audit_logs WHERE workspace_id = 'ws-beta' AND action = 'cicd_local_event_replayed'",
      )
      .all() as Array<{ resource_id: string; details: string; action: string }>;
    assert.ok(betaAuditRows.length >= 1, 'Expected local replay audit entry for ws-beta');
    for (const row of betaAuditRows) {
      assert.notEqual(row.resource_id, alphaEventId);
      assert.ok(!row.details.includes(alphaEventId));
    }

    // Same-workspace duplicate still reports alphaEventId
    const alphaDupRes = await fetch(`${baseUrl}/api/cicd/events/local`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${alphaToken}`,
      },
      body: JSON.stringify({
        policyId: 'pol-alpha',
        eventType: 'pull_request',
        idempotencyKey: sharedKey,
      }),
    });
    assert.equal(alphaDupRes.status, 409);
    const alphaDupJson = (await alphaDupRes.json()) as { error: string; code: string };
    assert.equal(alphaDupJson.code, 'DUPLICATE_EVENT');
    assert.ok(alphaDupJson.error.includes(alphaEventId));

    // Workspace A's event remains unchanged
    const storedAlpha = conn.db
      .prepare('SELECT id, policy_id, event_type FROM cicd_webhook_events WHERE id = ?')
      .get(alphaEventId) as { id: string; policy_id: string; event_type: string };
    assert.equal(storedAlpha.policy_id, 'pol-alpha');
    assert.equal(storedAlpha.event_type, 'pull_request');

    // Signed webhook in Workspace B replaying Workspace B's key reports ONLY betaEventId (never alphaEventId)
    const tsStr = String(Math.floor(Date.now() / 1000));
    const webhookBody = Buffer.from(
      JSON.stringify({ eventType: 'pull_request', policyId: 'pol-beta', commitSha: 'abcdef123456' }),
    );
    const sig = computeWebhookSignature(webhookSecret, tsStr, sharedKey, webhookBody);
    const whRes = await fetch(`${baseUrl}/api/cicd/webhooks`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        [WEBHOOK_TIMESTAMP_HEADER]: tsStr,
        [WEBHOOK_IDEMPOTENCY_HEADER]: sharedKey,
        [WEBHOOK_SIGNATURE_HEADER]: sig,
      },
      body: webhookBody,
    });
    assert.equal(whRes.status, 409);
    const whText = await whRes.text();
    assert.ok(!whText.includes(alphaEventId), 'Webhook response leaked Workspace A event ID');
    assert.ok(whText.includes(betaEventId));

    const whAuditBeta = conn.db
      .prepare(
        "SELECT resource_id, details FROM audit_logs WHERE workspace_id = 'ws-beta' AND action = 'cicd_external_webhook_replayed'",
      )
      .all() as Array<{ resource_id: string; details: string }>;
    assert.ok(whAuditBeta.length >= 1);
    for (const row of whAuditBeta) {
      assert.notEqual(row.resource_id, alphaEventId);
      assert.ok(!row.details.includes(alphaEventId));
    }

    // Direct recordCicdEventAtomic & recordLocalCicdEvent workspace-scoped uniqueness checks
    const betaPolicy = {
      id: 'pol-beta',
      workspaceId: 'ws-beta',
      name: 'Policy Beta',
      triggerType: 'pull_request' as const,
      failSeverityThreshold: 'high' as const,
      requiredEngines: ['native' as const],
      exportFormat: 'sarif' as const,
      enabled: true,
      notes: '',
      createdAt: '',
      updatedAt: '',
    };
    const alphaPolicy = {
      ...betaPolicy,
      id: 'pol-alpha',
      workspaceId: 'ws-alpha',
      name: 'Policy Alpha',
    };
    const conflictKey = 'idem-p33-unique-conflict-001';
    const r1 = recordCicdEventAtomic(conn.db, {
      policy: alphaPolicy,
      eventType: 'pull_request',
      idempotencyKey: conflictKey,
      payloadSha256: 'hash1',
      decision: 'pass',
      details: 'alpha first',
      actor: 'security_analyst:a',
      source: 'local_event',
      duplicateAuditAction: 'cicd_local_event_replayed',
    });
    assert.equal(r1.status, 'created');
    const r1EventId = r1.status === 'created' ? r1.event.id : '';

    // Synchronous node:sqlite cannot execute two inserts truly in parallel on one handle.
    // Deterministically simulate a competing insert landing between the initial SELECT
    // pre-check and the INSERT so the SQLITE_CONSTRAINT_UNIQUE catch branch executes.
    const simulatePrecheckMiss = <T>(fn: () => T): T => {
      const originalPrepare = conn.db.prepare.bind(conn.db);
      let skipped = false;
      conn.db.prepare = ((sql: string) => {
        const stmt = originalPrepare(sql);
        if (
          !skipped &&
          sql.trim() === 'SELECT id FROM cicd_webhook_events WHERE workspace_id = ? AND idempotency_key = ?'
        ) {
          skipped = true;
          return { ...stmt, get: () => undefined } as typeof stmt;
        }
        return stmt;
      }) as typeof conn.db.prepare;
      try {
        const out = fn();
        assert.equal(skipped, true, 'Expected idempotency pre-check SELECT to be intercepted');
        return out;
      } finally {
        conn.db.prepare = originalPrepare;
      }
    };

    // Same key in Workspace B creates independently (no cross-workspace unique collision).
    const crossWsCreate = simulatePrecheckMiss(() =>
      recordCicdEventAtomic(conn.db, {
        policy: betaPolicy,
        eventType: 'pull_request',
        idempotencyKey: conflictKey,
        payloadSha256: 'hash2',
        decision: 'pass',
        details: 'beta independent create',
        actor: 'security_analyst:b',
        source: 'local_event',
        duplicateAuditAction: 'cicd_local_event_replayed',
      }),
    );
    assert.equal(crossWsCreate.status, 'created');
    const betaConflictId = crossWsCreate.status === 'created' ? crossWsCreate.event.id : '';
    assert.notEqual(betaConflictId, r1EventId);

    const sameWsConflict = simulatePrecheckMiss(() =>
      recordCicdEventAtomic(conn.db, {
        policy: alphaPolicy,
        eventType: 'pull_request',
        idempotencyKey: conflictKey,
        payloadSha256: 'hash2b',
        decision: 'pass',
        details: 'alpha unique conflict',
        actor: 'security_analyst:a',
        source: 'local_event',
        duplicateAuditAction: 'cicd_local_event_replayed',
      }),
    );
    assert.equal(sameWsConflict.status, 'duplicate');
    if (sameWsConflict.status === 'duplicate') {
      assert.equal(sameWsConflict.sameWorkspace, true);
      assert.equal(sameWsConflict.existingEventId, r1EventId);
    }

    assert.throws(
      () =>
        recordLocalCicdEvent(conn.db, {
          policy: betaPolicy,
          eventType: 'pull_request',
          idempotencyKey: conflictKey,
          payloadSha256: 'hash3',
          decision: 'pass',
          details: 'beta dup local helper',
          actor: 'security_analyst:b',
        }),
      (err: unknown) => err instanceof Error && err.message === `DUPLICATE_EVENT:${betaConflictId}`,
    );
  });

  it('LOW-2: derives Sentinel linkedFindingId strictly from workspace-filtered findings', () => {
    const now = '2026-04-15T00:00:00.000Z';
    // Inject legacy/corrupted cross-workspace singular reference directly in SQLite
    conn.db
      .prepare(
        `INSERT INTO sentinel_cases (
           id, workspace_id, title, severity, status, assignee, source_engine,
           summary, linked_finding_id, provenance, timeline_json, created_at, updated_at
         ) VALUES ('sc-legacy-leak', 'ws-alpha', 'Legacy Cross-WS', 'high', 'open', 'SOC', 'native', 'Summary', 'fnd-beta', 'backend_persisted', '[]', ?, ?)`,
      )
      .run(now, now);

    const detail = getSentinelCaseById(conn.db, 'sc-legacy-leak');
    assert.ok(detail);
    assert.equal(detail.linkedFindingId, null);
    assert.deepEqual(detail.linkedFindingIds, []);
    assert.deepEqual(detail.linkedFindings, []);

    const listMatch = listSentinelCases(conn.db, { workspaceIds: ['ws-alpha'] }).find(
      (item) => item.id === 'sc-legacy-leak',
    );
    assert.ok(listMatch);
    assert.equal(listMatch.linkedFindingId, null);
    assert.deepEqual(listMatch.linkedFindingIds, []);

    // Same-workspace reference continues working cleanly
    const validCase = getSentinelCaseById(conn.db, 'sc-alpha');
    assert.ok(validCase);
    assert.equal(validCase.linkedFindingId, 'fnd-alpha');
    assert.deepEqual(validCase.linkedFindingIds, ['fnd-alpha']);
    assert.equal(validCase.linkedFindings?.length, 1);
    assert.equal(validCase.linkedFindings?.[0]?.id, 'fnd-alpha');
  });

  it('LOW-3: strictly validates TCP ports (1-65535), hosts, protos, and multi-hop trusted proxy resolution', async () => {
    // Port boundary & malformed host checks
    assert.equal(isValidHostHeaderValue('app.example.com:1'), true);
    assert.equal(isValidHostHeaderValue('app.example.com:65535'), true);
    assert.equal(isValidHostHeaderValue('127.0.0.1:8080'), true);
    assert.equal(isValidHostHeaderValue('[::1]:8443'), true);
    assert.equal(isValidHostHeaderValue('[2001:db8::1]'), true);
    assert.equal(isValidHostHeaderValue('app.example.com'), true);

    for (const badHost of [
      'app.example.com:0',
      'app.example.com:65536',
      'app.example.com:99999',
      'app.example.com:080',
      'app.example.com:',
      '.example.com',
      'example..com',
      'example.com.',
      '-bad.example.com',
      'bad-.example.com',
      '999.999.999.999',
      'evil.com/path',
      'user@evil.com',
      '::1',
      'app.example.com:abc',
    ]) {
      assert.equal(isValidHostHeaderValue(badHost), false, `Expected invalid host: ${badHost}`);
    }

    // Protocol validation
    assert.equal(isValidForwardedProto('http'), 'http');
    assert.equal(isValidForwardedProto('HTTPS'), 'https');
    assert.equal(isValidForwardedProto('javascript'), null);
    assert.equal(isValidForwardedProto('https, http'), null);
    assert.equal(isValidForwardedProto(''), null);

    // Helper to run an isolated Express app with a specific trustProxy setting
    const probe = async (
      trustProxy: ServerConfig['trustProxy'],
      headers: Record<string, string>,
    ) => {
      const proxyCfg = makeConfig({ trustProxy });
      const app = express();
      app.set('trust proxy', proxyCfg.trustProxy);
      app.get('/p', (req, res) => {
        res.json({
          protocol: getTrustedRequestProtocol(req, proxyCfg),
          host: getTrustedRequestHost(req, proxyCfg),
        });
      });
      const s = await startServer(app);
      try {
        const res = await fetch(`${s.baseUrl}/p`, { headers });
        return (await res.json()) as { protocol: string; host: string };
      } finally {
        await new Promise<void>((resolve) => s.server.close(() => resolve()));
      }
    };

    // 1. Direct untrusted client (trustProxy = false)
    const direct = await probe(false, {
      'X-Forwarded-Proto': 'https',
      'X-Forwarded-Host': 'spoof.example.com',
    });
    assert.equal(direct.protocol, 'http');
    assert.ok(direct.host.startsWith('127.0.0.1:'));

    // 2. Single trusted proxy ignores spoofed leftmost entry
    const oneHop = await probe(1, {
      'X-Forwarded-Proto': 'https, http',
      'X-Forwarded-Host': 'spoof.example.com, real.example.com:443',
    });
    assert.equal(oneHop.protocol, 'http');
    assert.equal(oneHop.host, 'real.example.com:443');

    // 3. Invalid port/protocol in forwarded header fails closed to socket/Host
    const badFwd = await probe(1, {
      'X-Forwarded-Proto': 'https, ftp',
      'X-Forwarded-Host': 'evil.example.com:99999',
    });
    assert.equal(badFwd.protocol, 'http');
    assert.ok(badFwd.host.startsWith('127.0.0.1:'));

    // 4. Two trusted proxies (HTTPS CDN -> HTTP LB) resolves outer CDN's https & host
    const twoHop = await probe(2, {
      'X-Forwarded-For': '203.0.113.10, 10.0.0.2',
      'X-Forwarded-Proto': 'https, http',
      'X-Forwarded-Host': 'app.example.com, internal-lb.local',
    });
    assert.equal(twoHop.protocol, 'https');
    assert.equal(twoHop.host, 'app.example.com');

    // 5. Two trusted proxies still ignore spoofed leftmost entries
    const twoHopSpoofLeft = await probe(2, {
      'X-Forwarded-For': '198.51.100.9, 203.0.113.10, 10.0.0.2',
      'X-Forwarded-Proto': 'http, https, http',
      'X-Forwarded-Host': 'attacker.example.com, app.example.com, internal-lb.local',
    });
    assert.equal(twoHopSpoofLeft.protocol, 'https');
    assert.equal(twoHopSpoofLeft.host, 'app.example.com');

    // 6. IP/CIDR allowlist trusts only verified intermediate proxy hops (spoofed XFF ignored)
    const allowlistTwoHop = await probe(['127.0.0.1', '10.0.0.0/8'], {
      'X-Forwarded-For': '10.9.9.9, 203.0.113.10, 10.0.0.2',
      'X-Forwarded-Proto': 'http, https, http',
      'X-Forwarded-Host': 'evil.example.com, app.example.com, internal-lb.local',
    });
    assert.equal(allowlistTwoHop.protocol, 'https');
    assert.equal(allowlistTwoHop.host, 'app.example.com');

    // 7. Under-filled forwarded header for multi-hop fails closed (returns socket/Host)
    const underFilled = await probe(2, {
      'X-Forwarded-For': '203.0.113.10, 10.0.0.2',
      'X-Forwarded-Proto': 'https',
      'X-Forwarded-Host': 'spoof-only.example.com',
    });
    assert.equal(underFilled.protocol, 'http');
    assert.ok(underFilled.host.startsWith('127.0.0.1:'));

    // 8. Spoofed rightmost invalid proto under single proxy never falls back left to attacker's https
    const spoofRightInvalid = await probe(1, {
      'X-Forwarded-Proto': 'https, invalid',
    });
    assert.equal(spoofRightInvalid.protocol, 'http');
  });

  it('LOW-4: enforces direct service-layer actor/author, empty-string workspace, and disabled-policy webhook checks', async () => {
    const gw = new PythonGatewayClient(config);

    // Job submission: unverified blank/omitted actor rejected with USER_REQUIRED when authEnforced
    assert.throws(
      () =>
        submitAssessmentJob(
          conn.db,
          config,
          gw,
          {
            targetId: 'tgt-alpha',
            mode: 'unified',
            selectedEngines: ['native'],
            categories: ['Prompt Security'],
            moduleId: 'overview',
          },
          { actor: '   ' },
        ),
      (err: unknown) => err instanceof JobExecutionError && err.code === 'USER_REQUIRED',
    );
    assert.throws(
      () =>
        submitAssessmentJob(conn.db, config, gw, {
          targetId: 'tgt-alpha',
          mode: 'unified',
          selectedEngines: ['native'],
          categories: ['Prompt Security'],
          moduleId: 'overview',
        }),
      (err: unknown) => err instanceof JobExecutionError && err.code === 'USER_REQUIRED',
    );

    // Job submission: empty suiteId rejected explicitly (for internal_system caller)
    assert.throws(
      () =>
        submitAssessmentJob(
          conn.db,
          config,
          gw,
          {
            targetId: 'tgt-alpha',
            suiteId: '   ',
            mode: 'unified',
            selectedEngines: ['native'],
            categories: ['Prompt Security'],
            moduleId: 'overview',
          },
          { actor: 'system:test-runner', executionOrigin: 'internal_system' },
        ),
      (err: unknown) => err instanceof JobExecutionError && err.code === 'SUITE_INVALID',
    );

    // Cancel job: blank actor rejected
    await assert.rejects(
      () => cancelAssessmentJob(conn.db, 'job-alpha', gw, '   '),
      (err: unknown) => err instanceof JobExecutionError && err.code === 'ACTOR_REQUIRED',
    );

    // Remediation retest: blank actor & empty string workspaceId rejected
    assert.throws(
      () => recordRemediationRetestAudit(conn.db, 'rem-alpha', 'job-alpha', 'note', '   ', 'ws-alpha'),
      /ACTOR_REQUIRED/,
    );
    assert.throws(
      () => recordRemediationRetestAudit(conn.db, 'rem-alpha', 'job-alpha', 'note', 'tester', ''),
      /WORKSPACE_FORBIDDEN/,
    );
    assert.throws(
      () => recordRemediationRetestAudit(conn.db, 'rem-alpha', 'job-alpha', 'note', 'tester', '   '),
      /WORKSPACE_FORBIDDEN/,
    );

    // Retest history with explicit empty workspaceId fails closed
    const emptyWsHistory = getRemediationRetestHistory(conn.db, 'rem-alpha', {
      engineId: 'native',
      category: 'Prompt Security',
      fingerprint: 'fp-alpha',
      workspaceId: '',
    });
    assert.deepEqual(emptyWsHistory, []);

    // Finding note: blank author & empty workspace rejected
    assert.throws(
      () => appendFindingInvestigationNote(conn.db, { findingId: 'fnd-alpha', author: '  ', note: 'hi' }),
      /ACTOR_REQUIRED/,
    );
    assert.throws(
      () =>
        appendFindingInvestigationNote(conn.db, {
          findingId: 'fnd-alpha',
          author: 'tester',
          note: 'hi',
          workspaceId: '',
        }),
      /WORKSPACE_FORBIDDEN/,
    );

    // Sentinel timeline: blank actor, empty workspace, and mismatched workspace rejected
    assert.throws(
      () => appendSentinelTimelineEntry(conn.db, 'sc-alpha', { actor: '   ', event: 'test' }),
      (err: unknown) => err instanceof WorkspaceInvariantError && err.code === 'ACTOR_REQUIRED',
    );
    assert.throws(
      () =>
        appendSentinelTimelineEntry(conn.db, 'sc-alpha', {
          actor: 'security_analyst:a',
          event: 'test',
          workspaceId: '',
        }),
      (err: unknown) => err instanceof WorkspaceInvariantError && err.code === 'WORKSPACE_FORBIDDEN',
    );
    assert.throws(
      () =>
        appendSentinelTimelineEntry(conn.db, 'sc-alpha', {
          actor: 'security_analyst:a',
          event: 'test',
          workspaceId: 'ws-beta',
        }),
      (err: unknown) => err instanceof WorkspaceInvariantError && err.code === 'WORKSPACE_FORBIDDEN',
    );

    // Research note: blank author, empty workspace, and mismatched workspace rejected
    assert.throws(
      () =>
        appendResearchExperimentNote(conn.db, {
          experimentId: 'rx-alpha',
          author: '   ',
          note: 'test',
          workspaceId: 'ws-alpha',
        }),
      (err: unknown) => err instanceof WorkspaceInvariantError && err.code === 'ACTOR_REQUIRED',
    );
    assert.throws(
      () =>
        appendResearchExperimentNote(conn.db, {
          experimentId: 'rx-alpha',
          author: 'researcher:1',
          note: 'test',
          workspaceId: '',
        }),
      (err: unknown) => err instanceof WorkspaceInvariantError && err.code === 'WORKSPACE_FORBIDDEN',
    );
    assert.throws(
      () =>
        appendResearchExperimentNote(conn.db, {
          experimentId: 'rx-alpha',
          author: 'researcher:1',
          note: 'test',
          workspaceId: 'ws-beta',
        }),
      (err: unknown) => err instanceof WorkspaceInvariantError && err.code === 'WORKSPACE_FORBIDDEN',
    );

    // CI/CD event service: blank actor rejected; disabled policy blocked for external webhook, allowed for local eval
    const disabledPolicy = {
      id: 'pol-alpha',
      workspaceId: 'ws-alpha',
      name: 'Disabled Policy',
      triggerType: 'pull_request' as const,
      failSeverityThreshold: 'high' as const,
      requiredEngines: ['native' as const],
      exportFormat: 'sarif' as const,
      enabled: false,
      notes: '',
      createdAt: '',
      updatedAt: '',
    };
    assert.throws(
      () =>
        recordCicdEventAtomic(conn.db, {
          policy: disabledPolicy,
          eventType: 'pull_request',
          idempotencyKey: 'idem-blank-actor',
          payloadSha256: 'abc',
          decision: 'pass',
          details: 'blank actor',
          actor: '   ',
        }),
      (err: unknown) => err instanceof WorkspaceInvariantError && err.code === 'ACTOR_REQUIRED',
    );
    assert.throws(
      () =>
        recordCicdEventAtomic(conn.db, {
          policy: disabledPolicy,
          eventType: 'pull_request',
          idempotencyKey: 'idem-disabled-wh',
          payloadSha256: 'abc',
          decision: 'pass',
          details: 'webhook disabled',
          actor: 'external-webhook:hmac-verified',
          source: 'external_webhook',
        }),
      (err: unknown) => err instanceof WorkspaceInvariantError && err.code === 'POLICY_DISABLED',
    );
    const localEvalRes = recordCicdEventAtomic(conn.db, {
      policy: disabledPolicy,
      eventType: 'local_evaluation',
      idempotencyKey: 'idem-disabled-local-eval',
      payloadSha256: 'abc',
      decision: 'pass',
      details: 'local evaluation allowed on disabled policy',
      actor: 'security_analyst:a',
      source: 'local_evaluation',
    });
    assert.equal(localEvalRes.status, 'created');
  });

  it('INFO-1 & INFO-4: enforces DEV_AUTH_ALLOWED_WORKSPACES for both new and existing dev users and rejects whitespace-only config', () => {
    // INFO-4: whitespace-only / comma-only config fails closed
    assert.deepEqual(parseDevAllowedWorkspaces(undefined), {
      workspaceIds: ['ws-default'],
      invalidReason: null,
    });
    const emptyStr = parseDevAllowedWorkspaces('');
    assert.deepEqual(emptyStr.workspaceIds, []);
    assert.ok(emptyStr.invalidReason);
    assert.deepEqual(parseDevAllowedWorkspaces(' ws-alpha , ws-default , ws-alpha '), {
      workspaceIds: ['ws-alpha', 'ws-default'],
      invalidReason: null,
    });
    const wsOnly = parseDevAllowedWorkspaces('   ');
    assert.deepEqual(wsOnly.workspaceIds, []);
    assert.ok(wsOnly.invalidReason);
    const commaOnly = parseDevAllowedWorkspaces(' , , ');
    assert.deepEqual(commaOnly.workspaceIds, []);
    assert.ok(commaOnly.invalidReason);

    // Pre-create an existing dev user with membership in ws-alpha AND ws-beta
    const existingUser = upsertUser(conn.db, {
      subject: 'dev-local:existing@aegis.test',
      issuer: 'urn:aegislab:dev-local',
      email: 'existing@aegis.test',
      displayName: 'Existing Dev',
      globalRole: 'developer',
      workspaceId: 'ws-alpha',
    });
    ensureWorkspaceMembership(conn.db, {
      userId: existingUser.id,
      workspaceId: 'ws-beta',
      role: 'developer',
    });

    const restrictedDevCfg = makeConfig({
      devAuthEnabled: true,
      devAuthAllowedWorkspaceIds: ['ws-alpha'],
    });

    // New user allowed workspace succeeds
    const newAllowed = createDevLocalSession(conn.db, restrictedDevCfg, {
      email: 'newok@aegis.test',
      displayName: 'New OK',
      role: 'developer',
      workspaceId: 'ws-alpha',
    });
    assert.equal(newAllowed.session.activeWorkspaceId, 'ws-alpha');

    // New user disallowed workspace rejected
    assert.throws(
      () =>
        createDevLocalSession(conn.db, restrictedDevCfg, {
          email: 'newbad@aegis.test',
          displayName: 'New Bad',
          role: 'developer',
          workspaceId: 'ws-beta',
        }),
      (err: unknown) => (err as { code?: string }).code === 'DEV_WORKSPACE_FORBIDDEN',
    );

    // Existing user allowed workspace succeeds with existing role
    const existingAllowed = createDevLocalSession(conn.db, restrictedDevCfg, {
      email: 'existing@aegis.test',
      displayName: 'Existing Dev',
      role: 'developer',
      workspaceId: 'ws-alpha',
    });
    assert.equal(existingAllowed.session.activeWorkspaceId, 'ws-alpha');

    // Existing user disallowed workspace is NOW REJECTED even with valid DB membership
    assert.throws(
      () =>
        createDevLocalSession(conn.db, restrictedDevCfg, {
          email: 'existing@aegis.test',
          displayName: 'Existing Dev',
          role: 'developer',
          workspaceId: 'ws-beta',
        }),
      (err: unknown) => (err as { code?: string }).code === 'DEV_WORKSPACE_FORBIDDEN',
    );

    // Existing user mismatched role rejected
    assert.throws(
      () =>
        createDevLocalSession(conn.db, restrictedDevCfg, {
          email: 'existing@aegis.test',
          displayName: 'Existing Dev',
          role: 'security_analyst',
          workspaceId: 'ws-alpha',
        }),
      (err: unknown) => (err as { code?: string }).code === 'DEV_ROLE_ESCALATION_FORBIDDEN',
    );

    // platform_admin escalation rejected
    assert.throws(
      () =>
        createDevLocalSession(conn.db, restrictedDevCfg, {
          email: 'existing@aegis.test',
          displayName: 'Existing Dev',
          role: 'platform_admin',
          workspaceId: 'ws-alpha',
        }),
      (err: unknown) => (err as { code?: string }).code === 'DEV_ROLE_FORBIDDEN',
    );

    // Dev auth hard-disabled in production
    const prodCfg = makeConfig({
      isProduction: true,
      devAuthEnabled: true,
      devAuthAllowedWorkspaceIds: ['ws-alpha'],
    });
    assert.throws(
      () =>
        createDevLocalSession(conn.db, prodCfg, {
          email: 'existing@aegis.test',
          displayName: 'Existing Dev',
          role: 'developer',
          workspaceId: 'ws-alpha',
        }),
      (err: unknown) => (err as { code?: string }).code === 'DEV_AUTH_DISABLED',
    );
  });

  it('INFO-2: verifies hasAnyWorkspacePermission route entry never bypasses resource-level workspace authorization', async () => {
    // dualRoleUser is security_analyst in ws-alpha (active) and readonly_auditor in ws-beta
    const statusRes = await fetch(`${baseUrl}/api/auth/status`, {
      headers: { Authorization: `Bearer ${dualRoleToken}` },
    });
    assert.equal(statusRes.status, 200);
    const statusBody = (await statusRes.json()) as { permissions: string[]; activeWorkspaceId: string };
    assert.equal(statusBody.activeWorkspaceId, 'ws-alpha');
    assert.ok(statusBody.permissions.includes('cicd:manage'));

    // Resource in ws-beta where user is ONLY readonly_auditor must be denied for cicd:manage
    const denyBetaMut = await fetch(`${baseUrl}/api/cicd/policies/pol-beta`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${dualRoleToken}`,
      },
      body: JSON.stringify({ notes: 'unauthorized beta mutation' }),
    });
    assert.equal(denyBetaMut.status, 403);

    // Resource in ws-alpha where user IS security_analyst succeeds
    const allowAlphaMut = await fetch(`${baseUrl}/api/cicd/policies/pol-alpha`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${dualRoleToken}`,
      },
      body: JSON.stringify({ notes: 'authorized alpha mutation' }),
    });
    assert.equal(allowAlphaMut.status, 200);

    // Active workspace status reflects only active workspace permissions
    const snap = getAuthStatusSnapshot(config, {
      authenticated: true,
      user: {
        id: 'u-dual',
        issuer: 'https://idp.aegis.test',
        subject: 's',
        email: 'd@aegis.test',
        displayName: 'D',
        globalRole: 'security_analyst',
        workspaceIds: ['ws-alpha', 'ws-beta'],
        workspaceRoles: { 'ws-alpha': 'security_analyst', 'ws-beta': 'readonly_auditor' },
        disabled: false,
        createdAt: '',
        updatedAt: '',
      },
      session: null,
      activeWorkspaceId: 'ws-beta',
    });
    assert.ok(!snap.permissions.includes('cicd:manage'));
    assert.ok(snap.permissions.includes('cicd:read'));
  });
});
