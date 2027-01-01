import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import {
  loadServerConfig,
  parseTrustProxyConfig,
  validateStartupConfig,
  type ServerConfig,
} from './config';
import { openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import {
  getTrustedRequestHost,
  getTrustedRequestProtocol,
  isValidForwardedProto,
} from './middleware/authRbac';
import { createApiRouter } from './routes/api';
import { createSession, upsertUser } from './services/authService';
import { PythonGatewayClient } from './services/gatewayClient';
import { recordCicdEventAtomic } from './services/operationsService';
import {
  appendFindingInvestigationNote,
  getRemediationRetestHistory,
  recordRemediationRetestAudit,
} from './services/remediationService';

function withEnv(vars: Record<string, string | undefined>, fn: () => void): void {
  const saved: Record<string, string | undefined> = {};
  for (const key of Object.keys(vars)) {
    saved[key] = process.env[key];
    if (vars[key] === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = vars[key];
    }
  }
  try {
    fn();
  } finally {
    for (const key of Object.keys(vars)) {
      if (saved[key] === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = saved[key];
      }
    }
  }
}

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
    allowedOrigins: [],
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

function seedFixture(db: ReturnType<typeof openSqliteDatabase>['db']): void {
  const now = '2026-04-20T00:00:00.000Z';
  for (const [id, name, slug] of [
    ['ws-alpha', 'Alpha', 'alpha'],
    ['ws-beta', 'Beta', 'beta'],
  ] as const) {
    db.prepare(
      `INSERT OR IGNORE INTO workspaces (id, name, slug, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).run(id, name, slug, now, now);
    db.prepare(
      `INSERT INTO targets (
         id, workspace_id, name, target_kind, endpoint_reference, model_family,
         description, authorization_state, authorization_notes, created_at, updated_at
       ) VALUES (?, ?, ?, 'local_demo', 'http://127.0.0.1:0/demo', 'm', 'd', 'local_demo_permitted', '', ?, ?)`,
    ).run(`tgt-${slug}`, id, `Target ${name}`, now, now);
    db.prepare(
      `INSERT INTO assessment_suites (
         id, workspace_id, name, module_id, description, default_engines_json,
         categories_json, is_demo_template, created_at, updated_at
       ) VALUES (?, ?, ?, 'unified-intelligence-core', 'd', '["native"]', '["Prompt Security"]', 1, ?, ?)`,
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
       ) VALUES (?, ?, 'native', ?, 'Prompt Security', 'Prompt Security', ?, 'd', 'high', 'open', ?, 'demonstration', 'fix', ?, ?)`,
    ).run(`fnd-${slug}`, `job-${slug}`, `tgt-${slug}`, `Finding ${name}`, `fp-${slug}`, now, now);
    db.prepare(
      `INSERT INTO remediation_items (
         id, finding_id, owner, priority, status, mitigation_notes, created_at, updated_at
       ) VALUES (?, ?, 'owner', 'high', 'awaiting_retest', '', ?, ?)`,
    ).run(`rem-${slug}`, `fnd-${slug}`, now, now);
    db.prepare(
      `INSERT INTO cicd_policies (
         id, workspace_id, name, trigger_type, fail_severity_threshold, required_engines_json,
         export_format, enabled, notes, created_at, updated_at
       ) VALUES (?, ?, ?, 'pull_request', 'high', '["native"]', 'sarif', 1, '', ?, ?)`,
    ).run(`pol-${slug}`, id, `Policy ${name}`, now, now);
  }
}

async function startServer(app: express.Express): Promise<{ server: Server; baseUrl: string }> {
  const server = createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

describe('Phase 3.4 Residual Security Hardening', () => {
  let conn: ReturnType<typeof openSqliteDatabase>;
  let server: Server;
  let baseUrl: string;
  let alphaToken: string;
  let betaToken: string;

  before(async () => {
    conn = openSqliteDatabase(':memory:');
    runMigrations(conn.db);
    seedDatabase(conn.db);
    seedFixture(conn.db);

    const alphaUser = upsertUser(conn.db, {
      subject: 'p34-alpha',
      issuer: 'https://idp.aegis.test',
      email: 'alpha@aegis.test',
      displayName: 'Alpha Analyst',
      globalRole: 'security_analyst',
      workspaceId: 'ws-alpha',
    });
    const betaUser = upsertUser(conn.db, {
      subject: 'p34-beta',
      issuer: 'https://idp.aegis.test',
      email: 'beta@aegis.test',
      displayName: 'Beta Analyst',
      globalRole: 'security_analyst',
      workspaceId: 'ws-beta',
    });
    const cfg = makeConfig();
    alphaToken = createSession(conn.db, cfg, {
      userId: alphaUser.id,
      activeWorkspaceId: 'ws-alpha',
      authProvider: 'oidc',
    }).rawToken;
    betaToken = createSession(conn.db, cfg, {
      userId: betaUser.id,
      activeWorkspaceId: 'ws-beta',
      authProvider: 'oidc',
    }).rawToken;

    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use('/api', createApiRouter(conn.db, cfg, new PythonGatewayClient(cfg)));
    const started = await startServer(app);
    server = started.server;
    baseUrl = started.baseUrl;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    conn.close();
  });

  it('F-1: enforces persisted finding workspace integrity in appendFindingInvestigationNote and HTTP routes', async () => {
    const countNotes = () =>
      (conn.db.prepare('SELECT COUNT(*) AS c FROM finding_notes').get() as { c: number }).c;
    const countNoteAudits = () =>
      (
        conn.db
          .prepare("SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'finding_investigation_note'")
          .get() as { c: number }
      ).c;

    const beforeNotes = countNotes();
    const beforeAudits = countNoteAudits();

    // Missing, null, empty, whitespace-only, mismatched workspace, nonexistent finding, blank author
    assert.throws(
      () => appendFindingInvestigationNote(conn.db, { findingId: 'fnd-alpha', author: 'analyst:a', note: 'missing ws' }),
      /WORKSPACE_FORBIDDEN/,
    );
    assert.throws(
      () => appendFindingInvestigationNote(conn.db, { findingId: 'fnd-alpha', author: 'analyst:a', note: 'null ws', workspaceId: null }),
      /WORKSPACE_FORBIDDEN/,
    );
    assert.throws(
      () => appendFindingInvestigationNote(conn.db, { findingId: 'fnd-alpha', author: 'analyst:a', note: 'empty ws', workspaceId: '' }),
      /WORKSPACE_FORBIDDEN/,
    );
    assert.throws(
      () => appendFindingInvestigationNote(conn.db, { findingId: 'fnd-alpha', author: 'analyst:a', note: 'spaces ws', workspaceId: '   ' }),
      /WORKSPACE_FORBIDDEN/,
    );
    assert.throws(
      () => appendFindingInvestigationNote(conn.db, { findingId: 'fnd-alpha', author: 'analyst:b', note: 'cross ws', workspaceId: 'ws-beta' }),
      /WORKSPACE_FORBIDDEN/,
    );
    assert.throws(
      () => appendFindingInvestigationNote(conn.db, { findingId: 'fnd-does-not-exist', author: 'analyst:a', note: 'ghost', workspaceId: 'ws-alpha' }),
      /FINDING_NOT_FOUND/,
    );
    assert.throws(
      () => appendFindingInvestigationNote(conn.db, { findingId: 'fnd-alpha', author: '   ', note: 'blank author', workspaceId: 'ws-alpha' }),
      /ACTOR_REQUIRED/,
    );

    // Confirm ZERO notes and ZERO audit rows were written by rejected calls
    assert.equal(countNotes(), beforeNotes);
    assert.equal(countNoteAudits(), beforeAudits);

    // Valid call with matching workspace succeeds and writes audit under persisted workspace
    const created = appendFindingInvestigationNote(conn.db, {
      findingId: 'fnd-alpha',
      author: '  security_analyst:a  ',
      note: 'verified note',
      workspaceId: '  ws-alpha  ',
    });
    assert.equal(created.findingId, 'fnd-alpha');
    assert.equal(created.author, 'security_analyst:a');
    assert.equal(countNotes(), beforeNotes + 1);
    assert.equal(countNoteAudits(), beforeAudits + 1);

    const auditRow = conn.db
      .prepare("SELECT workspace_id, actor, resource_id, details FROM audit_logs WHERE action = 'finding_investigation_note' ORDER BY created_at DESC LIMIT 1")
      .get() as { workspace_id: string; actor: string; resource_id: string; details: string };
    assert.equal(auditRow.workspace_id, 'ws-alpha');
    assert.equal(auditRow.actor, 'security_analyst:a');
    assert.equal(auditRow.resource_id, 'fnd-alpha');
    assert.equal(auditRow.details, 'verified note');

    // HTTP route preserves valid same-workspace note creation and blocks cross-workspace
    const okRes = await fetch(`${baseUrl}/api/findings/fnd-alpha/notes`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${alphaToken}`,
      },
      body: JSON.stringify({ author: 'ignored', note: 'http note' }),
    });
    assert.equal(okRes.status, 201);

    const denyRes = await fetch(`${baseUrl}/api/findings/fnd-alpha/notes`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${betaToken}`,
      },
      body: JSON.stringify({ author: 'beta', note: 'cross-ws http attempt' }),
    });
    assert.equal(denyRes.status, 403);
  });

  it('F-2: rejects control characters and surrounding whitespace in isValidForwardedProto without fallback', async () => {
    assert.equal(isValidForwardedProto('http'), 'http');
    assert.equal(isValidForwardedProto('https'), 'https');
    assert.equal(isValidForwardedProto('HTTP'), 'http');
    assert.equal(isValidForwardedProto('HTTPS'), 'https');

    for (const invalid of [
      'https\r\n',
      'https\n',
      'https\r',
      'https\t',
      '\thttps',
      'https\x00',
      ' https',
      'https ',
      ' https ',
      'ftp',
      'https,http',
      '',
    ]) {
      assert.equal(isValidForwardedProto(invalid), null, `Expected invalid proto: ${JSON.stringify(invalid)}`);
    }

    // Valid proxy header chain still parses; invalid rightmost entry never falls back left
    const proxyCfg = makeConfig({ trustProxy: ['127.0.0.1'] });
    const app = express();
    app.set('trust proxy', proxyCfg.trustProxy);
    app.get('/proto', (req, res) => {
      res.json({
        protocol: getTrustedRequestProtocol(req, proxyCfg),
        host: getTrustedRequestHost(req, proxyCfg),
      });
    });
    const started = await startServer(app);
    try {
      const validRes = await fetch(`${started.baseUrl}/proto`, {
        headers: {
          'X-Forwarded-Proto': 'http, https',
          'X-Forwarded-Host': 'spoof.example, real.example.com',
        },
      });
      assert.deepEqual(await validRes.json(), { protocol: 'https', host: 'real.example.com' });

      const tabInjected = await fetch(`${started.baseUrl}/proto`, {
        headers: {
          'X-Forwarded-Proto': 'https, ftp',
        },
      });
      const body = (await tabInjected.json()) as { protocol: string };
      assert.equal(body.protocol, 'http');
    } finally {
      await new Promise<void>((resolve) => started.server.close(() => resolve()));
    }
  });

  it('F-3: rejects numeric multi-hop TRUST_PROXY in production and warns clearly on numeric trust', async () => {
    // Default remains disabled (false)
    withEnv({ NODE_ENV: 'development', TRUST_PROXY: undefined }, () => {
      const cfg = loadServerConfig();
      assert.equal(cfg.trustProxy, false);
      assert.equal(cfg.configFatalErrors.length, 0);
    });

    // Production rejects numeric multi-hop TRUST_PROXY=2
    withEnv({ NODE_ENV: 'production', TRUST_PROXY: '2' }, () => {
      const cfg = loadServerConfig();
      assert.equal(cfg.trustProxy, false);
      assert.ok(cfg.trustProxyInvalidReason);
      assert.match(cfg.trustProxyInvalidReason!, /IP\/CIDR/i);
      assert.ok(cfg.configFatalErrors.length >= 1);
      assert.throws(() => validateStartupConfig(cfg), /IP\/CIDR/i);
    });

    // Development allows numeric TRUST_PROXY=2 only with explicit warning
    withEnv({ NODE_ENV: 'development', TRUST_PROXY: '2' }, () => {
      const cfg = loadServerConfig();
      assert.equal(cfg.trustProxy, 2);
      assert.equal(cfg.configFatalErrors.length, 0);
      assert.ok(cfg.configWarnings.some((w) => w.includes('IP/CIDR') && w.includes('NODE_ENV=production')));
    });

    // Single-hop numeric TRUST_PROXY=1 remains permitted with explicit warning
    withEnv({ NODE_ENV: 'production', TRUST_PROXY: '1' }, () => {
      const cfg = loadServerConfig();
      assert.equal(cfg.trustProxy, 1);
      assert.equal(cfg.configFatalErrors.length, 0);
      assert.ok(cfg.configWarnings.some((w) => w.includes('TRUST_PROXY=1') && w.includes('IP/CIDR')));
    });

    // Explicit IP/CIDR allowlist is accepted cleanly in production
    withEnv({ NODE_ENV: 'production', TRUST_PROXY: '127.0.0.1,10.0.0.0/8' }, () => {
      const cfg = loadServerConfig();
      assert.deepEqual(cfg.trustProxy, ['127.0.0.1', '10.0.0.0/8']);
      assert.equal(cfg.configFatalErrors.length, 0);
      assert.doesNotThrow(() => validateStartupConfig(cfg));
    });

    // Invalid TRUST_PROXY entries still fail safe
    assert.equal(parseTrustProxyConfig('true').value, false);
    assert.ok(parseTrustProxyConfig('true').invalidReason);

    // Incomplete / under-filled forwarded chain under IP/CIDR allowlist fails closed
    const allowlistCfg = makeConfig({ trustProxy: ['127.0.0.1', '10.0.0.0/8'] });
    const app = express();
    app.set('trust proxy', allowlistCfg.trustProxy);
    app.get('/p', (req, res) => {
      res.json({
        protocol: getTrustedRequestProtocol(req, allowlistCfg),
        host: getTrustedRequestHost(req, allowlistCfg),
      });
    });
    const started = await startServer(app);
    try {
      const underFilled = await fetch(`${started.baseUrl}/p`, {
        headers: {
          'X-Forwarded-For': '10.0.0.2',
          'X-Forwarded-Proto': 'https',
          'X-Forwarded-Host': 'spoof.example.com',
        },
      });
      const body = (await underFilled.json()) as { protocol: string; host: string };
      assert.equal(body.protocol, 'http');
      assert.ok(body.host.startsWith('127.0.0.1:'));
    } finally {
      await new Promise<void>((resolve) => started.server.close(() => resolve()));
    }
  });

  it('F-6: fails closed in getRemediationRetestHistory for missing, null, blank, or mismatched workspace', () => {
    const now = '2026-04-20T00:00:00.000Z';
    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, suite_id, mode, state, requested_by,
           selected_engines_json, categories_json, module_id, execution_mode, is_demo_execution,
           summary, created_at, updated_at
         ) VALUES ('job-retest-alpha', 'ws-alpha', 'tgt-alpha', 'ste-alpha', 'individual', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'remediation-retest:rem-alpha', 'synthetic_fixture', 1, 'alpha retest', ?, ?)`,
      )
      .run(now, now);
    recordRemediationRetestAudit(conn.db, 'rem-alpha', 'job-retest-alpha', 'alpha retest', 'security_analyst:a', 'ws-alpha');

    const baseFinding = {
      engineId: 'native',
      category: 'Prompt Security',
      fingerprint: 'fp-alpha',
    };

    // Missing, null, empty, and whitespace-only workspace MUST return []
    assert.deepEqual(getRemediationRetestHistory(conn.db, 'rem-alpha', baseFinding), []);
    assert.deepEqual(getRemediationRetestHistory(conn.db, 'rem-alpha', { ...baseFinding, workspaceId: null }), []);
    assert.deepEqual(getRemediationRetestHistory(conn.db, 'rem-alpha', { ...baseFinding, workspaceId: '' }), []);
    assert.deepEqual(getRemediationRetestHistory(conn.db, 'rem-alpha', { ...baseFinding, workspaceId: '   ' }), []);

    // Mismatched workspace MUST return [] without disclosing rem-alpha's retest_job_id
    assert.deepEqual(
      getRemediationRetestHistory(conn.db, 'rem-alpha', { ...baseFinding, workspaceId: 'ws-beta' }),
      [],
    );

    // Valid persisted workspace returns the remediation's history
    const valid = getRemediationRetestHistory(conn.db, 'rem-alpha', {
      ...baseFinding,
      workspaceId: 'ws-alpha',
    });
    assert.equal(valid.length, 1);
    assert.equal(valid[0].jobId, 'job-retest-alpha');

    // Even if a same-workspace remediation FK is corrupted to point to another workspace's job,
    // no cross-workspace job ID or metadata is disclosed.
    conn.db
      .prepare('UPDATE remediation_items SET retest_job_id = ? WHERE id = ?')
      .run('job-beta', 'rem-alpha');
    const corrupted = getRemediationRetestHistory(conn.db, 'rem-alpha', {
      ...baseFinding,
      workspaceId: 'ws-alpha',
    });
    const crossEntry = corrupted.find((entry) => entry.auditId === 'fk:rem-alpha');
    assert.ok(crossEntry);
    assert.equal(crossEntry.jobId, 'unavailable');
    assert.equal(crossEntry.jobState, 'unknown');
    assert.equal(crossEntry.verifiedLivePass, false);
    assert.equal(crossEntry.summary, 'Referenced retest job is unavailable.');
  });

  it('F-4 & F-5: deterministically exercises SQLITE_CONSTRAINT_UNIQUE conflict handling and emits generic cross-workspace conflict messages', async () => {
    const key = 'idem-p34-conflict-oracle-001';
    const alphaPol = {
      id: 'pol-alpha',
      workspaceId: 'ws-alpha',
      name: 'Policy Alpha',
      triggerType: 'pull_request' as const,
      failSeverityThreshold: 'high' as const,
      requiredEngines: ['native' as const],
      exportFormat: 'sarif' as const,
      enabled: true,
      notes: '',
      createdAt: '',
      updatedAt: '',
    };
    const betaPol = { ...alphaPol, id: 'pol-beta', workspaceId: 'ws-beta', name: 'Policy Beta' };

    const created = recordCicdEventAtomic(conn.db, {
      policy: alphaPol,
      eventType: 'pull_request',
      idempotencyKey: key,
      payloadSha256: 'hash-a',
      decision: 'pass',
      details: 'alpha original',
      actor: 'security_analyst:a',
      source: 'local_event',
      duplicateAuditAction: 'cicd_local_event_replayed',
    });
    assert.equal(created.status, 'created');
    const alphaEventId = created.status === 'created' ? created.event.id : '';

    // Simulate competing same-workspace insert between pre-check SELECT and INSERT on synchronous SQLite
    const origPrepare = conn.db.prepare.bind(conn.db);
    let intercepted = false;
    conn.db.prepare = ((sql: string) => {
      const stmt = origPrepare(sql);
      if (
        !intercepted &&
        sql.trim() === 'SELECT id FROM cicd_webhook_events WHERE workspace_id = ? AND idempotency_key = ?'
      ) {
        intercepted = true;
        return { ...stmt, get: () => undefined } as typeof stmt;
      }
      return stmt;
    }) as typeof conn.db.prepare;

    let sameWsRaceOutcome;
    try {
      sameWsRaceOutcome = recordCicdEventAtomic(conn.db, {
        policy: alphaPol,
        eventType: 'pull_request',
        idempotencyKey: key,
        payloadSha256: 'hash-a2',
        decision: 'pass',
        details: 'alpha race',
        actor: 'security_analyst:a',
        source: 'local_event',
        duplicateAuditAction: 'cicd_local_event_replayed',
      });
    } finally {
      conn.db.prepare = origPrepare;
    }

    assert.equal(intercepted, true);
    assert.deepEqual(sameWsRaceOutcome, {
      status: 'duplicate',
      sameWorkspace: true,
      existingEventId: alphaEventId,
    });

    // Workspace B can independently create with the same idempotency key (no 409-vs-201 oracle)
    const httpBeta = await fetch(`${baseUrl}/api/cicd/events/local`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${betaToken}`,
      },
      body: JSON.stringify({
        policyId: 'pol-beta',
        eventType: 'pull_request',
        idempotencyKey: key,
      }),
    });
    assert.equal(httpBeta.status, 201);
    const betaBody = (await httpBeta.json()) as { event: { id: string } };
    assert.notEqual(betaBody.event.id, alphaEventId);
    assert.ok(!JSON.stringify(betaBody).includes(alphaEventId));

    // Same-workspace HTTP duplicate preserves existingEventId behavior
    const httpAlpha = await fetch(`${baseUrl}/api/cicd/events/local`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${alphaToken}`,
      },
      body: JSON.stringify({
        policyId: 'pol-alpha',
        eventType: 'pull_request',
        idempotencyKey: key,
      }),
    });
    assert.equal(httpAlpha.status, 409);
    const alphaBody = (await httpAlpha.json()) as { error: string; code: string };
    assert.equal(alphaBody.code, 'DUPLICATE_EVENT');
    assert.ok(alphaBody.error.includes(alphaEventId));
  });
});
