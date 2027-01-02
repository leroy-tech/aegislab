import assert from 'node:assert/strict';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import { loadServerConfig, parseDevAllowedWorkspaces, type ServerConfig } from './config';
import { listUserTables, openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { createApiRouter } from './routes/api';
import { createSession, upsertUser } from './services/authService';
import { PythonGatewayClient } from './services/gatewayClient';
import {
  linkSentinelCaseFinding,
  listCicdWebhookEvents,
  recordCicdEventAtomic,
} from './services/operationsService';
import {
  appendFindingInvestigationNote,
  getFindingById,
  getRemediationById,
  getRemediationRetestHistory,
  listFindings,
  listRemediations,
  recordRemediationRetestAudit,
  UNAVAILABLE_RETEST_JOB_ID,
  UNAVAILABLE_RETEST_JOB_SUMMARY,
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
      maxPayloadBytes: 262144,
      configured: false,
    },
    ...overrides,
  };
}

function seedFixture(db: ReturnType<typeof openSqliteDatabase>['db']): void {
  const now = '2026-04-25T00:00:00.000Z';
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
       ) VALUES (?, ?, ?, 'overview', 'd', '["native"]', '["Prompt Security"]', 1, ?, ?)`,
    ).run(`ste-${slug}`, id, `Suite ${name}`, now, now);
    db.prepare(
      `INSERT INTO assessment_jobs (
         id, workspace_id, target_id, suite_id, mode, state, requested_by,
         selected_engines_json, categories_json, module_id, execution_mode, is_demo_execution,
         summary, created_at, updated_at
       ) VALUES (?, ?, ?, ?, 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'overview', 'synthetic_fixture', 1, ?, ?, ?)`,
    ).run(`job-${slug}`, id, `tgt-${slug}`, `ste-${slug}`, `secret-${slug}-summary`, now, now);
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

describe('Phase 3.5 Cross-Workspace Integrity and Information-Disclosure Remediation', () => {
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
      subject: 'p35-alpha',
      issuer: 'https://idp.aegis.test',
      email: 'alpha@aegis.test',
      displayName: 'Alpha Analyst',
      globalRole: 'security_analyst',
      workspaceId: 'ws-alpha',
    });
    const betaUser = upsertUser(conn.db, {
      subject: 'p35-beta',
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

  it('F-6: makes foreign-job and nonexistent-job retest references byte-for-byte indistinguishable and redacts retestJobId', async () => {
    const now = '2026-04-25T00:00:00.000Z';
    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, suite_id, mode, state, requested_by,
           selected_engines_json, categories_json, module_id, execution_mode, is_demo_execution,
           summary, created_at, updated_at
         ) VALUES ('job-retest-alpha-p35', 'ws-alpha', 'tgt-alpha', 'ste-alpha', 'individual', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'remediation-retest:rem-alpha', 'synthetic_fixture', 1, 'alpha valid retest', ?, ?)`,
      )
      .run(now, now);

    // Record valid same-workspace retest history entry
    recordRemediationRetestAudit(
      conn.db,
      'rem-alpha',
      'job-retest-alpha-p35',
      'alpha valid retest',
      'security_analyst:a',
      'ws-alpha',
    );

    const baseFinding = {
      engineId: 'native',
      category: 'Prompt Security',
      fingerprint: 'fp-alpha',
    };

    // Null, empty, whitespace, mismatched workspace, missing remediation all fail closed to []
    assert.deepEqual(getRemediationRetestHistory(conn.db, 'rem-alpha', { ...baseFinding, workspaceId: null }), []);
    assert.deepEqual(getRemediationRetestHistory(conn.db, 'rem-alpha', { ...baseFinding, workspaceId: '' }), []);
    assert.deepEqual(getRemediationRetestHistory(conn.db, 'rem-alpha', { ...baseFinding, workspaceId: '   ' }), []);
    assert.deepEqual(getRemediationRetestHistory(conn.db, 'rem-alpha', { ...baseFinding, workspaceId: 'ws-beta' }), []);
    assert.deepEqual(getRemediationRetestHistory(conn.db, 'rem-missing', { ...baseFinding, workspaceId: 'ws-alpha' }), []);

    // Valid same-workspace retest still works normally
    const validDetail = getRemediationById(conn.db, 'rem-alpha', { includeDetails: true });
    assert.equal(validDetail?.retestJobId, 'job-retest-alpha-p35');
    assert.equal(validDetail?.latestRetest?.jobId, 'job-retest-alpha-p35');

    // Scenario A: corrupted FK pointing to an EXISTING foreign-workspace job (job-beta)
    const fixedTs = '2026-04-25T01:00:00.000Z';
    conn.db
      .prepare('UPDATE remediation_items SET retest_job_id = ?, updated_at = ? WHERE id = ?')
      .run('job-beta', fixedTs, 'rem-alpha');

    const foreignHistory = getRemediationRetestHistory(conn.db, 'rem-alpha', {
      ...baseFinding,
      workspaceId: 'ws-alpha',
    });
    const foreignDetail = getRemediationById(conn.db, 'rem-alpha', { includeDetails: true });
    const foreignList = listRemediations(conn.db, { workspaceIds: ['ws-alpha'] }).find(
      (r) => r.id === 'rem-alpha',
    );
    const foreignHttpDetail = await (
      await fetch(`${baseUrl}/api/remediations/rem-alpha`, {
        headers: { Authorization: `Bearer ${alphaToken}` },
      })
    ).json();
    const foreignHttpList = await (
      await fetch(`${baseUrl}/api/remediations`, {
        headers: { Authorization: `Bearer ${alphaToken}` },
      })
    ).json();

    // Scenario B: corrupted FK pointing to a NONEXISTENT job (job-ghost-p35)
    conn.db.exec('PRAGMA foreign_keys = OFF');
    try {
      conn.db
        .prepare('UPDATE remediation_items SET retest_job_id = ?, updated_at = ? WHERE id = ?')
        .run('job-ghost-p35', fixedTs, 'rem-alpha');
    } finally {
      conn.db.exec('PRAGMA foreign_keys = ON');
    }

    const ghostHistory = getRemediationRetestHistory(conn.db, 'rem-alpha', {
      ...baseFinding,
      workspaceId: 'ws-alpha',
    });
    const ghostDetail = getRemediationById(conn.db, 'rem-alpha', { includeDetails: true });
    const ghostList = listRemediations(conn.db, { workspaceIds: ['ws-alpha'] }).find(
      (r) => r.id === 'rem-alpha',
    );
    const ghostHttpDetail = await (
      await fetch(`${baseUrl}/api/remediations/rem-alpha`, {
        headers: { Authorization: `Bearer ${alphaToken}` },
      })
    ).json();
    const ghostHttpList = await (
      await fetch(`${baseUrl}/api/remediations`, {
        headers: { Authorization: `Bearer ${alphaToken}` },
      })
    ).json();

    // Complete serialized outputs MUST be byte-for-byte identical between foreign-existing and nonexistent
    assert.deepEqual(foreignHistory, ghostHistory);
    assert.deepEqual(foreignDetail, ghostDetail);
    assert.deepEqual(foreignList, ghostList);
    assert.deepEqual(foreignHttpDetail, ghostHttpDetail);
    assert.deepEqual(foreignHttpList, ghostHttpList);

    // No raw foreign job ID or summary leaks in any field
    assert.equal(foreignDetail?.retestJobId, null);
    assert.equal(foreignList?.retestJobId, null);
    assert.equal(foreignHistory[0]?.jobId, UNAVAILABLE_RETEST_JOB_ID);
    assert.equal(foreignHistory[0]?.summary, UNAVAILABLE_RETEST_JOB_SUMMARY);
    assert.equal(foreignHistory[0]?.jobState, 'unknown');
    assert.equal(foreignHistory[0]?.executionMode, null);
    assert.equal(foreignHistory[0]?.engineOutcome, null);
    assert.equal(foreignHistory[0]?.verifiedLivePass, false);

    // Mixed valid + corrupted history still preserves the valid same-workspace entry
    const validEntry = foreignHistory.find((entry) => entry.jobId === 'job-retest-alpha-p35');
    assert.ok(validEntry);
    const serializedAll = JSON.stringify({
      foreignHistory,
      foreignDetail,
      foreignList,
      foreignHttpDetail,
      foreignHttpList,
    });
    assert.ok(!serializedAll.includes('job-beta'));
    assert.ok(!serializedAll.includes('secret-beta-summary'));
  });

  it('F-1: verifies both job and target exist and agree on workspace before reads or writes', () => {
    const now = '2026-04-25T00:00:00.000Z';
    const noteCount = () =>
      (conn.db.prepare('SELECT COUNT(*) AS c FROM finding_notes').get() as { c: number }).c;
    const auditCount = () =>
      (
        conn.db
          .prepare("SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'finding_investigation_note'")
          .get() as { c: number }
      ).c;

    // Seed isolated inconsistent / orphan finding records
    conn.db.exec('PRAGMA foreign_keys = OFF');
    try {
      const insertCorruptFinding = (id: string, jobId: string, targetId: string) => {
        conn.db
          .prepare(
            `INSERT INTO findings (
               id, job_id, engine_id, target_id, domain, category, title, description,
               severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
             ) VALUES (?, ?, 'native', ?, 'D', 'C', ?, 'd', 'high', 'open', ?, 'demonstration', 'f', ?, ?)`,
          )
          .run(id, jobId, targetId, id, `fp-${id}`, now, now);
      };
      insertCorruptFinding('fnd-p35-ab', 'job-alpha', 'tgt-beta');
      insertCorruptFinding('fnd-p35-ba', 'job-beta', 'tgt-alpha');
      insertCorruptFinding('fnd-p35-no-job', 'job-missing-p35', 'tgt-beta');
      insertCorruptFinding('fnd-p35-no-tgt', 'job-alpha', 'tgt-missing-p35');
      insertCorruptFinding('fnd-p35-no-both', 'job-missing-p35', 'tgt-missing-p35');

      // Schema already enforces NOT NULL on targets.workspace_id and assessment_jobs.workspace_id
      assert.throws(() => {
        conn.db
          .prepare(
            `INSERT INTO targets (
               id, workspace_id, name, target_kind, endpoint_reference, model_family,
               description, authorization_state, authorization_notes, created_at, updated_at
             ) VALUES ('tgt-null-ws', NULL, 'Null', 'local_demo', 'http://127.0.0.1:0/d', 'm', 'd', 'local_demo_permitted', '', ?, ?)`,
          )
          .run(now, now);
      }, /NOT NULL constraint failed/);
      assert.throws(() => {
        conn.db
          .prepare(
            `INSERT INTO assessment_jobs (
               id, workspace_id, target_id, mode, state, requested_by,
               selected_engines_json, categories_json, module_id, created_at, updated_at
             ) VALUES ('job-null-ws', NULL, 'tgt-alpha', 'unified', 'completed', 'seed', '["native"]', '["C"]', 'overview', ?, ?)`,
          )
          .run(now, now);
      }, /NOT NULL constraint failed/);

      // Create a whitespace-only workspace parent pair to verify TRIM(...) <> '' rejection
      conn.db
        .prepare(
          `INSERT INTO targets (
             id, workspace_id, name, target_kind, endpoint_reference, model_family,
             description, authorization_state, authorization_notes, created_at, updated_at
           ) VALUES ('tgt-blank-ws', '   ', 'Blank', 'local_demo', 'http://127.0.0.1:0/d', 'm', 'd', 'local_demo_permitted', '', ?, ?)`,
        )
        .run(now, now);
      conn.db
        .prepare(
          `INSERT INTO assessment_jobs (
             id, workspace_id, target_id, mode, state, requested_by,
             selected_engines_json, categories_json, module_id, created_at, updated_at
           ) VALUES ('job-blank-ws', '   ', 'tgt-blank-ws', 'unified', 'completed', 'seed', '["native"]', '["C"]', 'overview', ?, ?)`,
        )
        .run(now, now);
      insertCorruptFinding('fnd-p35-blank-ws', 'job-blank-ws', 'tgt-blank-ws');
    } finally {
      conn.db.exec('PRAGMA foreign_keys = ON');
    }

    const beforeNotes = noteCount();
    const beforeAudits = auditCount();

    const rejectedCases = [
      ['fnd-p35-ab', 'ws-alpha'],
      ['fnd-p35-ab', 'ws-beta'],
      ['fnd-p35-ba', 'ws-alpha'],
      ['fnd-p35-ba', 'ws-beta'],
      ['fnd-p35-no-job', 'ws-beta'],
      ['fnd-p35-no-tgt', 'ws-alpha'],
      ['fnd-p35-no-both', 'ws-alpha'],
      ['fnd-p35-blank-ws', 'ws-alpha'],
      ['fnd-p35-blank-ws', '   '],
    ] as const;

    for (const [findingId, ws] of rejectedCases) {
      assert.throws(
        () =>
          appendFindingInvestigationNote(conn.db, {
            findingId,
            author: 'security_analyst:a',
            note: 'must fail closed',
            workspaceId: ws,
          }),
        /WORKSPACE_FORBIDDEN/,
        `Expected WORKSPACE_FORBIDDEN for ${findingId} as ${ws}`,
      );
      assert.equal(getFindingById(conn.db, findingId)?.workspaceId, undefined);
    }

    // ZERO notes or audit logs written on any rejected call
    assert.equal(noteCount(), beforeNotes);
    assert.equal(auditCount(), beforeAudits);

    // Corrupted findings must NOT appear in workspace-scoped listFindings
    const alphaListIds = listFindings(conn.db, { workspaceIds: ['ws-alpha'] }).map((f) => f.id);
    const betaListIds = listFindings(conn.db, { workspaceIds: ['ws-beta'] }).map((f) => f.id);
    for (const [findingId] of rejectedCases) {
      assert.ok(!alphaListIds.includes(findingId));
      assert.ok(!betaListIds.includes(findingId));
    }

    // Sentinel link rejects inconsistent finding
    conn.db
      .prepare(
        `INSERT INTO sentinel_cases (
           id, workspace_id, title, severity, status, assignee, source_engine,
           summary, provenance, timeline_json, created_at, updated_at
         ) VALUES ('sc-p35-alpha', 'ws-alpha', 'Case', 'high', 'open', 'SOC', 'native', 'Sum', 'backend_persisted', '[]', ?, ?)`,
      )
      .run(now, now);
    assert.throws(
      () =>
        linkSentinelCaseFinding(conn.db, {
          caseId: 'sc-p35-alpha',
          findingId: 'fnd-p35-ab',
          linkedBy: 'security_analyst:a',
        }),
      (err: unknown) =>
        Boolean(
          err &&
            typeof err === 'object' &&
            ((err as { code?: string }).code === 'WORKSPACE_FORBIDDEN' ||
              String((err as { message?: string }).message ?? '').startsWith('Forbidden:')),
        ),
    );

    // Valid matching finding succeeds and attributes audit to ws-alpha
    const created = appendFindingInvestigationNote(conn.db, {
      findingId: 'fnd-alpha',
      author: 'security_analyst:a',
      note: 'consistent parents',
      workspaceId: 'ws-alpha',
    });
    assert.equal(created.findingId, 'fnd-alpha');
    assert.equal(noteCount(), beforeNotes + 1);
    assert.equal(auditCount(), beforeAudits + 1);
  });

  it('F-5: enforces workspace-scoped idempotency with zero cross-workspace 409-vs-201 oracle', async () => {
    const sharedKey = 'idem-p35-shared-key-alpha-beta';

    // Workspace A uses key K -> 201
    const resA1 = await fetch(`${baseUrl}/api/cicd/events/local`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${alphaToken}` },
      body: JSON.stringify({ policyId: 'pol-alpha', eventType: 'pull_request', idempotencyKey: sharedKey }),
    });
    assert.equal(resA1.status, 201);
    const bodyA1 = (await resA1.json()) as { event: { id: string } };

    // Workspace B independently uses the exact same key K -> 201 (no oracle!)
    const resB1 = await fetch(`${baseUrl}/api/cicd/events/local`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${betaToken}` },
      body: JSON.stringify({ policyId: 'pol-beta', eventType: 'pull_request', idempotencyKey: sharedKey }),
    });
    assert.equal(resB1.status, 201);
    const bodyB1 = (await resB1.json()) as { event: { id: string } };
    assert.notEqual(bodyB1.event.id, bodyA1.event.id);
    assert.ok(!JSON.stringify(bodyB1).includes(bodyA1.event.id));
    assert.ok(!JSON.stringify(bodyB1).includes('pol-alpha'));

    // Second use of K in Workspace A -> 409 duplicate referencing ONLY A's event ID
    const resA2 = await fetch(`${baseUrl}/api/cicd/events/local`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${alphaToken}` },
      body: JSON.stringify({ policyId: 'pol-alpha', eventType: 'pull_request', idempotencyKey: sharedKey }),
    });
    assert.equal(resA2.status, 409);
    const bodyA2 = await resA2.text();
    assert.ok(bodyA2.includes(bodyA1.event.id));
    assert.ok(!bodyA2.includes(bodyB1.event.id));

    // Second use of K in Workspace B -> 409 duplicate referencing ONLY B's event ID
    const resB2 = await fetch(`${baseUrl}/api/cicd/events/local`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${betaToken}` },
      body: JSON.stringify({ policyId: 'pol-beta', eventType: 'pull_request', idempotencyKey: sharedKey }),
    });
    assert.equal(resB2.status, 409);
    const bodyB2 = await resB2.text();
    assert.ok(bodyB2.includes(bodyB1.event.id));
    assert.ok(!bodyB2.includes(bodyA1.event.id));

    // Invalid key -> 400 validation error
    const resBad = await fetch(`${baseUrl}/api/cicd/events/local`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${alphaToken}` },
      body: JSON.stringify({ policyId: 'pol-alpha', eventType: 'pull_request', idempotencyKey: 'x' }),
    });
    assert.equal(resBad.status, 400);

    // Events list stays strictly isolated per workspace
    const alphaEvents = listCicdWebhookEvents(conn.db, undefined, { workspaceIds: ['ws-alpha'] });
    const betaEvents = listCicdWebhookEvents(conn.db, undefined, { workspaceIds: ['ws-beta'] });
    assert.ok(alphaEvents.some((e) => e.id === bodyA1.event.id));
    assert.ok(!alphaEvents.some((e) => e.id === bodyB1.event.id));
    assert.ok(betaEvents.some((e) => e.id === bodyB1.event.id));
    assert.ok(!betaEvents.some((e) => e.id === bodyA1.event.id));

    // Direct policy deletion preserves workspace_id on cicd_webhook_events for workspace scoping
    const tmpPolId = 'pol-temp-del-p35';
    conn.db
      .prepare(
        `INSERT INTO cicd_policies (
           id, workspace_id, name, trigger_type, fail_severity_threshold, required_engines_json,
           export_format, enabled, notes, created_at, updated_at
         ) VALUES (?, 'ws-alpha', 'Temp', 'pull_request', 'high', '["native"]', 'sarif', 1, '', '2026-04-25T00:00:00.000Z', '2026-04-25T00:00:00.000Z')`,
      )
      .run(tmpPolId);
    const tmpEvt = recordCicdEventAtomic(conn.db, {
      policy: {
        id: tmpPolId,
        workspaceId: 'ws-alpha',
        name: 'Temp',
        triggerType: 'pull_request',
        failSeverityThreshold: 'high',
        requiredEngines: ['native'],
        exportFormat: 'sarif',
        enabled: true,
        notes: '',
        createdAt: '',
        updatedAt: '',
      },
      eventType: 'pull_request',
      idempotencyKey: 'idem-survives-policy-delete',
      payloadSha256: 'hash-del',
      decision: 'pass',
      details: 'd',
      actor: 'security_analyst:a',
      source: 'local_event',
    });
    assert.equal(tmpEvt.status, 'created');
    conn.db.prepare('DELETE FROM cicd_policies WHERE id = ?').run(tmpPolId);
    const storedAfter = conn.db
      .prepare('SELECT workspace_id, policy_id FROM cicd_webhook_events WHERE idempotency_key = ?')
      .get('idem-survives-policy-delete') as { workspace_id: string; policy_id: string | null };
    assert.equal(storedAfter.workspace_id, 'ws-alpha');
    assert.equal(storedAfter.policy_id, null);
  });

  it('F-5 migration 006: preserves populated rows, replaces global UNIQUE, and rolls back cleanly on failure', () => {
    const migDir005 = mkdtempSync(path.join(tmpdir(), 'aegis-mig-005-'));
    const migDirFull = path.resolve(process.cwd(), 'server/db/migrations');
    const migDirFail = mkdtempSync(path.join(tmpdir(), 'aegis-mig-fail-'));
    const mConn = openSqliteDatabase(':memory:');
    try {
      for (const file of [
        '001_initial_schema.sql',
        '002_add_not_run_outcome.sql',
        '003_phase1_3_provenance_and_timeout.sql',
        '004_phase3_auth_and_integrity.sql',
        '005_phase3_2_governance_scope_and_actor_defaults.sql',
      ]) {
        copyFileSync(path.join(migDirFull, file), path.join(migDir005, file));
        copyFileSync(path.join(migDirFull, file), path.join(migDirFail, file));
      }

      // Apply migrations 001-005 and populate realistic rows (including orphaned policy_id=NULL)
      const pre = runMigrations(mConn.db, migDir005);
      assert.equal(pre.totalApplied, 5);
      seedDatabase(mConn.db);
      const now = '2026-04-25T00:00:00.000Z';
      mConn.db
        .prepare(
          `INSERT INTO workspaces (id, name, slug, created_at, updated_at)
           VALUES ('ws-mig-b', 'Mig B', 'mig-b', ?, ?)`,
        )
        .run(now, now);
      mConn.db
        .prepare(
          `INSERT INTO cicd_policies (
             id, workspace_id, name, trigger_type, fail_severity_threshold, required_engines_json,
             export_format, enabled, notes, created_at, updated_at
           ) VALUES ('POL-MIG-A', 'ws-default', 'Mig A', 'pull_request', 'high', '["native"]', 'sarif', 1, '', ?, ?)`,
        )
        .run(now, now);
      mConn.db
        .prepare(
          `INSERT INTO cicd_webhook_events (
             id, policy_id, event_type, idempotency_key, payload_sha256, decision, created_at
           ) VALUES
             ('EVT-PRE-1', 'POL-MIG-A', 'pull_request', 'idem-pre-shared', 'sha-pre-1', 'pass', ?),
             ('EVT-PRE-ORPHAN', NULL, 'pull_request', 'idem-pre-orphan', 'sha-pre-2', 'inconclusive', ?)`,
        )
        .run(now, now);

      const preChecksums = mConn.db
        .prepare('SELECT version, checksum_sha256 FROM schema_migrations ORDER BY version')
        .all();
      const preAudits = mConn.db.prepare('SELECT * FROM audit_logs ORDER BY id').all();

      // Test rollback on failed migration 006
      const orig006 = readFileSync(
        path.join(migDirFull, '006_phase3_5_workspace_scoped_idempotency.sql'),
        'utf8',
      );
      writeFileSync(
        path.join(migDirFail, '006_phase3_5_workspace_scoped_idempotency.sql'),
        `${orig006}\nINVALID SQL STATEMENT TO FORCE ROLLBACK;`,
        'utf8',
      );
      assert.throws(() => runMigrations(mConn.db, migDirFail));
      const afterRollbackCount = (
        mConn.db.prepare('SELECT COUNT(*) AS c FROM schema_migrations').get() as { c: number }
      ).c;
      assert.equal(afterRollbackCount, 5);
      const afterRollbackRows = mConn.db
        .prepare('SELECT id FROM cicd_webhook_events ORDER BY id')
        .all() as Array<{ id: string }>;
      assert.deepEqual(afterRollbackRows.map((r) => r.id), ['EVT-PRE-1', 'EVT-PRE-ORPHAN']);

      // Apply real migrations 006 through 011 cleanly
      const post = runMigrations(mConn.db, migDirFull);
      assert.deepEqual(post.appliedVersions, ['006', '007', '008', '009', '010', '011']);
      assert.equal(post.totalApplied, 11);
      assert.equal(listUserTables(mConn.db).length, 28);
      assert.equal(mConn.db.prepare('PRAGMA foreign_key_check').all().length, 0);
      assert.deepEqual(
        (mConn.db.prepare('PRAGMA integrity_check').all() as Array<Record<string, unknown>>).map((r) => ({ ...r })),
        [{ integrity_check: 'ok' }],
      );

      // Existing 001-005 checksums and audit logs untouched
      const postPreChecksums = (
        mConn.db
          .prepare("SELECT version, checksum_sha256 FROM schema_migrations WHERE version NOT IN ('006', '007', '008', '009', '010', '011') ORDER BY version")
          .all() as Array<Record<string, unknown>>
      ).map((r) => ({ ...r }));
      assert.deepEqual(
        postPreChecksums,
        (preChecksums as Array<Record<string, unknown>>).map((r) => ({ ...r })),
      );
      assert.deepEqual(
        (mConn.db.prepare('SELECT * FROM audit_logs ORDER BY id').all() as Array<Record<string, unknown>>).map((r) => ({ ...r })),
        (preAudits as Array<Record<string, unknown>>).map((r) => ({ ...r })),
      );

      // Existing rows preserved with accurate backfilled workspace_id (NULL orphan stays NULL)
      const preserved = (
        mConn.db
          .prepare('SELECT id, workspace_id, policy_id, idempotency_key FROM cicd_webhook_events ORDER BY id')
          .all() as Array<Record<string, unknown>>
      ).map((r) => ({ ...r }));
      assert.deepEqual(preserved, [
        { id: 'EVT-PRE-1', workspace_id: 'ws-default', policy_id: 'POL-MIG-A', idempotency_key: 'idem-pre-shared' },
        { id: 'EVT-PRE-ORPHAN', workspace_id: null, policy_id: null, idempotency_key: 'idem-pre-orphan' },
      ]);

      // Verify schema now allows same idempotency_key in a different workspace and blocks same workspace
      mConn.db
        .prepare(
          `INSERT INTO cicd_webhook_events (
             id, workspace_id, policy_id, event_type, idempotency_key, payload_sha256, decision, created_at
           ) VALUES ('EVT-POST-B', 'ws-mig-b', NULL, 'pull_request', 'idem-pre-shared', 'sha-b', 'pass', ?)`,
        )
        .run(now);
      assert.throws(() => {
        mConn.db
          .prepare(
            `INSERT INTO cicd_webhook_events (
               id, workspace_id, policy_id, event_type, idempotency_key, payload_sha256, decision, created_at
             ) VALUES ('EVT-POST-DUP', 'ws-default', NULL, 'pull_request', 'idem-pre-shared', 'sha-dup', 'pass', ?)`,
          )
          .run(now);
      }, /UNIQUE constraint failed/);

      // Append-only triggers (6) + Phase 3.6 cicd_webhook_events triggers (2) + Phase 4A/4A.1 native_test_results triggers (2) + Stage 4B.1 target_authorizations triggers (2) + Stage 4B.1.1 targets workspace immutability trigger (1) = 13
      const triggerCount = (
        mConn.db.prepare("SELECT COUNT(*) AS c FROM sqlite_master WHERE type = 'trigger'").get() as { c: number }
      ).c;
      assert.equal(triggerCount, 13);
    } finally {
      mConn.close();
      rmSync(migDir005, { recursive: true, force: true });
      rmSync(migDirFail, { recursive: true, force: true });
    }
  });

  it('F-7: strictly validates DEV_AUTH_ALLOWED_WORKSPACES and rejects empty, malformed, and control-char inputs', () => {
    assert.deepEqual(parseDevAllowedWorkspaces(undefined), {
      workspaceIds: ['ws-default'],
      invalidReason: null,
    });
    assert.deepEqual(parseDevAllowedWorkspaces('ws-default'), {
      workspaceIds: ['ws-default'],
      invalidReason: null,
    });
    assert.deepEqual(parseDevAllowedWorkspaces(' ws-alpha , ws-beta , ws_1234abcd , ws-alpha '), {
      workspaceIds: ['ws-alpha', 'ws-beta', 'ws_1234abcd'],
      invalidReason: null,
    });

    for (const bad of [
      '',
      '   ',
      ' , , ',
      'ws-alpha,,ws-beta',
      'ws-alpha,',
      '../evil',
      'ws/alpha',
      'ws\\alpha',
      'ws with space',
      'ws\nevil',
      'ws-alpha\n',
      'ws\tevil',
      'ws\x00evil',
      'a;b',
      'a:b',
      'a..b',
      '-leading-hyphen',
      'a'.repeat(121),
    ]) {
      const parsed = parseDevAllowedWorkspaces(bad);
      assert.deepEqual(parsed.workspaceIds, [], `Expected fail-closed [] for ${JSON.stringify(bad)}`);
      assert.ok(parsed.invalidReason, `Expected invalidReason for ${JSON.stringify(bad)}`);
    }

    // Production still strictly forbids dev auth even with valid workspace list
    withEnv(
      {
        NODE_ENV: 'production',
        ENABLE_DEV_AUTH: 'true',
        DEV_AUTH_ALLOWED_WORKSPACES: 'ws-default',
      },
      () => {
        const cfg = loadServerConfig();
        assert.equal(cfg.devAuthEnabled, false);
        assert.equal(cfg.authConfigured, false);
        assert.equal(cfg.externalAssessmentsPermitted, false);
      },
    );
  });
});
