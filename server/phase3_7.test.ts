import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import type { Server } from 'node:http';
import express from 'express';
import { openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import type { ServerConfig } from './config';
import { createApiRouter } from './routes/api';
import { PythonGatewayClient } from './services/gatewayClient';
import { createDevLocalSession } from './services/authService';
import {
  appendResearchExperimentNote,
  getResearchExperimentById,
  getSentinelCaseById,
  listResearchExperiments,
} from './services/operationsService';
import {
  getRemediationById,
  listRemediations,
  parseAuditJobIdReferences,
  recordRemediationRetestAudit,
  UNAVAILABLE_RETEST_JOB_ID,
  UNAVAILABLE_RETEST_JOB_SUMMARY,
} from './services/remediationService';

type SqliteConnection = ReturnType<typeof openSqliteDatabase>;

function createTestConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  return {
    port: 0,
    host: '127.0.0.1',
    isProduction: false,
    trustProxy: false,
    trustProxyInvalidReason: null,
    sqliteDbPath: ':memory:',
    pythonGatewayUrl: null,
    pythonGatewayToken: null,
    allowedOrigins: [],
    authConfigured: false,
    authEnforced: true,
    devAuthEnabled: true,
    devAuthAllowedWorkspaceIds: ['ws-alpha', 'ws-beta'],
    oidcPartialConfigured: false,
    webhookInvalidConfigReason: null,
    configWarnings: [],
    configFatalErrors: [],
    sessionTtlMinutes: 60,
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
    externalAssessmentsPermitted: false,
    ...overrides,
  };
}

function seedTwoWorkspaces(conn: SqliteConnection) {
  const now = '2026-06-01T00:00:00.000Z';
  conn.db
    .prepare(
      `INSERT INTO workspaces (id, name, slug, created_at, updated_at)
       VALUES
         ('ws-alpha', 'Alpha', 'alpha', ?, ?),
         ('ws-beta', 'Beta', 'beta', ?, ?)`,
    )
    .run(now, now, now, now);
  conn.db
    .prepare(
      `INSERT INTO targets (
         id, workspace_id, name, target_kind, endpoint_reference, model_family,
         description, authorization_state, authorization_notes, created_at, updated_at
       ) VALUES
         ('tgt-alpha', 'ws-alpha', 'Alpha Target', 'local_demo', 'http://127.0.0.1:0/a', 'demo', 'a', 'local_demo_permitted', '', ?, ?),
         ('tgt-beta', 'ws-beta', 'Beta Target', 'local_demo', 'http://127.0.0.1:0/b', 'demo', 'b', 'local_demo_permitted', '', ?, ?)`,
    )
    .run(now, now, now, now);
  conn.db
    .prepare(
      `INSERT INTO assessment_jobs (
         id, workspace_id, target_id, mode, state, requested_by,
         selected_engines_json, categories_json, module_id, execution_mode, is_demo_execution,
         summary, created_at, updated_at
       ) VALUES
         ('job-alpha', 'ws-alpha', 'tgt-alpha', 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'overview', 'synthetic_fixture', 1, 'alpha-summary', ?, ?),
         ('job-alpha-2', 'ws-alpha', 'tgt-alpha', 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'overview', 'synthetic_fixture', 1, 'alpha-summary-2', ?, ?),
         ('job-alpha.v2', 'ws-alpha', 'tgt-alpha', 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'overview', 'synthetic_fixture', 1, 'alpha-dot-summary', ?, ?),
         ('job-alpha(1)', 'ws-alpha', 'tgt-alpha', 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'overview', 'synthetic_fixture', 1, 'alpha-paren-summary', ?, ?),
         ('job-beta', 'ws-beta', 'tgt-beta', 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'overview', 'synthetic_fixture', 1, 'secret-beta-summary', ?, ?)`,
    )
    .run(now, now, now, now, now, now, now, now, now, now);
  conn.db
    .prepare(
      `INSERT INTO findings (
         id, job_id, engine_id, target_id, domain, category, title, description,
         severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
       ) VALUES
         ('fnd-alpha', 'job-alpha', 'native', 'tgt-alpha', 'Prompt Security', 'Prompt Security', 'Alpha Finding', 'desc', 'high', 'open', 'fp-alpha', 'demonstration', 'fix', ?, ?),
         ('fnd-beta', 'job-beta', 'native', 'tgt-beta', 'Prompt Security', 'Prompt Security', 'Beta Finding', 'secret beta desc', 'critical', 'open', 'fp-beta', 'demonstration', 'fix', ?, ?)`,
    )
    .run(now, now, now, now);
  conn.db
    .prepare(
      `INSERT INTO remediation_items (
         id, finding_id, owner, priority, status, mitigation_notes, retest_job_id, created_at, updated_at
       ) VALUES
         ('rem-alpha', 'fnd-alpha', 'owner-a', 'high', 'awaiting_retest', 'notes', NULL, ?, ?)`,
    )
    .run(now, now);
  conn.db
    .prepare(
      `INSERT INTO research_experiments (
         id, workspace_id, title, hypothesis, target_category, engines_planned_json,
         status, dataset_ref, provenance, created_at, updated_at
       ) VALUES
         ('exp-alpha', 'ws-alpha', 'Alpha Exp', 'Alpha hyp', 'Prompt Security', '["native"]', 'draft', 'ds-a', 'backend_persisted', ?, ?),
         ('exp-beta', 'ws-beta', 'Beta Exp', 'Beta hyp', 'Prompt Security', '["native"]', 'draft', 'ds-b', 'backend_persisted', ?, ?)`,
    )
    .run(now, now, now, now);
  conn.db
    .prepare(
      `INSERT INTO sentinel_cases (
         id, workspace_id, title, severity, status, assignee, source_engine,
         summary, linked_finding_id, provenance, timeline_json, created_at, updated_at
       ) VALUES
         ('sen-alpha', 'ws-alpha', 'Alpha Case', 'high', 'open', 'analyst-a', 'native', 'summary-a', NULL, 'backend_persisted', '[]', ?, ?)`,
    )
    .run(now, now);
}

describe('Phase 3.7 Targeted Residual Security Hardening', () => {
  let conn: SqliteConnection;
  let server: Server;
  let baseUrl: string;
  let alphaToken: string;

  beforeEach(async () => {
    conn = openSqliteDatabase(':memory:');
    runMigrations(conn.db);
    seedDatabase(conn.db);
    seedTwoWorkspaces(conn);

    const config = createTestConfig();
    alphaToken = createDevLocalSession(conn.db, config, {
      email: 'alpha-p37@test.local',
      displayName: 'Alpha P37',
      role: 'security_analyst',
      workspaceId: 'ws-alpha',
    }).rawToken;

    const app = express();
    app.use(express.json());
    const gateway = new PythonGatewayClient(config);
    app.use('/api', createApiRouter(conn.db, config, gateway));
    server = app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => server.once('listening', resolve));
    const addr = server.address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}/api`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    conn.close();
  });

  describe('Finding 1 — Research experiment & Sentinel audit-log workspace isolation', () => {
    it('returns only verified same-workspace audit notes and excludes foreign, NULL, empty, and whitespace audit entries', async () => {
      const now = '2026-06-01T00:01:00.000Z';
      appendResearchExperimentNote(conn.db, {
        experimentId: 'exp-alpha',
        author: 'security_analyst:a',
        note: 'RELATIONAL-NOTE-ALPHA',
        workspaceId: 'ws-alpha',
      });

      const insertAudit = conn.db.prepare(
        `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
         VALUES (?, ?, ?, 'research_experiment_note', 'research_experiment', 'exp-alpha', ?, ?)`,
      );
      insertAudit.run('aud-exp-same', 'ws-alpha', 'legacy-a', 'LEGACY-AUDIT-ALPHA', now);
      insertAudit.run('aud-exp-foreign', 'ws-beta', 'mallory', 'SECRET-FOREIGN-BETA-NOTE', now);
      insertAudit.run('aud-exp-null', null, 'legacy-null', 'LEGACY-NULL-WS-NOTE', now);
      conn.db.exec('PRAGMA foreign_keys = OFF');
      try {
        insertAudit.run('aud-exp-empty', '', 'legacy-empty', 'LEGACY-EMPTY-WS-NOTE', now);
        insertAudit.run('aud-exp-space', '   \t ', 'legacy-space', 'LEGACY-SPACE-WS-NOTE', now);
      } finally {
        conn.db.exec('PRAGMA foreign_keys = ON');
      }

      const expDirect = getResearchExperimentById(conn.db, 'exp-alpha');
      assert.ok(expDirect);
      const directNotes = (expDirect.notes ?? []).map((n) => n.note);
      assert.ok(directNotes.includes('RELATIONAL-NOTE-ALPHA'));
      assert.ok(directNotes.includes('LEGACY-AUDIT-ALPHA'));
      assert.ok(!directNotes.includes('SECRET-FOREIGN-BETA-NOTE'));
      assert.ok(!directNotes.includes('LEGACY-NULL-WS-NOTE'));
      assert.ok(!directNotes.includes('LEGACY-EMPTY-WS-NOTE'));
      assert.ok(!directNotes.includes('LEGACY-SPACE-WS-NOTE'));

      const res = await fetch(`${baseUrl}/research/experiments/exp-alpha`, {
        headers: { Authorization: `Bearer ${alphaToken}` },
      });
      assert.equal(res.status, 200);
      const body = (await res.json()) as { experiment: { notes: Array<{ note: string }> } };
      const httpNotes = body.experiment.notes.map((n) => n.note);
      assert.deepEqual(httpNotes, directNotes);

      const betaRes = await fetch(`${baseUrl}/research/experiments/exp-beta`, {
        headers: { Authorization: `Bearer ${alphaToken}` },
      });
      assert.equal(betaRes.status, 403);
    });

    it('excludes foreign and NULL audit job-link entries and fails closed for corrupted/orphaned experiment ownership', async () => {
      const now = '2026-06-01T00:02:00.000Z';
      const insertLinkAudit = conn.db.prepare(
        `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
         VALUES (?, ?, ?, 'research_experiment_job_linked', 'research_experiment', 'exp-alpha', ?, ?)`,
      );
      insertLinkAudit.run('aud-lnk-same', 'ws-alpha', 'legacy-a', 'jobId=job-alpha linked', now);
      insertLinkAudit.run('aud-lnk-for', 'ws-beta', 'mallory', 'jobId=job-beta linked', now);
      insertLinkAudit.run('aud-lnk-null', null, 'legacy', 'jobId=job-alpha-2 linked', now);

      const exp = getResearchExperimentById(conn.db, 'exp-alpha');
      assert.deepEqual(exp?.linkedJobIds, ['job-alpha']);

      // Seed corrupted experiments (empty / whitespace / orphaned workspace)
      conn.db.exec('PRAGMA foreign_keys = OFF');
      try {
        const insExp = conn.db.prepare(
          `INSERT INTO research_experiments (
             id, workspace_id, title, hypothesis, target_category, engines_planned_json,
             status, dataset_ref, provenance, created_at, updated_at
           ) VALUES (?, ?, 'Corrupt', 'h', 'Prompt Security', '["native"]', 'draft', 'ds', 'backend_persisted', ?, ?)`,
        );
        insExp.run('exp-empty-ws', '', now, now);
        insExp.run('exp-space-ws', '   ', now, now);
        conn.db
          .prepare(
            `INSERT INTO research_experiment_notes (id, experiment_id, author, note, created_at)
             VALUES ('rn-corrupt', 'exp-empty-ws', 'x', 'SHOULD-NOT-LEAK', ?)`,
          )
          .run(now);
        conn.db
          .prepare(
            `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
             VALUES ('aud-corrupt-exp', '', 'x', 'research_experiment_note', 'research_experiment', 'exp-empty-ws', 'CORRUPT-AUDIT-LEAK', ?)`,
          )
          .run(now);
      } finally {
        conn.db.exec('PRAGMA foreign_keys = ON');
      }

      const emptyDirect = getResearchExperimentById(conn.db, 'exp-empty-ws');
      assert.equal(emptyDirect?.workspaceId, '');
      assert.deepEqual(emptyDirect?.notes, []);
      assert.deepEqual(emptyDirect?.linkedJobIds, []);
      assert.deepEqual(emptyDirect?.linkedJobs, []);

      const spaceDirect = getResearchExperimentById(conn.db, 'exp-space-ws');
      assert.equal(spaceDirect?.workspaceId, '');
      assert.deepEqual(spaceDirect?.notes, []);
      assert.deepEqual(spaceDirect?.linkedJobIds, []);

      assert.equal(listResearchExperiments(conn.db, { workspaceIds: ['', '   '] }).length, 0);
      assert.equal(getResearchExperimentById(conn.db, 'exp-does-not-exist'), null);

      // Even with authEnforced=false, corrupted experiment routes fail closed with 403.
      const unauthApp = express();
      unauthApp.use(express.json());
      const unauthCfg = createTestConfig({ authEnforced: false, devAuthEnabled: false });
      unauthApp.use('/api', createApiRouter(conn.db, unauthCfg, new PythonGatewayClient(unauthCfg)));
      const unauthServer = unauthApp.listen(0, '127.0.0.1');
      await new Promise<void>((resolve) => unauthServer.once('listening', resolve));
      try {
        const port = (unauthServer.address() as { port: number }).port;
        for (const id of ['exp-empty-ws', 'exp-space-ws']) {
          const getRes = await fetch(`http://127.0.0.1:${port}/api/research/experiments/${id}`);
          assert.equal(getRes.status, 403);
          const getBody = (await getRes.json()) as { code: string };
          assert.equal(getBody.code, 'WORKSPACE_FORBIDDEN');

          const noteRes = await fetch(`http://127.0.0.1:${port}/api/research/experiments/${id}/notes`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ author: 'tester', note: 'blocked' }),
          });
          assert.equal(noteRes.status, 403);
        }
      } finally {
        await new Promise<void>((resolve) => unauthServer.close(() => resolve()));
      }
    });

    it('also scopes sentinel_case audit-log finding links to the verified case workspace', () => {
      const now = '2026-06-01T00:03:00.000Z';
      const ins = conn.db.prepare(
        `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
         VALUES (?, ?, 'legacy', 'sentinel_finding_linked', 'sentinel_case', 'sen-alpha', ?, ?)`,
      );
      ins.run('aud-sen-same', 'ws-alpha', 'findingId=fnd-alpha', now);
      ins.run('aud-sen-foreign', 'ws-beta', 'findingId=fnd-beta', now);
      ins.run('aud-sen-null', null, 'findingId=fnd-beta', now);

      const sc = getSentinelCaseById(conn.db, 'sen-alpha');
      assert.deepEqual(sc?.linkedFindingIds, ['fnd-alpha']);
      assert.equal(sc?.linkedFindingId, 'fnd-alpha');
    });
  });

  describe('Finding 2 — Unified, case-insensitive audit-detail jobId parser and redactor', () => {
    const fixedTs = '2026-06-01T00:10:00.000Z';

    const buildRemediationSnapshot = (
      auditDetails: string,
      auditAction: string = 'remediation_retest_requested',
      fkJobId: string | null = null,
    ) => {
      const c = openSqliteDatabase(':memory:');
      try {
        runMigrations(c.db);
        seedDatabase(c.db);
        seedTwoWorkspaces(c);
        if (fkJobId !== null) {
          c.db.exec('PRAGMA foreign_keys = OFF');
          try {
            c.db
              .prepare('UPDATE remediation_items SET retest_job_id = ?, updated_at = ? WHERE id = ?')
              .run(fkJobId, fixedTs, 'rem-alpha');
          } finally {
            c.db.exec('PRAGMA foreign_keys = ON');
          }
        }
        c.db
          .prepare(
            `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
             VALUES ('aud-p37-cmp', 'ws-alpha', 'legacy', ?, 'remediation_item', 'rem-alpha', ?, ?)`,
          )
          .run(auditAction, auditDetails, fixedTs);
        return {
          detail: getRemediationById(c.db, 'rem-alpha', { includeDetails: true }),
          list: listRemediations(c.db, { workspaceIds: ['ws-alpha'] }),
        };
      } finally {
        c.close();
      }
    };

    it('blocks all non-canonical bypass variants identically for foreign vs nonexistent jobs across actions', () => {
      const makeVariants = (id: string): Array<[string, string]> => [
        ['canonical', `jobId=${id}; note`],
        ['uppercase', `JOBID=${id}; note`],
        ['lowercase', `jobid=${id}; note`],
        ['mixed-case', `JoBiD=${id}; note`],
        ['snake-case', `job_id=${id}; note`],
        ['kebab-case', `job-id: ${id}; note`],
        ['spaced-key', `job id = ${id}; note`],
        ['spaces-around-eq', `jobId = ${id}; note`],
        ['colon-sep', `jobId: ${id}; note`],
        ['newline-after-eq', `jobId=\n${id}`],
        ['tab-after-eq', `jobId=\t${id}`],
        ['crlf-after-eq', `jobId=\r\n${id}`],
        ['double-eq', `jobId==${id}; note`],
        ['colon-eq', `jobId:=${id}; note`],
        ['fullwidth-eq', `jobId\uff1d${id}; note`],
        ['fullwidth-colon', `jobId\uff1a${id}; note`],
        ['json-quoted', `{"jobId":"${id}"}`],
        ['single-quoted', `jobId='${id}'; note`],
        ['unmatched-quote', `jobId="${id}`],
        ['quoted-with-space', `jobId="job-alpha ${id}"`],
        ['empty-then-foreign', `jobId=; ${id}`],
        ['prefixed-key', `retest_job_id=${id}; note`],
        ['mixed-valid-then-foreign', `jobId=job-alpha; jobId=${id}; note`],
        ['mixed-valid-then-foreign-upper', `jobId=job-alpha; JOBID=${id}; note`],
        ['mixed-valid-then-foreign-colon', `jobId=job-alpha; jobId: ${id}; note`],
      ];

      const foreignVariants = makeVariants('job-beta');
      const ghostVariants = makeVariants('job-ghost-p37');

      for (const action of ['remediation_retest_requested', 'remediation_updated']) {
        for (let i = 0; i < foreignVariants.length; i += 1) {
          const [label, foreignText] = foreignVariants[i];
          const [, ghostText] = ghostVariants[i];
          const foreignSnap = buildRemediationSnapshot(foreignText, action);
          const ghostSnap = buildRemediationSnapshot(ghostText, action);

          assert.equal(
            foreignSnap.detail?.auditEvents?.[0]?.details,
            UNAVAILABLE_RETEST_JOB_SUMMARY,
            `Expected redaction for [${action}] ${label}: ${JSON.stringify(foreignText)}`,
          );
          assert.deepEqual(
            foreignSnap.detail,
            ghostSnap.detail,
            `Foreign vs nonexistent detail mismatch for [${action}] ${label}`,
          );
          assert.deepEqual(
            foreignSnap.list,
            ghostSnap.list,
            `Foreign vs nonexistent list mismatch for [${action}] ${label}`,
          );

          const serialized = JSON.stringify(foreignSnap);
          assert.ok(!serialized.includes('job-beta'), `Leaked job-beta for [${action}] ${label}`);
          assert.ok(!serialized.includes('secret-beta-summary'), `Leaked beta summary for [${action}] ${label}`);

          if (action === 'remediation_retest_requested') {
            assert.equal(foreignSnap.detail?.retestHistory?.length, 1);
            assert.equal(foreignSnap.detail?.retestHistory?.[0]?.jobId, UNAVAILABLE_RETEST_JOB_ID);
            assert.equal(foreignSnap.detail?.retestHistory?.[0]?.summary, UNAVAILABLE_RETEST_JOB_SUMMARY);
          }
        }
      }
    });

    it('preserves valid same-workspace job IDs with adjacent/internal punctuation and multiple valid references', () => {
      const preservedCases: Array<[string, string[]]> = [
        ['jobId=job-alpha. valid', ['job-alpha']],
        ['jobId=job-alpha, valid', ['job-alpha']],
        ['jobId=job-alpha; valid', ['job-alpha']],
        ['jobId=job-alpha: valid', ['job-alpha']],
        ['jobId=job-alpha! valid', ['job-alpha']],
        ['jobId=job-alpha? valid', ['job-alpha']],
        ['(jobId=job-alpha)', ['job-alpha']],
        ['jobId="job-alpha"; valid', ['job-alpha']],
        ["jobId='job-alpha'; valid", ['job-alpha']],
        ['jobId=job-alpha.v2; valid', ['job-alpha.v2']],
        ['jobId=job-alpha.v2. valid', ['job-alpha.v2']],
        ['jobId=job-alpha(1); valid', ['job-alpha(1)']],
        ['jobId=job-alpha; jobId=job-alpha-2; both valid', ['job-alpha', 'job-alpha-2']],
        ['jobId=job-alpha; JOBID=job-alpha; duplicate valid', ['job-alpha']],
      ];

      for (const [details, expectedJobIds] of preservedCases) {
        const snap = buildRemediationSnapshot(details, 'remediation_retest_requested');
        assert.equal(
          snap.detail?.auditEvents?.[0]?.details,
          details,
          `Unexpected over-redaction for: ${details}`,
        );
        const actualJobIds = (snap.detail?.retestHistory ?? []).map((h) => h.jobId);
        assert.deepEqual(
          actualJobIds,
          expectedJobIds,
          `History extraction mismatch for: ${details}`,
        );
      }

      // Valid followed by empty reference must fail closed.
      const validThenEmpty = buildRemediationSnapshot('jobId=job-alpha; jobId=', 'remediation_retest_requested');
      assert.equal(validThenEmpty.detail?.auditEvents?.[0]?.details, UNAVAILABLE_RETEST_JOB_SUMMARY);
      assert.equal(validThenEmpty.detail?.retestHistory?.length, 1);
      assert.equal(validThenEmpty.detail?.retestHistory?.[0]?.jobId, UNAVAILABLE_RETEST_JOB_ID);

      // Tokenless legacy retest request must fail closed consistently in BOTH auditEvents and retestHistory.
      const tokenlessRetest = buildRemediationSnapshot('legacy note without reference', 'remediation_retest_requested');
      assert.equal(tokenlessRetest.detail?.auditEvents?.[0]?.details, UNAVAILABLE_RETEST_JOB_SUMMARY);
      assert.equal(tokenlessRetest.detail?.retestHistory?.length, 1);
      assert.equal(tokenlessRetest.detail?.retestHistory?.[0]?.jobId, UNAVAILABLE_RETEST_JOB_ID);

      // Benign prose on non-retest action without separator must NOT be over-redacted.
      const benignProse = buildRemediationSnapshot('Updated job ID mapping note', 'remediation_updated');
      assert.equal(benignProse.detail?.auditEvents?.[0]?.details, 'Updated job ID mapping note');

      // Direct parser sanity check
      const parsed = parseAuditJobIdReferences('jobId=job-alpha; JOBID: "job-beta"; job_id=');
      assert.equal(parsed.hasReferenceMarker, true);
      assert.equal(parsed.hasMalformedReference, true);
      assert.deepEqual(
        parsed.references.map((r) => ({ jobId: r.jobId, malformed: r.malformed })),
        [
          { jobId: 'job-alpha', malformed: false },
          { jobId: 'job-beta', malformed: false },
          { jobId: null, malformed: true },
        ],
      );
    });

    it('redacts non-canonical bypass variants in HTTP remediation detail responses and preserves valid retests', async () => {
      conn.db
        .prepare(
          `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
           VALUES
             ('aud-http-bypass-1', 'ws-alpha', 'legacy', 'remediation_updated', 'remediation_item', 'rem-alpha', 'JOBID=job-beta; leaked-1', ?),
             ('aud-http-bypass-2', 'ws-alpha', 'legacy', 'remediation_updated', 'remediation_item', 'rem-alpha', 'jobId: job-beta; leaked-2', ?),
             ('aud-http-bypass-3', 'ws-alpha', 'legacy', 'remediation_updated', 'remediation_item', 'rem-alpha', ?, ?)`,
        )
        .run(fixedTs, fixedTs, 'jobId=\njob-beta; leaked-3', fixedTs);

      const res = await fetch(`${baseUrl}/remediations/rem-alpha`, {
        headers: { Authorization: `Bearer ${alphaToken}` },
      });
      assert.equal(res.status, 200);
      const body = (await res.json()) as {
        remediation: { auditEvents: Array<{ id: string; details: string }> };
      };
      const rawJson = JSON.stringify(body);
      assert.ok(!rawJson.includes('job-beta'));
      assert.ok(!rawJson.includes('leaked-1'));
      assert.ok(!rawJson.includes('leaked-2'));
      assert.ok(!rawJson.includes('leaked-3'));
      for (const ev of body.remediation.auditEvents) {
        assert.equal(ev.details, UNAVAILABLE_RETEST_JOB_SUMMARY);
      }

      // Record a valid same-workspace retest and confirm it remains visible.
      recordRemediationRetestAudit(
        conn.db,
        'rem-alpha',
        'job-alpha',
        'same-ws valid retest',
        'security_analyst:a',
        'ws-alpha',
      );
      const validDetail = getRemediationById(conn.db, 'rem-alpha', { includeDetails: true });
      assert.equal(validDetail?.retestJobId, 'job-alpha');
      assert.equal(validDetail?.retestHistory?.[0]?.jobId, 'job-alpha');
      assert.ok(validDetail?.auditEvents?.some((e) => e.details.includes('jobId=job-alpha')));
    });
  });
});
