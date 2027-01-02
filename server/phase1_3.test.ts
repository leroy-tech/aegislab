import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { openSqliteDatabase } from './db/client';
import { computeSha256, runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { createApiRouter } from './routes/api';
import { PythonGatewayClient } from './services/gatewayClient';
import {
  cancelAssessmentJob,
  getJobById,
  JobExecutionError,
  submitAssessmentJob,
  waitForJobCompletion,
} from './services/jobManager';
import { deriveCoverageMatrixFromJobs, ENGINE_DESCRIPTORS } from '../src/data/engines';
import express from 'express';

import type { ServerConfig } from './config';

const LOCAL_CONFIG: ServerConfig = {
  port: 0,
  host: '127.0.0.1',
  isProduction: false,
  sqliteDbPath: ':memory:',
  authConfigured: false,
  authEnforced: false,
  devAuthEnabled: false,
  sessionTtlMinutes: 480,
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
  trustProxy: false,
  trustProxyInvalidReason: null,
  devAuthAllowedWorkspaceIds: ['ws-default'],
  oidcPartialConfigured: false,
  webhookInvalidConfigReason: null,
  configWarnings: [],
  configFatalErrors: [],
  externalAssessmentsPermitted: false,
  pythonGatewayUrl: null,
  pythonGatewayToken: null,
  allowedOrigins: [],
};

test('Migration 003 preserves existing 001/002 rows and foreign keys while adding provenance fields', () => {
  const conn = openSqliteDatabase(':memory:');
  try {
    const dir = path.resolve(process.cwd(), 'server/db/migrations');
    const sql001 = readFileSync(path.join(dir, '001_initial_schema.sql'), 'utf8');
    const sql002 = readFileSync(path.join(dir, '002_add_not_run_outcome.sql'), 'utf8');

    conn.db.exec(`
      CREATE TABLE schema_migrations (
        version TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        checksum_sha256 TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
    `);
    conn.db.exec(sql001);
    conn.db.exec(sql002);
    seedDatabase(conn.db);

    // Seed pre-003 row
    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, mode, state, requested_by,
           selected_engines_json, categories_json, module_id, summary, created_at, updated_at
         ) VALUES ('job-pre-003', 'ws-default', 'tgt-local-demo', 'unified', 'completed', 'test', '["native"]', '["Prompt Security"]', 'overview', 'kept', '2026-01-01', '2026-01-01')`,
      )
      .run();
    conn.db
      .prepare(
        `INSERT INTO job_engine_runs (
           id, job_id, engine_id, outcome, categories_requested_json, categories_covered_json, findings_count
         ) VALUES ('run-pre-003', 'job-pre-003', 'native', 'ran', '["Prompt Security"]', '["Prompt Security"]', 0)`,
      )
      .run();

    // Mark 001 and 002 applied so runMigrations runs ONLY 003
    conn.db
      .prepare('INSERT INTO schema_migrations (version, name, checksum_sha256, applied_at) VALUES (?, ?, ?, ?)')
      .run('001', '001_initial_schema.sql', computeSha256(sql001), '2026-01-01');
    conn.db
      .prepare('INSERT INTO schema_migrations (version, name, checksum_sha256, applied_at) VALUES (?, ?, ?, ?)')
      .run('002', '002_add_not_run_outcome.sql', computeSha256(sql002), '2026-01-01');

    const res = runMigrations(conn.db);
    assert.deepEqual(res.appliedVersions, ['003', '004', '005', '006', '007', '008', '009', '010', '011']);

    const preserved = getJobById(conn.db, 'job-pre-003');
    assert.ok(preserved);
    assert.equal(preserved.summary, 'kept');
    assert.equal(preserved.engineRuns?.length, 1);
  } finally {
    conn.close();
  }
});

test('submitAssessmentJob enforces idempotency (409 DUPLICATE_JOB_ID) and persists duration/startedAt', async () => {
  const conn = openSqliteDatabase(':memory:');
  try {
    runMigrations(conn.db);
    seedDatabase(conn.db);
    const gateway = new PythonGatewayClient(LOCAL_CONFIG);

    const job = submitAssessmentJob(
      conn.db,
      LOCAL_CONFIG,
      gateway,
      {
        targetId: 'tgt-local-demo',
        mode: 'unified',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'unified-intelligence-core',
      },
      { jobId: 'job-idem-001', stepDelayMs: 0 },
    );
    assert.equal(job.id, 'job-idem-001');

    assert.throws(
      () =>
        submitAssessmentJob(
          conn.db,
          LOCAL_CONFIG,
          gateway,
          {
            targetId: 'tgt-local-demo',
            mode: 'unified',
            selectedEngines: ['native'],
            categories: ['Prompt Security'],
            moduleId: 'unified-intelligence-core',
          },
          { jobId: 'job-idem-001', stepDelayMs: 0 },
        ),
      (err) => err instanceof JobExecutionError && err.status === 409 && err.code === 'DUPLICATE_JOB_ID',
    );

    await waitForJobCompletion('job-idem-001');
    const done = getJobById(conn.db, 'job-idem-001');
    assert.ok(done);
    assert.equal(done.state, 'completed');
    assert.ok(done.startedAt);
    assert.equal(typeof done.durationMs, 'number');
  } finally {
    conn.close();
  }
});

test('cancelAssessmentJob refuses to mark remote job cancelled when gateway cancel fails', async () => {
  const conn = openSqliteDatabase(':memory:');
  try {
    runMigrations(conn.db);
    seedDatabase(conn.db);

    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, mode, state, requested_by,
           selected_engines_json, categories_json, module_id, is_demo_execution,
           summary, created_at, updated_at
         ) VALUES ('job-remote-01', 'ws-default', 'tgt-local-demo', 'unified', 'running', 'test', '["promptfoo"]', '["Prompt Security"]', 'overview', 0, 'Running remotely', '2026-01-01', '2026-01-01')`,
      )
      .run();

    const failingGateway = new PythonGatewayClient(
      {
        ...LOCAL_CONFIG,
        pythonGatewayUrl: 'https://gateway.example.com',
        pythonGatewayToken: 'tok-test',
      },
      {
        dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchFn: async () => new Response('down', { status: 503 }),
      },
    );

    await assert.rejects(
      () => cancelAssessmentJob(conn.db, 'job-remote-01', failingGateway),
      (err) => err instanceof JobExecutionError && err.status === 502 && err.code === 'REMOTE_CANCEL_FAILED',
    );

    const stillRunning = getJobById(conn.db, 'job-remote-01');
    assert.equal(stillRunning?.state, 'running');
  } finally {
    conn.close();
  }
});

test('deriveCoverageMatrixFromJobs reflects persisted runs and GET /api/findings exposes provenance fields', async () => {
  const cells = deriveCoverageMatrixFromJobs(
    [
      {
        createdAt: '2026-12-29T00:00:00Z',
        engineRuns: [
          {
            engineId: 'native',
            outcome: 'ran',
            categoriesRequested: ['Prompt Security'],
            categoriesCovered: ['Prompt Security'],
            errorSummary: null,
            durationMs: 12,
          },
          {
            engineId: 'garak',
            outcome: 'failed',
            categoriesRequested: ['Prompt Security'],
            categoriesCovered: ['Prompt Security'],
            errorSummary: 'Worker crashed',
            durationMs: 250,
          },
        ],
      },
    ],
    ENGINE_DESCRIPTORS,
    ['Prompt Security', 'RAG Security'],
  );

  const nativePrompt = cells.find((c) => c.engineId === 'native' && c.category === 'Prompt Security');
  const garakPrompt = cells.find((c) => c.engineId === 'garak' && c.category === 'Prompt Security');
  const nativeRag = cells.find((c) => c.engineId === 'native' && c.category === 'RAG Security');

  assert.equal(nativePrompt?.outcome, 'ran');
  assert.equal(garakPrompt?.outcome, 'failed');
  assert.equal(garakPrompt?.note, 'Worker crashed');
  assert.equal(nativeRag?.outcome, 'not_run');

  const conn = openSqliteDatabase(':memory:');
  const app = express();
  app.use(express.json());
  runMigrations(conn.db);
  seedDatabase(conn.db);
  conn.db
    .prepare(
      `INSERT INTO assessment_jobs (
         id, workspace_id, target_id, mode, state, requested_by,
         selected_engines_json, categories_json, module_id, created_at, updated_at
       ) VALUES ('job-prov', 'ws-default', 'tgt-local-demo', 'unified', 'completed', 'test', '["promptfoo"]', '["Prompt Security"]', 'overview', '2026-01-01', '2026-01-01')`,
    )
    .run();
  conn.db
    .prepare(
      `INSERT INTO findings (
         id, job_id, engine_id, target_id, domain, category, title, description,
         severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at,
         finding_kind, original_category, original_severity, confidence_label, execution_mode,
         engine_version, evidence_excerpt, raw_output_sha256
       ) VALUES (
         'fnd-prov-1', 'job-prov', 'promptfoo', 'tgt-local-demo', 'Prompt Security', 'Prompt Security',
         'Sample', 'Desc', 'high', 'open', 'fp-1', 'engine_verified', 'Fix', '2026-01-01', '2026-01-01',
         'security_finding', 'prompt-injection', 'score:0', 'assertion_match', 'synthetic_fixture',
         '0.104.2', 'redacted', 'deadbeef'
       )`,
    )
    .run();

  app.use('/api', createApiRouter(conn.db, LOCAL_CONFIG, new PythonGatewayClient(LOCAL_CONFIG)));
  const server = app.listen(0);
  const addr = server.address() as { port: number };
  try {
    const resp = await fetch(`http://127.0.0.1:${addr.port}/api/findings`);
    assert.equal(resp.status, 200);
    const body = (await resp.json()) as { findings: Array<Record<string, unknown>> };
    const f = body.findings.find((item) => item.id === 'fnd-prov-1');
    assert.ok(f);
    assert.equal(f.findingKind, 'security_finding');
    assert.equal(f.engineVersion, '0.104.2');
    assert.equal(f.executionMode, 'synthetic_fixture');
    assert.equal(f.rawOutputSha256, 'deadbeef');
    assert.equal(f.evidenceExcerpt, 'redacted');
  } finally {
    server.close();
    conn.close();
  }
});
