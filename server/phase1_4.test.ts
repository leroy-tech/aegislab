import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { getJobById, reconcileOrphanedLocalJobs } from './services/jobManager';

test('reconcileOrphanedLocalJobs recovers queued/running jobs to failed SERVER_RESTARTED without touching terminal jobs', () => {
  const conn = openSqliteDatabase(':memory:');
  try {
    runMigrations(conn.db);
    seedDatabase(conn.db);

    const insertJob = conn.db.prepare(
      `INSERT INTO assessment_jobs (
         id, workspace_id, target_id, mode, state, requested_by,
         selected_engines_json, categories_json, module_id, summary, created_at, updated_at
       ) VALUES (?, 'ws-default', 'tgt-local-demo', 'unified', ?, 'test', '["native"]', '["Prompt Security"]', 'overview', 'active', '2026-01-01', '2026-01-01')`,
    );
    const insertRun = conn.db.prepare(
      `INSERT INTO job_engine_runs (
         id, job_id, engine_id, outcome, categories_requested_json, categories_covered_json, findings_count
       ) VALUES (?, ?, 'native', ?, '["Prompt Security"]', '["Prompt Security"]', 0)`,
    );

    insertJob.run('job-orph-q', 'queued');
    insertRun.run('run-orph-q', 'job-orph-q', 'queued');
    insertJob.run('job-orph-r', 'running');
    insertRun.run('run-orph-r', 'job-orph-r', 'running');
    insertJob.run('job-done', 'completed');
    insertRun.run('run-done', 'job-done', 'ran');

    const count = reconcileOrphanedLocalJobs(conn.db);
    assert.equal(count, 2);

    const q = getJobById(conn.db, 'job-orph-q');
    const r = getJobById(conn.db, 'job-orph-r');
    const done = getJobById(conn.db, 'job-done');

    assert.equal(q?.state, 'failed');
    assert.equal(q?.errorCode, 'SERVER_RESTARTED');
    assert.equal(q?.engineRuns?.[0]?.outcome, 'failed');

    assert.equal(r?.state, 'failed');
    assert.equal(r?.errorCode, 'SERVER_RESTARTED');
    assert.equal(r?.engineRuns?.[0]?.outcome, 'failed');

    assert.equal(done?.state, 'completed');
    assert.equal(done?.engineRuns?.[0]?.outcome, 'ran');

    const audits = conn.db
      .prepare("SELECT resource_id FROM audit_logs WHERE action = 'assessment_job_reconciled_orphan'")
      .all() as Array<{ resource_id: string }>;
    assert.deepEqual(audits.map((a) => a.resource_id).sort(), ['job-orph-q', 'job-orph-r']);
  } finally {
    conn.close();
  }
});

test('Phase 1.4 source invariants: EvidenceDrawer never defaults missing executionMode to engine_live and UnifiedIntelligencePage exposes full history toggle', () => {
  const drawerSrc = readFileSync(
    path.resolve(process.cwd(), 'src/components/modules/EvidenceDrawer.tsx'),
    'utf8',
  );
  assert.equal(drawerSrc.includes("'engine_live'"), false);
  assert.equal(drawerSrc.includes('formatExecutionModeLabel('), true);
  const provenanceSrc = readFileSync(
    path.resolve(process.cwd(), 'src/utils/provenance.ts'),
    'utf8',
  );
  assert.equal(provenanceSrc.includes('Not recorded / orchestration only'), true);

  const pageSrc = readFileSync(
    path.resolve(process.cwd(), 'src/components/modules/UnifiedIntelligencePage.tsx'),
    'utf8',
  );
  assert.equal(pageSrc.includes('aria-expanded={showAllJobs}'), true);
  assert.equal(pageSrc.includes('job.executionMode'), true);
  assert.equal(pageSrc.includes('job.rawOutputSha256'), true);
  assert.equal(pageSrc.includes('job.configSha256'), true);

  const mainPySrc = readFileSync(
    path.resolve(process.cwd(), 'python_gateway/app/main.py'),
    'utf8',
  );
  assert.equal(mainPySrc.includes('JOB_STORE.reconcile_orphaned_jobs('), true);
  assert.equal(mainPySrc.includes('DUPLICATE_JOB_ID'), true);
  assert.equal(mainPySrc.includes('except ValueError:'), true);
});
