import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { listUserTables, openSqliteDatabase } from './client';
import { runMigrations } from './migrate';
import { seedDatabase } from './seed';

test('SQLite migration creates exactly 28 relational tables and is idempotent', () => {
  const conn = openSqliteDatabase(':memory:');
  try {
    const first = runMigrations(conn.db);
    assert.equal(first.appliedVersions.length, 10);
    assert.equal(first.totalApplied, 10);

    const tables = listUserTables(conn.db);
    assert.equal(tables.length, 28, `Expected 28 tables, found ${tables.length}: ${tables.join(', ')}`);

    // Re-running must be idempotent and verify existing checksums
    const second = runMigrations(conn.db);
    assert.equal(second.appliedVersions.length, 0);
    assert.equal(second.checksumsVerified, 10);

    // Verify Migration 005 adds governance_evidence_links.workspace_id and removes DEFAULT 'local-session'
    const govCols = conn.db
      .prepare('PRAGMA table_info(governance_evidence_links)')
      .all() as Array<{ name: string }>;
    assert.ok(govCols.some((c) => c.name === 'workspace_id'), 'Expected workspace_id on governance_evidence_links');

    const scfLinkedBy = (
      conn.db.prepare('PRAGMA table_info(sentinel_case_findings)').all() as Array<{ name: string; notnull: number; dflt_value: string | null }>
    ).find((c) => c.name === 'linked_by');
    assert.equal(scfLinkedBy?.notnull, 1);
    assert.equal(scfLinkedBy?.dflt_value, null);

    const rejLinkedBy = (
      conn.db.prepare('PRAGMA table_info(research_experiment_jobs)').all() as Array<{ name: string; notnull: number; dflt_value: string | null }>
    ).find((c) => c.name === 'linked_by');
    assert.equal(rejLinkedBy?.notnull, 1);
    assert.equal(rejLinkedBy?.dflt_value, null);

    // Seed twice to verify reproducibility
    seedDatabase(conn.db);
    seedDatabase(conn.db);

    const engineCount = conn.db
      .prepare('SELECT COUNT(*) AS count FROM engine_registry')
      .get() as { count: number };
    assert.equal(engineCount.count, 6);

    // Verify migration 002 allows 'not_run' in job_engine_runs and migration 003 allows 'timed_out' + provenance fields
    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, mode, state, requested_by,
           selected_engines_json, categories_json, module_id, created_at, updated_at,
           started_at, duration_ms, engine_version, execution_mode, error_code,
           cancellation_mode, raw_output_sha256, config_sha256
         ) VALUES ('job-mig-test', 'ws-default', 'tgt-local-demo', 'unified', 'timed_out', 'test', '["native"]', '["Prompt Security"]', 'overview', '2026-01-01', '2026-01-01', '2026-01-01', 1200, '1.0.0', 'synthetic_fixture', 'TIMEOUT', 'subprocess_kill', 'abc', 'def')`,
      )
      .run();
    conn.db
      .prepare(
        `INSERT INTO job_engine_runs (
           id, job_id, engine_id, outcome, categories_requested_json, categories_covered_json, findings_count
         ) VALUES ('run-mig-01', 'job-mig-test', 'native', 'not_run', '["Prompt Security"]', '["Prompt Security"]', 0)`,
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
           'fnd-mig-01', 'job-mig-test', 'native', 'tgt-local-demo', 'Prompt Security', 'Prompt Security',
           'Test', 'Desc', 'medium', 'open', 'fp-test', 'demonstration', 'Fix', '2026-01-01', '2026-01-01',
           'security_finding', 'prompt_injection', 'high', 'assertion_match', 'synthetic_fixture',
           '0.104.2', 'redacted excerpt', 'sha256test'
         )`,
      )
      .run();
  } finally {
    conn.close();
  }
});

test('SQLite enforces foreign keys and append-only triggers on audit_logs', () => {
  const conn = openSqliteDatabase(':memory:');
  try {
    runMigrations(conn.db);
    seedDatabase(conn.db);

    // Foreign key violation must throw
    assert.throws(() => {
      conn.db
        .prepare(
          `INSERT INTO assessment_jobs (
             id, workspace_id, target_id, mode, state, requested_by,
             selected_engines_json, categories_json, module_id, created_at, updated_at
           ) VALUES ('job-bad', 'ws-default', 'nonexistent-target', 'unified', 'queued', 'test', '[]', '[]', 'overview', '2026-01-01', '2026-01-01')`,
        )
        .run();
    });

    // Updating audit_logs must be aborted by trigger
    assert.throws(() => {
      conn.db
        .prepare("UPDATE audit_logs SET action = 'tampered' WHERE id = 'aud-init-001'")
        .run();
    }, /append-only/);

    // Deleting audit_logs must be aborted by trigger
    assert.throws(() => {
      conn.db.prepare("DELETE FROM audit_logs WHERE id = 'aud-init-001'").run();
    }, /append-only/);
  } finally {
    conn.close();
  }
});

test('migration runner rejects tampered already-applied SQL checksum', () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), 'aegislab-mig-'));
  const conn = openSqliteDatabase(':memory:');
  try {
    const sqlPath = path.join(tempDir, '001_initial_schema.sql');
    const original = readFileSync(
      path.resolve(process.cwd(), 'server/db/migrations/001_initial_schema.sql'),
      'utf8',
    );
    writeFileSync(sqlPath, original, 'utf8');
    runMigrations(conn.db, tempDir);

    writeFileSync(sqlPath, `${original}\n-- tampered`, 'utf8');
    assert.throws(() => runMigrations(conn.db, tempDir), /checksum mismatch/i);
  } finally {
    conn.close();
    rmSync(tempDir, { recursive: true, force: true });
  }
});
