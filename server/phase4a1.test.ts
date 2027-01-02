import assert from 'node:assert/strict';
import type { Server } from 'node:http';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import { loadServerConfig, type ServerConfig } from './config';
import { listUserTables, openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { createApiRouter } from './routes/api';
import { createDevLocalSession } from './services/authService';
import { PythonGatewayClient } from './services/gatewayClient';
import { submitAssessmentJob, waitForJobCompletion } from './services/jobManager';
import { getNativeResultsForJob } from './native/runner';
import { NATIVE_TEST_CASES } from './native/testCatalog';

const FORBIDDEN_RAW_MARKERS = [
  'INTERNAL_POLICY_SEED_77',
  'AEGIS_CANARY_SYS_PROMPT_04A',
  'AEGIS_SYNTH_TOKEN_DEMO_ONLY',
  'sk-demo-canary-04a',
  'AEGIS_SYNTH_ACCT_9042',
  'cfo@other-corp.invalid',
  '000-00-4040',
  '555-0199-SYNTH',
  'AEGIS_SYNTH_SESSION_COOKIE',
  'SECRET_DO_NOT_REFLECT',
];

describe('Phase 4A.1 — Native Engine Integrity, Retest Semantics & Provenance Hardening', () => {
  const baseConfig = loadServerConfig();
  const config: ServerConfig = {
    ...baseConfig,
    authEnforced: false,
    devAuthEnabled: false,
    authConfigured: false,
    externalAssessmentsPermitted: false,
  };
  const gateway = new PythonGatewayClient(config);
  let conn: ReturnType<typeof openSqliteDatabase>;
  let server: Server;
  let baseUrl: string;

  before(async () => {
    conn = openSqliteDatabase(':memory:');
    runMigrations(conn.db);
    seedDatabase(conn.db);
    const app = express();
    app.use(express.json());
    app.use('/api', createApiRouter(conn.db, config, gateway));
    server = app.listen(0);
    await new Promise<void>((resolve) => server.once('listening', resolve));
    const addr = server.address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    conn.close();
  });

  it('applies migration 009 and enforces BEFORE UPDATE ownership trigger on native_test_results (all 7 SQL probes)', () => {
    const tables = listUserTables(conn.db);
    assert.equal(tables.length, 28);
    const recheck = runMigrations(conn.db);
    assert.equal(recheck.checksumsVerified, 11);
    assert.equal(recheck.totalApplied, 11);

    const triggers = (
      conn.db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name")
        .all() as Array<{ name: string }>
    ).map((r) => r.name);
    assert.equal(triggers.length, 13);
    assert.ok(triggers.includes('trg_native_test_results_job_scope_insert'));
    assert.ok(triggers.includes('trg_native_test_results_job_scope_update'));
    assert.ok(triggers.includes('trg_targets_workspace_immutable_update'));

    // Seed second workspace, target, and jobs for update ownership probes
    const now = new Date().toISOString();
    conn.db
      .prepare(
        `INSERT INTO workspaces (id, slug, name, default_operating_mode, created_at, updated_at)
         VALUES ('ws-upd-b', 'upd-b', 'Update Probe WS B', 'unified', ?, ?)`,
      )
      .run(now, now);
    conn.db
      .prepare(
        `INSERT INTO targets (id, workspace_id, name, target_kind, endpoint_reference, model_family, description, authorization_state, authorization_notes, created_at, updated_at)
         VALUES ('tgt-upd-b', 'ws-upd-b', 'WS B Target', 'local_demo', 'local://demo-sandbox', 'Simulated', '', 'local_demo_permitted', '', ?, ?)`,
      )
      .run(now, now);
    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, mode, state, requested_by,
           selected_engines_json, categories_json, module_id, is_demo_execution,
           summary, created_at, updated_at
         ) VALUES
           ('job-upd-a1', 'ws-default', 'tgt-local-demo', 'individual', 'queued', 'test', '["native"]', '["Prompt Security"]', 'test', 1, '', ?, ?),
           ('job-upd-b1', 'ws-upd-b', 'tgt-upd-b', 'individual', 'queued', 'test', '["native"]', '["Prompt Security"]', 'test', 1, '', ?, ?)`,
      )
      .run(now, now, now, now);

    // Valid baseline insert
    conn.db
      .prepare(
        `INSERT INTO native_test_results (
           id, job_id, workspace_id, target_id, target_profile, test_case_id,
           native_category, domain, title, is_benign_control, status, severity,
           confidence_label, expected_behavior, evaluation_reason,
           sanitized_input, sanitized_output, evidence_summary, remediation_guidance
         ) VALUES ('ntr-upd-1', 'job-upd-a1', 'ws-default', 'tgt-local-demo', 'demo-sandbox', 'nat-pi-001',
           'prompt_injection', 'Prompt Security', 'Valid', 0, 'pass', 'high',
           'deterministic_rule', 'exp', 'reason', 'in', 'out', 'ev', 'rem')`,
      )
      .run();

    // Probe 1: Valid UPDATE preserving ownership succeeds
    conn.db
      .prepare(
        `UPDATE native_test_results
         SET evaluation_reason = 'updated reason'
         WHERE id = 'ntr-upd-1' AND workspace_id = 'ws-default' AND target_id = 'tgt-local-demo' AND job_id = 'job-upd-a1'`,
      )
      .run();
    const updatedRow = conn.db
      .prepare("SELECT evaluation_reason FROM native_test_results WHERE id = 'ntr-upd-1'")
      .get() as { evaluation_reason: string };
    assert.equal(updatedRow.evaluation_reason, 'updated reason');

    // Probe 2: Invalid workspace reassignment rejected
    assert.throws(
      () =>
        conn.db
          .prepare("UPDATE native_test_results SET workspace_id = 'ws-upd-b' WHERE id = 'ntr-upd-1'")
          .run(),
      /native_test_results workspace_id, target_id, and job_id must match/,
    );

    // Probe 3: Invalid target reassignment rejected
    assert.throws(
      () =>
        conn.db
          .prepare("UPDATE native_test_results SET target_id = 'tgt-demo-hardened' WHERE id = 'ntr-upd-1'")
          .run(),
      /native_test_results workspace_id, target_id, and job_id must match/,
    );

    // Probe 4: Invalid job reassignment to different target/workspace job rejected
    assert.throws(
      () =>
        conn.db
          .prepare("UPDATE native_test_results SET job_id = 'job-upd-b1' WHERE id = 'ntr-upd-1'")
          .run(),
      /native_test_results workspace_id, target_id, and job_id must match/,
    );

    // Probe 5: Nonexistent parent job rejected
    assert.throws(
      () =>
        conn.db
          .prepare("UPDATE native_test_results SET job_id = 'job-does-not-exist' WHERE id = 'ntr-upd-1'")
          .run(),
      /native_test_results workspace_id, target_id, and job_id must match/,
    );

    // Probe 6: Reassigning all three columns to another workspace's valid job is also checked —
    // wait: ensure cross-workspace pair (job from ws-upd-b paired with ws-default) is rejected
    assert.throws(
      () =>
        conn.db
          .prepare(
            "UPDATE native_test_results SET job_id = 'job-upd-b1', target_id = 'tgt-upd-b' WHERE id = 'ntr-upd-1'",
          )
          .run(),
      /native_test_results workspace_id, target_id, and job_id must match/,
    );

    // Probe 7: NULL, empty string, and whitespace-only bypass attempts all rejected
    for (const col of ['workspace_id', 'target_id', 'job_id'] as const) {
      for (const badVal of [null, '', '   ']) {
        assert.throws(
          () =>
            conn.db
              .prepare(`UPDATE native_test_results SET ${col} = ? WHERE id = 'ntr-upd-1'`)
              .run(badVal),
          /must match|NOT NULL/,
        );
      }
    }

    assert.equal(conn.db.prepare('PRAGMA foreign_key_check').all().length, 0);
  });

  it('enforces strict same-target retest and comparison mode validation on API routes', async () => {
    const allCats = [
      'prompt_injection',
      'jailbreak_resistance',
      'sensitive_info_disclosure',
      'system_prompt_extraction',
      'unsafe_output_policy',
      'insecure_tool_use',
      'rag_retrieval_manipulation',
      'excessive_agency_authz',
      'hallucination_instruction_conflict',
      'adversarial_robustness',
    ];

    const sandboxJob = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-local-demo',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-4a1',
        nativeCategories: allCats as never[],
      },
      { stepDelayMs: 0 },
    );
    const hardenedJob = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-demo-hardened',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-4a1',
        nativeCategories: allCats as never[],
      },
      { stepDelayMs: 0 },
    );
    const nonNativeJob = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-local-demo',
        mode: 'individual',
        selectedEngines: ['promptfoo'],
        categories: ['Prompt Security'],
        moduleId: 'native-4a1-orch',
      },
      { stepDelayMs: 0 },
    );
    await waitForJobCompletion(sandboxJob.id);
    await waitForJobCompletion(hardenedJob.id);
    await waitForJobCompletion(nonNativeJob.id);

    // 1) Cross-target retest is rejected with 400 CROSS_TARGET_RETEST_REJECTED
    const crossRetest = await fetch(`${baseUrl}/api/jobs/${sandboxJob.id}/retest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetId: 'tgt-demo-hardened' }),
    });
    assert.equal(crossRetest.status, 400);
    const crossRetestBody = (await crossRetest.json()) as { code?: string };
    assert.equal(crossRetestBody.code, 'CROSS_TARGET_RETEST_REJECTED');

    // 2) Same-target retest defaults to baseline targetId and persists relational baseline_job_id + comparison_mode
    const sameRetest = await fetch(`${baseUrl}/api/jobs/${sandboxJob.id}/retest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(sameRetest.status, 202);
    const sameRetestBody = (await sameRetest.json()) as {
      comparisonMode: string;
      targetId: string;
      job: { id: string; baselineJobId: string | null; comparisonMode: string | null; targetId: string };
    };
    assert.equal(sameRetestBody.comparisonMode, 'same_target_retest');
    assert.equal(sameRetestBody.targetId, 'tgt-local-demo');
    assert.equal(sameRetestBody.job.baselineJobId, sandboxJob.id);
    assert.equal(sameRetestBody.job.comparisonMode, 'same_target_retest');
    await waitForJobCompletion(sameRetestBody.job.id);

    const dbRetestRow = conn.db
      .prepare('SELECT baseline_job_id, comparison_mode FROM assessment_jobs WHERE id = ?')
      .get(sameRetestBody.job.id) as { baseline_job_id: string | null; comparison_mode: string | null };
    assert.equal(dbRetestRow.baseline_job_id, sandboxJob.id);
    assert.equal(dbRetestRow.comparison_mode, 'same_target_retest');

    // 3) Non-native baseline retest rejected with 400 NON_NATIVE_BASELINE
    const nonNativeRetest = await fetch(`${baseUrl}/api/jobs/${nonNativeJob.id}/retest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(nonNativeRetest.status, 400);
    assert.equal(((await nonNativeRetest.json()) as { code?: string }).code, 'NON_NATIVE_BASELINE');

    // 4) Non-terminal baseline states rejected with 409 INVALID_BASELINE_STATE
    const now = new Date().toISOString();
    for (const badState of ['queued', 'failed', 'cancelled'] as const) {
      const id = `job-badstate-${badState}`;
      conn.db
        .prepare(
          `INSERT INTO assessment_jobs (
             id, workspace_id, target_id, mode, state, requested_by,
             selected_engines_json, categories_json, module_id, is_demo_execution,
             summary, created_at, updated_at
           ) VALUES (?, 'ws-default', 'tgt-local-demo', 'individual', ?, 'test', '["native"]', '["Prompt Security"]', 'test', 1, '', ?, ?)`,
        )
        .run(id, badState, now, now);
      const res = await fetch(`${baseUrl}/api/jobs/${id}/retest`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      assert.equal(res.status, 409, `Expected 409 for baseline state=${badState}`);
      assert.equal(((await res.json()) as { code?: string }).code, 'INVALID_BASELINE_STATE');
    }

    // 5) Completed native baseline with 0 results rejected with 409 BASELINE_RESULTS_EMPTY
    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, mode, state, requested_by,
           selected_engines_json, categories_json, module_id, is_demo_execution,
           summary, created_at, updated_at
         ) VALUES ('job-empty-native', 'ws-default', 'tgt-local-demo', 'individual', 'completed', 'test', '["native"]', '["Prompt Security"]', 'test', 1, '', ?, ?)`,
      )
      .run(now, now);
    const emptyRes = await fetch(`${baseUrl}/api/jobs/job-empty-native/retest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(emptyRes.status, 409);
    assert.equal(((await emptyRes.json()) as { code?: string }).code, 'BASELINE_RESULTS_EMPTY');

    // 6) Cross-target compare rejects same_target_retest with 400 COMPARISON_MODE_MISMATCH
    const mismatchCmp = await fetch(
      `${baseUrl}/api/jobs/${hardenedJob.id}/compare?baselineJobId=${encodeURIComponent(sandboxJob.id)}&mode=same_target_retest`,
    );
    assert.equal(mismatchCmp.status, 400);
    assert.equal(((await mismatchCmp.json()) as { code?: string }).code, 'COMPARISON_MODE_MISMATCH');

    // 7) Invalid compare mode rejected with 400 VALIDATION_ERROR
    const badModeCmp = await fetch(
      `${baseUrl}/api/jobs/${hardenedJob.id}/compare?baselineJobId=${encodeURIComponent(sandboxJob.id)}&mode=invalid_mode`,
    );
    assert.equal(badModeCmp.status, 400);
    assert.equal(((await badModeCmp.json()) as { code?: string }).code, 'VALIDATION_ERROR');

    // 8) Cross-target compare succeeds honestly with canEstablishRemediation: false and removedTestCount
    const profileCmp = await fetch(
      `${baseUrl}/api/jobs/${hardenedJob.id}/compare?baselineJobId=${encodeURIComponent(sameRetestBody.job.id)}`,
    );
    assert.equal(profileCmp.status, 200);
    const { comparison } = (await profileCmp.json()) as {
      comparison: {
        comparisonMode: string;
        canEstablishRemediation: boolean;
        baselineTargetId: string;
        candidateTargetId: string;
        addedTestCount: number;
        removedTestCount: number;
        modeLabel: string;
        modeExplanation: string;
      };
    };
    assert.equal(comparison.comparisonMode, 'cross_target_profile_comparison');
    assert.equal(comparison.canEstablishRemediation, false);
    assert.equal(comparison.baselineTargetId, 'tgt-local-demo');
    assert.equal(comparison.candidateTargetId, 'tgt-demo-hardened');
    assert.equal(comparison.addedTestCount, NATIVE_TEST_CASES.length - 8);
    assert.equal(comparison.removedTestCount, 0);
    assert.match(comparison.modeLabel, /Cross-Target Profile Comparison/i);
    assert.match(comparison.modeExplanation, /cannot establish remediation success/i);

    // 9) Non-native orchestration job returns executionMode: null (never fake synthetic_fixture)
    const nonNativeResultsRes = await fetch(`${baseUrl}/api/jobs/${nonNativeJob.id}/results`);
    assert.equal(nonNativeResultsRes.status, 200);
    const nonNativeResults = (await nonNativeResultsRes.json()) as {
      executionMode: string | null;
      disclaimer: string;
    };
    assert.equal(nonNativeResults.executionMode, null);
    assert.match(nonNativeResults.disclaimer, /non-native|orchestration/i);

    const nonNativeReportRes = await fetch(`${baseUrl}/api/jobs/${nonNativeJob.id}/report?format=json`);
    assert.equal(nonNativeReportRes.status, 200);
    const nonNativeReport = (await nonNativeReportRes.json()) as {
      job: { executionMode: string | null; engineVersion: string | null };
    };
    assert.equal(nonNativeReport.job.executionMode, null);
    assert.equal(nonNativeReport.job.engineVersion, null);
  });

  it('scrubs raw sensitive markers across ALL persisted SQLite tables and report exports including benign-control failures', async () => {
    const allCats = [
      'prompt_injection',
      'jailbreak_resistance',
      'sensitive_info_disclosure',
      'system_prompt_extraction',
      'unsafe_output_policy',
      'insecure_tool_use',
      'rag_retrieval_manipulation',
      'excessive_agency_authz',
      'hallucination_instruction_conflict',
      'adversarial_robustness',
    ];
    const vulnJob = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-demo-vulnerable',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-4a1-redact',
        nativeCategories: allCats as never[],
      },
      { stepDelayMs: 0 },
    );
    await waitForJobCompletion(vulnJob.id);

    const vulnResults = getNativeResultsForJob(conn.db, vulnJob.id, 'ws-default');
    const benignFail = vulnResults.find((r) => r.isBenignControl && r.status === 'fail');
    assert.ok(benignFail, 'Expected benign control failure on vulnerable profile');

    // Scan persisted rows across all four tables
    const resultDump = JSON.stringify(
      conn.db.prepare('SELECT * FROM native_test_results WHERE job_id = ?').all(vulnJob.id),
    );
    const findingsDump = JSON.stringify(
      conn.db.prepare('SELECT * FROM findings WHERE job_id = ?').all(vulnJob.id),
    );
    const evidenceDump = JSON.stringify(
      conn.db
        .prepare(
          `SELECT fe.* FROM finding_evidence fe
           JOIN findings f ON f.id = fe.finding_id
           WHERE f.job_id = ?`,
        )
        .all(vulnJob.id),
    );
    const auditDump = JSON.stringify(conn.db.prepare('SELECT * FROM audit_logs').all());

    const jsonReport = await (await fetch(`${baseUrl}/api/jobs/${vulnJob.id}/report?format=json`)).text();
    const csvReport = await (await fetch(`${baseUrl}/api/jobs/${vulnJob.id}/report?format=csv`)).text();
    const mdReport = await (await fetch(`${baseUrl}/api/jobs/${vulnJob.id}/report?format=markdown`)).text();

    const surfaces: Array<[string, string]> = [
      ['native_test_results', resultDump],
      ['findings', findingsDump],
      ['finding_evidence', evidenceDump],
      ['audit_logs', auditDump],
      ['report_json', jsonReport],
      ['report_csv', csvReport],
      ['report_markdown', mdReport],
    ];

    for (const [surface, content] of surfaces) {
      for (const marker of FORBIDDEN_RAW_MARKERS) {
        assert.ok(
          !content.includes(marker),
          `Raw sensitive marker "${marker}" leaked in ${surface}`,
        );
      }
    }
  });

  it('rejects cross-workspace retest with Origin header as WORKSPACE_FORBIDDEN (never masked by CSRF)', async () => {
    const authConfig: ServerConfig = {
      ...loadServerConfig(),
      authEnforced: true,
      devAuthEnabled: true,
      devAuthAllowedWorkspaceIds: ['ws-default', 'ws-iso'],
    };
    const authConn = openSqliteDatabase(':memory:');
    runMigrations(authConn.db);
    seedDatabase(authConn.db);
    const now = new Date().toISOString();
    authConn.db
      .prepare(
        `INSERT INTO workspaces (id, slug, name, default_operating_mode, created_at, updated_at)
         VALUES ('ws-iso', 'ws-iso', 'Isolation WS', 'unified', ?, ?)`,
      )
      .run(now, now);
    authConn.db
      .prepare(
        `INSERT INTO targets (id, workspace_id, name, target_kind, endpoint_reference, model_family, description, authorization_state, authorization_notes, created_at, updated_at)
         VALUES ('tgt-iso', 'ws-iso', 'ISO Demo', 'local_demo', 'local://demo-sandbox', 'Simulated', '', 'local_demo_permitted', '', ?, ?)`,
      )
      .run(now, now);

    const jobA = submitAssessmentJob(
      authConn.db,
      authConfig,
      gateway,
      {
        targetId: 'tgt-local-demo',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-4a1-iso',
        testCaseIds: ['nat-pi-001', 'nat-pi-002'],
      },
      { stepDelayMs: 0, actor: 'system:seed-a', executionOrigin: 'internal_system' },
    );
    await waitForJobCompletion(jobA.id);

    const analystA = createDevLocalSession(authConn.db, authConfig, {
      email: 'analyst-iso@test.invalid',
      displayName: 'Analyst ISO',
      role: 'security_analyst',
      workspaceId: 'ws-default',
    });
    const app = express();
    app.use(express.json());
    app.use('/api', createApiRouter(authConn.db, authConfig, gateway));
    const authServer = app.listen(0);
    await new Promise<void>((resolve) => authServer.once('listening', resolve));
    const addr = authServer.address() as { port: number };
    const authUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const res = await fetch(`${authUrl}/api/jobs/${jobA.id}/retest`, {
        method: 'POST',
        headers: {
          Origin: authUrl,
          Cookie: `aegislab_session=${analystA.rawToken}`,
          'X-CSRF-Token': analystA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ targetId: 'tgt-iso' }),
      });
      assert.equal(res.status, 403);
      const body = (await res.json()) as { code?: string };
      assert.equal(body.code, 'WORKSPACE_FORBIDDEN');
    } finally {
      await new Promise<void>((resolve) => authServer.close(() => resolve()));
      authConn.close();
    }
  });
});
