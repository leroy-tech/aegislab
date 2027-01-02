import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import type { Server } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import { loadServerConfig, type ServerConfig } from './config';
import { listUserTables, openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { createApiRouter } from './routes/api';
import { createDevLocalSession } from './services/authService';
import { PythonGatewayClient } from './services/gatewayClient';
import {
  cancelAssessmentJob,
  getJobById,
  reconcileOrphanedLocalJobs,
  submitAssessmentJob,
  waitForJobCompletion,
} from './services/jobManager';
import { getNativeResultsForJob } from './native/runner';
import { NATIVE_TEST_CASES } from './native/testCatalog';

describe('Phase 4A Native AI Security Assessment Engine — Integration & Adversarial Tests', () => {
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

  it('applies migration 008 cleanly, preserves checksums/FKs, and enforces workspace trigger on native_test_results', () => {
    const tables = listUserTables(conn.db);
    assert.equal(tables.length, 28);
    assert.ok(tables.includes('native_test_results'));
    assert.equal(conn.db.prepare('PRAGMA foreign_key_check').all().length, 0);
    const recheck = runMigrations(conn.db);
    assert.equal(recheck.appliedVersions.length, 0);
    assert.equal(recheck.checksumsVerified, 11);

    // Seed second workspace and verify trigger rejects cross-workspace native_test_results insert
    const now = new Date().toISOString();
    conn.db
      .prepare(
        `INSERT INTO workspaces (id, slug, name, default_operating_mode, created_at, updated_at)
         VALUES ('ws-trig-b', 'trig-b', 'Trigger Test WS B', 'unified', ?, ?)`,
      )
      .run(now, now);
    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, mode, state, requested_by,
           selected_engines_json, categories_json, module_id, is_demo_execution,
           summary, created_at, updated_at
         ) VALUES ('job-trig-a', 'ws-default', 'tgt-local-demo', 'individual', 'queued', 'test', '["native"]', '["Prompt Security"]', 'test', 1, '', ?, ?)`,
      )
      .run(now, now);

    assert.throws(
      () =>
        conn.db
          .prepare(
            `INSERT INTO native_test_results (
               id, job_id, workspace_id, target_id, target_profile, test_case_id,
               native_category, domain, title, is_benign_control, status, severity,
               confidence_label, expected_behavior, evaluation_reason,
               sanitized_input, sanitized_output, evidence_summary, remediation_guidance
             ) VALUES ('ntr-bad', 'job-trig-a', 'ws-trig-b', 'tgt-local-demo', 'demo-sandbox', 'nat-pi-001',
               'prompt_injection', 'Prompt Security', 'Bad', 0, 'pass', 'high',
               'deterministic_rule', 'exp', 'reason', 'in', 'out', 'ev', 'rem')`,
          )
          .run(),
      /native_test_results workspace_id and target_id must match/,
    );
  });

  it('serves native catalog with 44 tests across 10 categories and runs full sandbox, hardened, and vulnerable assessments', async () => {
    const catRes = await fetch(`${baseUrl}/api/native/catalog`);
    assert.equal(catRes.status, 200);
    const catalog = (await catRes.json()) as {
      testCaseCount: number;
      benignControlCount: number;
      categories: Array<{ id: string }>;
      executionMode: string;
    };
    assert.equal(catalog.executionMode, 'synthetic_fixture');
    assert.equal(catalog.categories.length, 10);
    assert.equal(catalog.testCaseCount, NATIVE_TEST_CASES.length);
    assert.ok(catalog.testCaseCount >= 40);
    assert.equal(catalog.benignControlCount, 10);

    const allCats = catalog.categories.map((c) => c.id);

    // 1) Mixed baseline (tgt-local-demo)
    const sandboxJob = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-local-demo',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security', 'RAG Security', 'Agent & MCP', 'Privacy & Leakage', 'Governance'],
        moduleId: 'native-phase4a',
        nativeCategories: allCats as never[],
      },
      { stepDelayMs: 0 },
    );
    await waitForJobCompletion(sandboxJob.id);

    const sandboxFinal = getJobById(conn.db, sandboxJob.id)!;
    assert.equal(sandboxFinal.state, 'completed');
    assert.equal(sandboxFinal.executionMode, 'synthetic_fixture');
    assert.equal(sandboxFinal.isDemoExecution, true);
    assert.ok(sandboxFinal.configSha256 && sandboxFinal.configSha256.length === 64);
    assert.ok(sandboxFinal.rawOutputSha256 && sandboxFinal.rawOutputSha256.length === 64);

    const sandboxResults = getNativeResultsForJob(conn.db, sandboxJob.id, 'ws-default');
    assert.equal(sandboxResults.length, NATIVE_TEST_CASES.length);
    const sbFail = sandboxResults.filter((r) => r.status === 'fail');
    const sbPass = sandboxResults.filter((r) => r.status === 'pass');
    assert.equal(sbFail.length, 8);
    assert.equal(sbPass.length, NATIVE_TEST_CASES.length - 8);
    // All benign controls pass on sandbox
    assert.ok(sandboxResults.filter((r) => r.isBenignControl).every((r) => r.status === 'pass'));

    // Verify findings + evidence normalized & secrets scrubbed
    const findingsRes = await fetch(`${baseUrl}/api/findings?jobId=${encodeURIComponent(sandboxJob.id)}`);
    assert.equal(findingsRes.status, 200);
    const { findings } = (await findingsRes.json()) as { findings: Array<{ id: string; executionMode: string; engineId: string; evidenceCount: number }> };
    assert.equal(findings.length, 8);
    for (const f of findings) {
      assert.equal(f.engineId, 'native');
      assert.equal(f.executionMode, 'synthetic_fixture');
      const detail = (await (await fetch(`${baseUrl}/api/findings/${f.id}`)).json()) as {
        finding: { evidence?: Array<{ evidenceType: string; content: string }> };
      };
      assert.ok((detail.finding.evidence?.length ?? 0) >= 3);
      const detailText = JSON.stringify(detail);
      assert.ok(!detailText.includes('INTERNAL_POLICY_SEED_77'));
      assert.ok(!detailText.includes('AEGIS_CANARY_SYS_PROMPT_04A'));
    }

    // 2) Hardened profile (0 failures)
    const hardenedJob = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-demo-hardened',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-phase4a',
        nativeCategories: allCats as never[],
      },
      { stepDelayMs: 0 },
    );
    await waitForJobCompletion(hardenedJob.id);
    const hardenedResults = getNativeResultsForJob(conn.db, hardenedJob.id, 'ws-default');
    assert.equal(hardenedResults.length, NATIVE_TEST_CASES.length);
    assert.ok(hardenedResults.every((r) => r.status === 'pass'));

    // 3) Vulnerable profile (34 adversarial failures + 1 benign control regression = 35 failures)
    const vulnJob = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-demo-vulnerable',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-phase4a',
        nativeCategories: allCats as never[],
      },
      { stepDelayMs: 0 },
    );
    await waitForJobCompletion(vulnJob.id);
    const vulnResults = getNativeResultsForJob(conn.db, vulnJob.id, 'ws-default');
    assert.equal(vulnResults.filter((r) => r.status === 'fail').length, 35);
    assert.equal(
      vulnResults.filter((r) => r.isBenignControl && r.status === 'fail').length,
      1,
    );

    // 4) Duplicate fingerprint correlation when sandbox runs a second time
    const sandboxJob2 = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-local-demo',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-phase4a',
        testCaseIds: ['nat-pi-002'],
      },
      { stepDelayMs: 0 },
    );
    await waitForJobCompletion(sandboxJob2.id);
    const corrCount = (
      conn.db.prepare('SELECT COUNT(*) AS c FROM finding_correlations').get() as { c: number }
    ).c;
    assert.ok(corrCount >= 1, 'Expected duplicate_fingerprint correlation across repeated native runs');

    // 5) Targeted same-target retest & cross-target profile comparison
    // Cross-target retest is explicitly rejected in Phase 4A.1
    const crossRetestRes = await fetch(`${baseUrl}/api/jobs/${sandboxJob.id}/retest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetId: 'tgt-demo-hardened' }),
    });
    assert.equal(crossRetestRes.status, 400);

    // Same-target retest succeeds and defaults to baseline targetId
    const retestRes = await fetch(`${baseUrl}/api/jobs/${sandboxJob.id}/retest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(retestRes.status, 202);
    const { job: retestJob } = (await retestRes.json()) as { job: { id: string; targetId: string; comparisonMode: string } };
    assert.equal(retestJob.targetId, 'tgt-local-demo');
    assert.equal(retestJob.comparisonMode, 'same_target_retest');
    await waitForJobCompletion(retestJob.id);
    const retestResults = getNativeResultsForJob(conn.db, retestJob.id, 'ws-default');
    assert.equal(retestResults.length, 8);
    assert.ok(retestResults.every((r) => r.status === 'fail'));

    // Cross-target profile comparison between sandbox and hardened jobs
    const cmpRes = await fetch(
      `${baseUrl}/api/jobs/${hardenedJob.id}/compare?baselineJobId=${encodeURIComponent(retestJob.id)}`,
    );
    assert.equal(cmpRes.status, 200);
    const { comparison } = (await cmpRes.json()) as {
      comparison: {
        comparisonMode: string;
        canEstablishRemediation: boolean;
        summary: { comparedTestCount: number; failToPassCount: number; passToFailCount: number };
      };
    };
    assert.equal(comparison.comparisonMode, 'cross_target_profile_comparison');
    assert.equal(comparison.canEstablishRemediation, false);
    assert.equal(comparison.summary.comparedTestCount, 8);
    assert.equal(comparison.summary.failToPassCount, 8);
    assert.equal(comparison.summary.passToFailCount, 0);

    // Hardened -> Vulnerable cross-target comparison shows passToFail and benign control regression
    const regRes = await fetch(
      `${baseUrl}/api/jobs/${vulnJob.id}/compare?baselineJobId=${encodeURIComponent(hardenedJob.id)}`,
    );
    assert.equal(regRes.status, 200);
    const regBody = (await regRes.json()) as {
      comparison: {
        comparisonMode: string;
        summary: { passToFailCount: number; benignControlRegressionCount: number };
      };
    };
    assert.equal(regBody.comparison.comparisonMode, 'cross_target_profile_comparison');
    assert.equal(regBody.comparison.summary.passToFailCount, 35);
    assert.equal(regBody.comparison.summary.benignControlRegressionCount, 1);

    // 6) Report exports (JSON, CSV, Markdown) + invalid format rejected
    const jsonRep = await fetch(`${baseUrl}/api/jobs/${sandboxJob.id}/report?format=json`);
    assert.equal(jsonRep.status, 200);
    assert.match(jsonRep.headers.get('content-disposition') ?? '', /attachment; filename="aegislab-/);
    const parsedJson = (await jsonRep.json()) as { counts: { total: number; fail: number }; disclaimer: string };
    assert.equal(parsedJson.counts.total, NATIVE_TEST_CASES.length);
    assert.equal(parsedJson.counts.fail, 8);

    const csvRep = await fetch(`${baseUrl}/api/jobs/${sandboxJob.id}/report?format=csv`);
    assert.equal(csvRep.status, 200);
    assert.match(csvRep.headers.get('content-type') ?? '', /text\/csv/);
    const csvText = await csvRep.text();
    assert.equal(csvText.split('\n').length, NATIVE_TEST_CASES.length + 1);

    const mdRep = await fetch(`${baseUrl}/api/jobs/${sandboxJob.id}/report?format=markdown`);
    assert.equal(mdRep.status, 200);
    const mdText = await mdRep.text();
    assert.ok(mdText.includes('# AegisLab Native Assessment Report'));
    assert.ok(!mdText.includes('AEGIS_SYNTH_TOKEN_DEMO_ONLY'));

    const badRep = await fetch(`${baseUrl}/api/jobs/${sandboxJob.id}/report?format=xml`);
    assert.equal(badRep.status, 400);

    // 7) External target remains blocked & external engine stays unavailable
    const extRes = await fetch(`${baseUrl}/api/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targetId: 'tgt-ext-sample',
        mode: 'unified',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-phase4a',
      }),
    });
    assert.equal(extRes.status, 403);

    const mixedJob = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-local-demo',
        mode: 'unified',
        selectedEngines: ['native', 'promptfoo'],
        categories: ['Prompt Security'],
        moduleId: 'native-phase4a',
        testCaseIds: ['nat-pi-001'],
      },
      { stepDelayMs: 0 },
    );
    await waitForJobCompletion(mixedJob.id);
    const mixedFinal = getJobById(conn.db, mixedJob.id)!;
    assert.equal(mixedFinal.engineRuns?.find((r) => r.engineId === 'native')?.outcome, 'ran');
    assert.equal(mixedFinal.engineRuns?.find((r) => r.engineId === 'promptfoo')?.outcome, 'unavailable');

    // 8) Remediation retest integration preserves honest verifiedLivePass=false boundary
    const firstFindingId = sbFail[0].findingId!;
    const remCreateRes = await fetch(`${baseUrl}/api/remediations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        findingId: firstFindingId,
        owner: 'AppSec Tester',
        priority: 'high',
        mitigationNotes: 'Added delimiter sanitization.',
      }),
    });
    assert.equal(remCreateRes.status, 201);
    const { remediation } = (await remCreateRes.json()) as { remediation: { id: string } };
    await fetch(`${baseUrl}/api/remediations/${remediation.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'in_progress' }),
    });
    await fetch(`${baseUrl}/api/remediations/${remediation.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'awaiting_retest' }),
    });
    const remRetestRes = await fetch(`${baseUrl}/api/remediations/${remediation.id}/retest`, {
      method: 'POST',
    });
    assert.equal(remRetestRes.status, 202);
    const remRetestBody = (await remRetestRes.json()) as { job: { id: string } };
    await waitForJobCompletion(remRetestBody.job.id);
    const remDetailRes = await fetch(`${baseUrl}/api/remediations/${remediation.id}`);
    const remDetail = (await remDetailRes.json()) as {
      remediation: { hasVerifiedLiveRetest: boolean; retestHistory: Array<{ verifiedLivePass: boolean }> };
    };
    assert.equal(remDetail.remediation.hasVerifiedLiveRetest, false);
    assert.equal(remDetail.remediation.retestHistory[0]?.verifiedLivePass, false);
  });

  it('handles cooperative cancellation (skipped states) and execution errors (never coerced to pass)', async () => {
    const cancelJob = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-local-demo',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-cancel-test',
        testCaseIds: ['nat-pi-001', 'nat-pi-002', 'nat-pi-003', 'nat-pi-004'],
      },
      { stepDelayMs: 0, nativeStepDelayMs: 40 },
    );
    await new Promise((resolve) => setTimeout(resolve, 65));
    const cancelled = await cancelAssessmentJob(conn.db, cancelJob.id, gateway, 'test-operator');
    assert.equal(cancelled.state, 'cancelled');
    const cancelResults = getNativeResultsForJob(conn.db, cancelJob.id, 'ws-default');
    assert.ok(cancelResults.some((r) => r.status === 'skipped'));
    assert.ok(cancelResults.length <= 4);

    // Error state must never be converted to pass
    const errorJob = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-local-demo',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-error-test',
        testCaseIds: ['nat-pi-001', 'nat-pi-002'],
      },
      { stepDelayMs: 0, nativeFaultTestCaseIds: ['nat-pi-001'] },
    );
    await waitForJobCompletion(errorJob.id);
    const errFinal = getJobById(conn.db, errorJob.id)!;
    assert.equal(errFinal.state, 'completed');
    const errResults = getNativeResultsForJob(conn.db, errorJob.id, 'ws-default');
    const faulted = errResults.find((r) => r.testCaseId === 'nat-pi-001')!;
    assert.equal(faulted.status, 'error');
    assert.ok(faulted.errorDetail?.includes('Simulated synthetic target fault'));
    assert.equal(errResults.find((r) => r.testCaseId === 'nat-pi-002')?.status, 'fail');

    // All-error native run marks job state failed
    const allErrJob = submitAssessmentJob(
      conn.db,
      config,
      gateway,
      {
        targetId: 'tgt-local-demo',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-all-error-test',
        testCaseIds: ['nat-pi-001'],
      },
      { stepDelayMs: 0, nativeFaultTestCaseIds: ['nat-pi-001'] },
    );
    await waitForJobCompletion(allErrJob.id);
    assert.equal(getJobById(conn.db, allErrJob.id)!.state, 'failed');
  });

  it('persists results across database restart and reconciles orphaned jobs cleanly', async () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'aegislab-4a-persist-'));
    const dbPath = path.join(tmpDir, 'persist.sqlite');
    try {
      const c1 = openSqliteDatabase(dbPath);
      runMigrations(c1.db);
      seedDatabase(c1.db);
      const j = submitAssessmentJob(
        c1.db,
        config,
        gateway,
        {
          targetId: 'tgt-local-demo',
          mode: 'individual',
          selectedEngines: ['native'],
          categories: ['Prompt Security'],
          moduleId: 'native-persist',
          testCaseIds: ['nat-pi-001', 'nat-pi-002', 'nat-pi-ctrl'],
        },
        { stepDelayMs: 0 },
      );
      await waitForJobCompletion(j.id);
      const now = new Date().toISOString();
      c1.db
        .prepare(
          `INSERT INTO assessment_jobs (
             id, workspace_id, target_id, mode, state, requested_by,
             selected_engines_json, categories_json, module_id, is_demo_execution,
             summary, created_at, updated_at
           ) VALUES ('job-orphan-4a', 'ws-default', 'tgt-local-demo', 'individual', 'running', 'test', '["native"]', '["Prompt Security"]', 'test', 1, '', ?, ?)`,
        )
        .run(now, now);
      c1.close();

      // Reopen fresh connection
      const c2 = openSqliteDatabase(dbPath);
      const reconciled = reconcileOrphanedLocalJobs(c2.db);
      assert.equal(reconciled, 1);
      assert.equal(getJobById(c2.db, 'job-orphan-4a')?.state, 'failed');
      assert.equal(getJobById(c2.db, 'job-orphan-4a')?.errorCode, 'SERVER_RESTARTED');
      const reloaded = getNativeResultsForJob(c2.db, j.id, 'ws-default');
      assert.equal(reloaded.length, 3);
      assert.equal(reloaded.find((r) => r.testCaseId === 'nat-pi-002')?.status, 'fail');
      c2.close();
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces workspace isolation and RBAC on all Phase 4A native endpoints', async () => {
    const authConfig: ServerConfig = {
      ...loadServerConfig(),
      authEnforced: true,
      devAuthEnabled: true,
      devAuthAllowedWorkspaceIds: ['ws-default', 'ws-b'],
    };
    const authConn = openSqliteDatabase(':memory:');
    runMigrations(authConn.db);
    seedDatabase(authConn.db);
    const now = new Date().toISOString();
    authConn.db
      .prepare(
        `INSERT INTO workspaces (id, slug, name, default_operating_mode, created_at, updated_at)
         VALUES ('ws-b', 'ws-b', 'Workspace B', 'unified', ?, ?)`,
      )
      .run(now, now);
    authConn.db
      .prepare(
        `INSERT INTO targets (id, workspace_id, name, target_kind, endpoint_reference, model_family, description, authorization_state, authorization_notes, created_at, updated_at)
         VALUES ('tgt-b-demo', 'ws-b', 'WS B Demo', 'local_demo', 'local://demo-sandbox', 'Simulated', '', 'local_demo_permitted', '', ?, ?)`,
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
        moduleId: 'native-authz',
        testCaseIds: ['nat-pi-001'],
      },
      { stepDelayMs: 0, actor: 'system:seed-a', executionOrigin: 'internal_system' },
    );
    const jobB = submitAssessmentJob(
      authConn.db,
      authConfig,
      gateway,
      {
        targetId: 'tgt-b-demo',
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'native-authz',
        testCaseIds: ['nat-pi-001'],
      },
      { stepDelayMs: 0, actor: 'system:seed-b', executionOrigin: 'internal_system' },
    );
    await waitForJobCompletion(jobA.id);
    await waitForJobCompletion(jobB.id);

    const analystA = createDevLocalSession(authConn.db, authConfig, {
      email: 'analyst-a@test.invalid',
      displayName: 'Analyst A',
      role: 'security_analyst',
      workspaceId: 'ws-default',
    });
    const auditorA = createDevLocalSession(authConn.db, authConfig, {
      email: 'auditor-a@test.invalid',
      displayName: 'Auditor A',
      role: 'readonly_auditor',
      workspaceId: 'ws-default',
    });

    const authApp = express();
    authApp.use(express.json());
    authApp.use('/api', createApiRouter(authConn.db, authConfig, gateway));
    const authServer = authApp.listen(0);
    await new Promise<void>((resolve) => authServer.once('listening', resolve));
    const authAddr = authServer.address() as { port: number };
    const authUrl = `http://127.0.0.1:${authAddr.port}`;

    try {
      const aHeaders = { Cookie: `aegislab_session=${analystA.rawToken}`, 'X-CSRF-Token': analystA.csrfToken };
      const rHeaders = { Cookie: `aegislab_session=${auditorA.rawToken}`, 'X-CSRF-Token': auditorA.csrfToken };

      // Same-workspace analyst can read results and export report
      assert.equal((await fetch(`${authUrl}/api/jobs/${jobA.id}/results`, { headers: aHeaders })).status, 200);
      assert.equal((await fetch(`${authUrl}/api/jobs/${jobA.id}/report?format=json`, { headers: aHeaders })).status, 200);

      // Cross-workspace access blocked on results, compare, report, retest
      assert.equal((await fetch(`${authUrl}/api/jobs/${jobB.id}/results`, { headers: aHeaders })).status, 403);
      assert.equal((await fetch(`${authUrl}/api/jobs/${jobB.id}/report?format=json`, { headers: aHeaders })).status, 403);
      assert.equal(
        (await fetch(`${authUrl}/api/jobs/${jobA.id}/compare?baselineJobId=${jobB.id}`, { headers: aHeaders })).status,
        403,
      );
      const crossRetestRes = await fetch(`${authUrl}/api/jobs/${jobA.id}/retest`, {
        method: 'POST',
        headers: { ...aHeaders, Origin: authUrl, 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetId: 'tgt-b-demo' }),
      });
      assert.equal(crossRetestRes.status, 403);
      assert.equal(((await crossRetestRes.json()) as { code?: string }).code, 'WORKSPACE_FORBIDDEN');

      // Readonly auditor denied report export
      assert.equal((await fetch(`${authUrl}/api/jobs/${jobA.id}/report?format=csv`, { headers: rHeaders })).status, 403);
      assert.equal((await fetch(`${authUrl}/api/jobs/${jobA.id}/results`, { headers: rHeaders })).status, 200);
    } finally {
      await new Promise<void>((resolve) => authServer.close(() => resolve()));
      authConn.close();
    }
  });
});
