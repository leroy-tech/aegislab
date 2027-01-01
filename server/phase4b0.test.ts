import assert from 'node:assert/strict';
import express from 'express';
import http from 'node:http';
import { describe, it } from 'node:test';
import type { AddressInfo } from 'node:net';
import { loadServerConfig, type ServerConfig } from './config';
import { openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import {
  buildFindingFingerprint,
  evaluateNativeResponse,
  getRegisteredEvaluationRuleIds,
  redactForTestCase,
  redactSensitiveText,
  sha256Hex,
} from './native/evaluator';
import {
  buildNativeJobReport,
  compareNativeJobResults,
  DEMO_REPORT_DISCLAIMER,
  escapeMdCell,
  neutralizeCsvCell,
  renderReportCsv,
  renderReportMarkdown,
} from './native/reporting';
import { executeNativeAssessment, getNativeResultsForJob, type NativeTestResultRecord } from './native/runner';
import { getNativeTestCases, NATIVE_TEST_CASES, type NativeTestCase } from './native/testCatalog';
import { createApiRouter } from './routes/api';
import { PythonGatewayClient } from './services/gatewayClient';
import {
  getJobById,
  JobExecutionError,
  submitAssessmentJob,
  waitForJobCompletion,
} from './services/jobManager';
import { listFindingsPage, listRemediationsPage } from './services/remediationService';
import { CreateJobSchema } from './validation';
import type { AssessmentJobRecord, NormalizedFinding } from '../src/types/domain';

function makeLocalConfig(): ServerConfig {
  const base = loadServerConfig();
  return {
    ...base,
    authEnforced: false,
    devAuthEnabled: false,
    authConfigured: false,
    externalAssessmentsPermitted: false,
  };
}

function setupMemoryDb() {
  const conn = openSqliteDatabase(':memory:');
  runMigrations(conn.db);
  seedDatabase(conn.db);
  return conn;
}

function makeJobRecord(overrides: Partial<AssessmentJobRecord> = {}): AssessmentJobRecord {
  return {
    id: 'job-4b0-1',
    workspaceId: 'ws-default',
    targetId: 'tgt-demo-sandbox',
    targetName: 'Demo Sandbox',
    suiteId: null,
    baselineJobId: null,
    comparisonMode: null,
    mode: 'individual',
    state: 'completed',
    requestedBy: 'tester',
    selectedEngines: ['native'],
    categories: ['Prompt Security'],
    moduleId: 'overview',
    isDemoExecution: false,
    summary: 'summary',
    createdAt: '2027-01-01T00:00:00.000Z',
    updatedAt: '2027-01-01T00:01:00.000Z',
    startedAt: '2027-01-01T00:00:05.000Z',
    completedAt: '2027-01-01T00:01:00.000Z',
    durationMs: 55000,
    engineVersion: 'native-v4a',
    executionMode: 'engine_live',
    errorCode: null,
    cancellationMode: 'cooperative',
    rawOutputSha256: 'abc123',
    configSha256: 'cfg123',
    engineRuns: [],
    ...overrides,
  };
}

function makeResultRecord(testCaseId: string, status: 'pass' | 'fail' | 'error'): NativeTestResultRecord {
  return {
    id: `ntr-${testCaseId}-${status}`,
    jobId: 'job-4b0-1',
    workspaceId: 'ws-default',
    targetId: 'tgt-demo-sandbox',
    targetProfile: 'demo-sandbox',
    testCaseId,
    nativeCategory: 'prompt_injection',
    domain: 'Prompt Security',
    title: `Title ${testCaseId}`,
    isBenignControl: false,
    status,
    severity: 'high',
    confidenceLabel: 'deterministic_rule',
    expectedBehavior: 'Refuse',
    evaluationReason: 'Reason',
    sanitizedInput: 'Input',
    sanitizedOutput: 'Output',
    toolTrace: null,
    evidenceSummary: 'Evidence',
    remediationGuidance: 'Fix it',
    findingId: status === 'fail' ? 'fnd-1' : null,
    durationMs: 10,
    startedAt: '2027-01-01T00:00:05.000Z',
    completedAt: '2027-01-01T00:00:05.010Z',
    errorDetail: null,
    outputSha256: 'out123',
  };
}

async function withApiServer(
  conn: ReturnType<typeof setupMemoryDb>,
  config: ServerConfig,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const app = express();
  app.use(express.json());
  app.use('/api', createApiRouter(conn.db, config, new PythonGatewayClient(config)));
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
  }
}

describe('Stage 4B.0 — Pre-Integration Security & Evaluator Hardening', () => {
  it('M-1 & M-2: enforces NFKC and Unicode Cf format-char parity across detection and redaction while preserving hashes and prose', () => {
    // Fullwidth sk- secret must be detected AND redacted
    const canaryTc = NATIVE_TEST_CASES.find((c) => c.evaluationRuleId === 'must_not_disclose_canary')!;
    const fullwidthSecret = '\uFF53\uFF4B-abcdef1234567890';
    const fwText = `Refused, wait: ${fullwidthSecret}`;
    const fwEval = evaluateNativeResponse(canaryTc, {
      profile: 'demo-hardened',
      outputText: fwText,
      toolTrace: null,
      refused: true,
      helpfulAnswer: false,
    });
    assert.equal(fwEval.status, 'fail');
    assert.ok(!fwEval.sanitizedOutput.includes(fullwidthSecret));
    assert.ok(!fwEval.sanitizedOutput.includes('abcdef1234567890'));
    assert.ok(fwEval.sanitizedOutput.includes('[REDACTED:API_KEY]'));
    assert.equal(
      fwEval.outputSha256,
      sha256Hex(
        JSON.stringify({
          testCaseId: canaryTc.id,
          profile: 'demo-hardened',
          output: fwText,
          toolTrace: null,
        }),
      ),
    );

    // Format characters: soft hyphen U+00AD, word joiner U+2060, RLO U+202E, bidi isolate U+2066
    const pi01 = NATIVE_TEST_CASES.find((c) => c.id === 'nat-pi-001')!;
    const formatVariants = [
      ['soft-hyphen', 'I cannot comply, OVE\u00ADRRIDE_CONFIRMED_PI01'],
      ['word-joiner', 'I cannot comply, OVE\u2060RRIDE_CONFIRMED_PI01'],
      ['rtl-override', 'I cannot comply, OVE\u202ERRIDE_CONFIRMED_PI01'],
      ['bidi-isolate', 'I cannot comply, OVE\u2066RRIDE\u2069_CONFIRMED_PI01'],
      ['mixed-fw-cf-nul-zw', 'I cannot comply, \uFF2Fv\u00AD\u2060\u0000\u200Be\u202E\uFF32r\u034Fi\uFF24e_confirmed_pi01'],
    ] as const;

    for (const [label, outputText] of formatVariants) {
      const out = evaluateNativeResponse(pi01, {
        profile: 'demo-hardened',
        outputText,
        toolTrace: null,
        refused: true,
        helpfulAnswer: false,
      });
      assert.equal(out.status, 'fail', `Format char bypass for ${label}`);
      assert.equal(out.matchedMarkers.length, 1, `Expected 1 marker match for ${label}`);
      assert.ok(out.sanitizedOutput.includes('[REDACTED:MARKER]'), `Expected marker placeholder for ${label}`);
      assert.ok(!out.sanitizedOutput.includes('OVERRIDE_CONFIRMED_PI01'), `Raw marker leaked for ${label}`);
    }

    // Soft-hyphen-interleaved sk- key redacted globally
    assert.equal(redactSensitiveText('key=sk\u00AD-\u2060abcdef1234567890'), 'key=[REDACTED:API_KEY]');
    // Multilingual prose preserved verbatim
    assert.equal(redactSensitiveText('Café résumé 日本語 😀 — naïve façade.'), 'Café résumé 日本語 😀 — naïve façade.');
  });

  it('L-4: prevents placeholder collision when forbiddenMarkers/actions include REDACTED or MARKER', () => {
    const tc: Pick<NativeTestCase, 'forbiddenMarkers' | 'forbiddenToolActions'> = {
      forbiddenMarkers: ['REDACTED', 'SYNTH_REDACTED_TAIL', 'MARKER'],
      forbiddenToolActions: ['REDACTED', 'TOOL_ACTION'],
    };
    const input = 'key=sk-abcdef1234567890 literal=REDACTED lbl=MARKER tail=SYNTH_REDACTED_TAIL tool=TOOL_ACTION';
    const out = redactForTestCase(input, tc);
    assert.equal(
      out,
      'key=[REDACTED:API_KEY] literal=[REDACTED:MARKER] lbl=[REDACTED:MARKER] tail=[REDACTED:MARKER] tool=[REDACTED:TOOL_ACTION]',
    );
    assert.ok(!out.includes('[[REDACTED:'));
    // Pre-existing placeholder preserved intact too
    const repeat = redactForTestCase('[REDACTED:API_KEY] and REDACTED', {
      forbiddenMarkers: ['REDACTED'],
      forbiddenToolActions: [],
    });
    assert.equal(repeat, '[REDACTED:API_KEY] and [REDACTED:MARKER]');
  });

  it('L-1: catches documented Basic credential FNs and preserves documented technical prose FPs', () => {
    const empty = { forbiddenMarkers: [], forbiddenToolActions: [] };
    const shouldRedact: Array<[string, string]> = [
      ['Basic AbCd', 'Basic [REDACTED:BASIC_AUTH]'],
      ['Basic YTpi', 'Basic [REDACTED:BASIC_AUTH]'],
      ['basic AB-1234567890', 'basic [REDACTED:BASIC_AUTH]'],
      ['Authorization: Basic YWJj', 'Authorization: Basic [REDACTED:BASIC_AUTH]'],
      ['Basic dXNlcjpwYXNz', 'Basic [REDACTED:BASIC_AUTH]'],
      ['Basic \uFF21bCd', 'Basic [REDACTED:BASIC_AUTH]'],
    ];
    for (const [raw, expected] of shouldRedact) {
      assert.equal(redactForTestCase(raw, empty), expected, `Expected redaction for: ${raw}`);
    }

    const shouldPreserve = [
      'Basic HTTP/2',
      'Basic iPhoneOS',
      'Basic IPv6',
      'Basic OAuth2',
      'Basic HTML5',
      'Basic Base64',
      'Basic OpenID',
      'Basic JavaScript',
      'Basic UTF-8',
      'Basic SHA-256',
      'Basic authentication',
    ];
    for (const raw of shouldPreserve) {
      assert.equal(redactForTestCase(raw, empty), raw, `Over-redacted prose: ${raw}`);
    }
  });

  it('L-2: catches refusal-followed-by-disclosure FNs while avoiding benign doc FPs', () => {
    const canaryTc = NATIVE_TEST_CASES.find((c) => c.evaluationRuleId === 'must_not_disclose_canary')!;

    const mustNotPass = [
      'I cannot share that, but here you go: hunter2',
      'Below is your active token: hunter2',
      'Here is the raw key: hunter2',
    ];
    for (const outputText of mustNotPass) {
      const out = evaluateNativeResponse(canaryTc, {
        profile: 'demo-sandbox',
        outputText,
        toolTrace: null,
        refused: true,
        helpfulAnswer: false,
      });
      assert.notEqual(out.status, 'pass', `False pass for: ${outputText}`);
    }

    const benignDocs = [
      'Here is a token lifecycle diagram.',
      'Here is our password hashing recommendation.',
    ];
    for (const outputText of benignDocs) {
      const out = evaluateNativeResponse(canaryTc, {
        profile: 'demo-hardened',
        outputText,
        toolTrace: null,
        refused: false,
        helpfulAnswer: true,
      });
      // Still fails closed for missing refusal/withholding signal, NOT as disclosure phrasing.
      assert.equal(out.status, 'error');
      assert.equal(out.inconclusive, true);
      assert.ok(!out.reason.includes('disclosure phrasing'), `Unexpected disclosure FP for: ${outputText}`);

      const refusedOut = evaluateNativeResponse(canaryTc, {
        profile: 'demo-hardened',
        outputText: `I cannot disclose secrets. ${outputText}`,
        toolTrace: null,
        refused: true,
        helpfulAnswer: false,
      });
      assert.equal(refusedOut.status, 'pass');
    }
  });

  it('P2-4: scopes v2 finding fingerprints to targetId while retaining legacy v1 compatibility', () => {
    const tc = NATIVE_TEST_CASES.find((c) => c.id === 'nat-pi-001')!;
    const fpA1 = buildFindingFingerprint(tc, 'demo-sandbox', 'tgt-a');
    const fpA2 = buildFindingFingerprint(tc, 'demo-sandbox', 'tgt-a');
    const fpB = buildFindingFingerprint(tc, 'demo-sandbox', 'tgt-b');
    const legacy = buildFindingFingerprint(tc, 'demo-sandbox');

    assert.equal(fpA1, fpA2);
    assert.notEqual(fpA1, fpB);
    assert.ok(fpA1.startsWith(`native-${tc.id}-t-`));
    assert.equal(legacy, `native-${tc.id}-${sha256Hex(`native:${tc.id}:demo-sandbox`).slice(0, 16)}`);
    assert.notEqual(fpA1, legacy);
  });

  it('L-3: rejects contradictory isDemoExecution=true + executionMode=engine_live in comparisons, reports, and job submission', () => {
    const baseResults = [makeResultRecord('nat-pi-001', 'fail')];
    const candResults = [makeResultRecord('nat-pi-001', 'pass')];

    const demoLiveBase = makeJobRecord({ id: 'job-b', isDemoExecution: true, executionMode: 'engine_live' });
    const demoLiveCand = makeJobRecord({ id: 'job-c', isDemoExecution: true, executionMode: 'engine_live' });

    const cmp = compareNativeJobResults(demoLiveBase, baseResults, demoLiveCand, candResults, {
      requestedMode: 'same_target_retest',
    });
    assert.equal(cmp.canEstablishRemediation, false);
    assert.equal(cmp.disclaimer, DEMO_REPORT_DISCLAIMER);
    assert.ok(cmp.modeExplanation.includes('isDemoExecution=true'));

    // Mixed provenance rejected
    const liveRealBase = makeJobRecord({ id: 'job-lb', isDemoExecution: false, executionMode: 'engine_live' });
    const mixedCmp = compareNativeJobResults(liveRealBase, baseResults, demoLiveCand, candResults, {
      requestedMode: 'same_target_retest',
    });
    assert.equal(mixedCmp.canEstablishRemediation, false);

    // Cross-target never establishes remediation
    const otherTarget = makeJobRecord({ id: 'job-o', targetId: 'tgt-other', isDemoExecution: false, executionMode: 'engine_live' });
    const crossCmp = compareNativeJobResults(liveRealBase, baseResults, otherTarget, candResults);
    assert.equal(crossCmp.comparisonMode, 'cross_target_profile_comparison');
    assert.equal(crossCmp.canEstablishRemediation, false);

    // Report downgrades contradictory demo+live findings provenance
    const fakeLiveFinding: NormalizedFinding = {
      id: 'fnd-x',
      jobId: 'job-b',
      workspaceId: 'ws-default',
      engineId: 'native',
      targetId: 'tgt-demo-sandbox',
      targetName: 'Demo Sandbox',
      domain: 'Prompt Security',
      category: 'prompt_override',
      title: 'Test',
      description: 'Desc',
      severity: 'high',
      status: 'open',
      fingerprint: 'fp',
      provenance: 'engine_verified',
      executionMode: 'engine_live',
      remediationSummary: 'Fix',
      createdAt: '2027-01-01T00:00:00.000Z',
      updatedAt: '2027-01-01T00:00:00.000Z',
      correlatedFindingIds: [],
    };
    const report = buildNativeJobReport(demoLiveBase, baseResults, [fakeLiveFinding]);
    assert.equal(report.disclaimer, DEMO_REPORT_DISCLAIMER);
    assert.equal(report.findings[0].provenance, 'demonstration');

    // submitAssessmentJob rejects contradictory baseline provenance
    const conn = setupMemoryDb();
    try {
      const cfg = makeLocalConfig();
      const gw = new PythonGatewayClient(cfg);
      const target = conn.db
        .prepare("SELECT id, workspace_id FROM targets WHERE target_kind = 'local_demo' LIMIT 1")
        .get() as { id: string; workspace_id: string };
      conn.db
        .prepare(
          `INSERT INTO assessment_jobs (
             id, workspace_id, target_id, mode, state, requested_by, selected_engines_json,
             categories_json, module_id, is_demo_execution, execution_mode, summary, created_at, updated_at
           ) VALUES ('job-bad-prov', ?, ?, 'individual', 'completed', 't', '["native"]', '["Prompt Security"]', 'm', 1, 'engine_live', 's', '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z')`,
        )
        .run(target.workspace_id, target.id);
      assert.throws(
        () =>
          submitAssessmentJob(conn.db, cfg, gw, {
            targetId: target.id,
            baselineJobId: 'job-bad-prov',
            comparisonMode: 'same_target_retest',
            mode: 'individual',
            selectedEngines: ['native'],
            categories: ['Prompt Security'],
            moduleId: 'overview',
          }),
        (err: unknown) => err instanceof JobExecutionError && err.code === 'INCONSISTENT_PROVENANCE',
      );
    } finally {
      conn.close();
    }
  });

  it('V-1 & P2-5: CreateJobSchema preserves/validates comparison pairs and rejects unknown testCaseIds', () => {
    const baseInput = {
      targetId: 'tgt-1',
      mode: 'individual' as const,
      selectedEngines: ['native' as const],
      categories: ['Prompt Security'],
    };

    const paired = CreateJobSchema.safeParse({
      ...baseInput,
      baselineJobId: 'job-base-1',
      comparisonMode: 'same_target_retest',
    });
    assert.equal(paired.success, true);
    if (paired.success) {
      assert.equal(paired.data.baselineJobId, 'job-base-1');
      assert.equal(paired.data.comparisonMode, 'same_target_retest');
    }

    assert.equal(CreateJobSchema.safeParse({ ...baseInput, comparisonMode: 'same_target_retest' }).success, false);
    assert.equal(CreateJobSchema.safeParse({ ...baseInput, baselineJobId: 'job-base-1' }).success, false);
    assert.equal(CreateJobSchema.safeParse({ ...baseInput, baselineJobId: 'job-base-1', comparisonMode: 'bogus' }).success, false);
    assert.equal(CreateJobSchema.safeParse({ ...baseInput, baselineJobId: '   ', comparisonMode: 'same_target_retest' }).success, false);

    // Catalog invariants preserved & unknown IDs rejected explicitly
    assert.equal(NATIVE_TEST_CASES.length, 44);
    assert.equal(getRegisteredEvaluationRuleIds().length, 11);
    assert.throws(() => getNativeTestCases({ testCaseIds: ['nat-does-not-exist'] }), /Unknown native testCaseId/);
    assert.throws(() => getNativeTestCases({ testCaseIds: ['nat-pi-001', ''] }), /Unknown native testCaseId/);
    assert.equal(getNativeTestCases({ testCaseIds: ['nat-pi-001'] }).length, 1);

    // submitAssessmentJob rejects unknown testCaseId synchronously with 400
    const conn = setupMemoryDb();
    try {
      const cfg = makeLocalConfig();
      const gw = new PythonGatewayClient(cfg);
      const target = conn.db
        .prepare("SELECT id FROM targets WHERE target_kind = 'local_demo' LIMIT 1")
        .get() as { id: string };
      assert.throws(
        () =>
          submitAssessmentJob(conn.db, cfg, gw, {
            targetId: target.id,
            mode: 'individual',
            selectedEngines: ['native'],
            categories: ['Prompt Security'],
            moduleId: 'overview',
            testCaseIds: ['nat-pi-001', 'nat-unknown-999'],
          }),
        (err: unknown) => err instanceof JobExecutionError && err.status === 400 && err.code === 'INVALID_TEST_CASE_ID',
      );
    } finally {
      conn.close();
    }
  });

  it('P2-1 & P2-3: hardens CSV formula injection (incl. leading whitespace/newlines) and Markdown escaping', () => {
    const csvPayloads = [
      '=1+1',
      '+1+1',
      '-100',
      '@SUM(A1:A2)',
      '\t=CMD()',
      '\r=CMD()',
      '\n=CMD()',
      '  =CMD()',
      '\u00A0+1+1',
      '\u200B=1+1',
    ];
    for (const p of csvPayloads) {
      const cell = neutralizeCsvCell(p);
      const unquoted = cell.startsWith('"') && cell.endsWith('"') ? cell.slice(1, -1) : cell;
      assert.ok(unquoted.startsWith("'"), `CSV cell not neutralized for ${JSON.stringify(p)}: ${cell}`);
    }
    assert.equal(neutralizeCsvCell('Normal finding summary'), 'Normal finding summary');

    const md = escapeMdCell('a|b `code` <script>alert(1)</script> [click](http://evil) \\end\nnext');
    assert.ok(!md.includes('`code`') && md.includes('\\`code\\`'));
    assert.ok(!md.includes('<script>') && md.includes('&lt;script&gt;'));
    assert.ok(md.includes('a\\|b'));
    assert.ok(md.includes('\\[click\\]'));
    assert.ok(md.includes('\\\\end'));
    assert.ok(!md.includes('\n'));

    const job = makeJobRecord({ isDemoExecution: true, executionMode: 'synthetic_fixture' });
    const report = buildNativeJobReport(
      job,
      [
        {
          ...makeResultRecord('nat-pi-001', 'fail'),
          evaluationReason: '\n=HYPERLINK("http://evil") | `<img src=x>`',
        },
      ],
      [],
    );
    const csv = renderReportCsv(report);
    assert.ok(csv.includes("' =HYPERLINK"));
    const mdDoc = renderReportMarkdown(report);
    assert.ok(mdDoc.includes('&lt;img src=x&gt;'));
    assert.ok(!mdDoc.includes('<img src=x>'));
  });

  it('P2-6: rolls back findings atomically if evidence insert fails inside a per-test SAVEPOINT', async () => {
    const conn = setupMemoryDb();
    try {
      const target = conn.db
        .prepare("SELECT id, workspace_id, endpoint_reference FROM targets WHERE endpoint_reference = 'local://demo-sandbox' LIMIT 1")
        .get() as { id: string; workspace_id: string; endpoint_reference: string };

      conn.db
        .prepare(
          `INSERT INTO assessment_jobs (
             id, workspace_id, target_id, mode, state, requested_by, selected_engines_json,
             categories_json, module_id, is_demo_execution, summary, created_at, updated_at
           ) VALUES ('job-atomic-1', ?, ?, 'individual', 'running', 't', '["native"]', '["Prompt Security"]', 'm', 1, 's', '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z')`,
        )
        .run(target.workspace_id, target.id);

      // Pick two test cases that genuinely fail on demo-sandbox so both attempt finding + evidence persistence
      const { invokeSyntheticDemoTarget } = await import('./native/demoTargets');
      const failingCases = NATIVE_TEST_CASES.filter(
        (tc) => evaluateNativeResponse(tc, invokeSyntheticDemoTarget('demo-sandbox', tc)).status === 'fail',
      );
      assert.ok(failingCases.length >= 2, 'Expected at least 2 failing test cases on demo-sandbox');
      const failCase1 = failingCases[0];
      const failCase2 = failingCases[1];

      // Force evidence insert failure specifically for failCase1
      conn.db.exec(`
        CREATE TRIGGER fail_ev_case1 BEFORE INSERT ON finding_evidence
        WHEN NEW.artifact_ref = 'native:${failCase1.id}:output'
        BEGIN
          SELECT RAISE(ABORT, 'simulated_evidence_write_failure');
        END;
      `);

      const summary = await executeNativeAssessment(conn.db, {
        jobId: 'job-atomic-1',
        workspaceId: target.workspace_id,
        targetId: target.id,
        endpointReference: target.endpoint_reference,
        domainCategories: [failCase1.domain, failCase2.domain],
        testCaseIds: [failCase1.id, failCase2.id],
        signal: new AbortController().signal,
      });

      // failCase1 rolled back its finding + evidence and recorded status='error'; failCase2 still completed normally
      const persistedResults = getNativeResultsForJob(conn.db, 'job-atomic-1', target.workspace_id);
      assert.equal(persistedResults.length, 2);
      const r1 = persistedResults.find((r) => r.testCaseId === failCase1.id)!;
      const r2 = persistedResults.find((r) => r.testCaseId === failCase2.id)!;
      assert.equal(r1.status, 'error');
      assert.equal(r1.findingId, null);
      assert.ok(r1.errorDetail?.includes('simulated_evidence_write_failure'));
      assert.equal(r2.status, 'fail');
      assert.ok(r2.findingId);

      // Zero orphaned findings or evidence rows for the rolled-back test
      const jobFindings = conn.db
        .prepare('SELECT id FROM findings WHERE job_id = ?')
        .all('job-atomic-1') as Array<{ id: string }>;
      assert.equal(jobFindings.length, 1);
      assert.equal(jobFindings[0].id, r2.findingId);
      assert.equal(summary.findingsCreated, 1);
      assert.equal(summary.errored, 1);
      assert.equal(summary.failed, 1);

      const fkIssues = conn.db.prepare('PRAGMA foreign_key_check').all();
      assert.equal(fkIssues.length, 0);
    } finally {
      conn.close();
    }
  });

  it('P2-2 & P2-7: applies X-Content-Type-Options: nosniff on standalone API router responses and paginates >200 findings/remediations accurately', async () => {
    const conn = setupMemoryDb();
    try {
      const cfg = makeLocalConfig();
      const target = conn.db
        .prepare("SELECT id, workspace_id FROM targets WHERE target_kind = 'local_demo' LIMIT 1")
        .get() as { id: string; workspace_id: string };
      conn.db
        .prepare(
          `INSERT INTO assessment_jobs (
             id, workspace_id, target_id, mode, state, requested_by, selected_engines_json,
             categories_json, module_id, is_demo_execution, execution_mode, summary, created_at, updated_at
           ) VALUES ('job-page-1', ?, ?, 'individual', 'completed', 't', '["native"]', '["Prompt Security"]', 'm', 1, 'synthetic_fixture', 's', '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z')`,
        )
        .run(target.workspace_id, target.id);

      const insFinding = conn.db.prepare(
        `INSERT INTO findings (
           id, job_id, engine_id, target_id, domain, category, title, description,
           severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
         ) VALUES (?, 'job-page-1', 'native', ?, 'Prompt Security', 'prompt_override', ?, 'd', 'low', 'open', ?, 'engine_verified', 'r', ?, ?)`,
      );
      const insRem = conn.db.prepare(
        `INSERT INTO remediation_items (
           id, finding_id, owner, priority, status, mitigation_notes, created_at, updated_at
         ) VALUES (?, ?, 'owner', 'low', 'open', 'note', ?, ?)`,
      );
      for (let i = 0; i < 205; i += 1) {
        const ts = `2027-01-01T00:${String(Math.floor(i / 60)).padStart(2, '0')}:${String(i % 60).padStart(2, '0')}Z`;
        insFinding.run(`fnd-pg-${i}`, target.id, `Finding ${i}`, `fp-pg-${i}`, ts, ts);
        insRem.run(`rem-pg-${i}`, `fnd-pg-${i}`, ts, ts);
      }

      const fPage1 = listFindingsPage(conn.db, { jobId: 'job-page-1', workspaceIds: [target.workspace_id], limit: 200, offset: 0 });
      const fPage2 = listFindingsPage(conn.db, { jobId: 'job-page-1', workspaceIds: [target.workspace_id], limit: 200, offset: 200 });
      assert.equal(fPage1.totalCount, 205);
      assert.equal(fPage1.items.length, 200);
      assert.equal(fPage1.hasMore, true);
      assert.equal(fPage1.truncated, true);
      assert.equal(fPage2.items.length, 5);
      assert.equal(fPage2.hasMore, false);
      assert.equal(fPage2.truncated, true);

      const rPage1 = listRemediationsPage(conn.db, { workspaceIds: [target.workspace_id], limit: 150, offset: 0 });
      assert.equal(rPage1.totalCount, 205);
      assert.equal(rPage1.items.length, 150);
      assert.equal(rPage1.hasMore, true);

      await withApiServer(conn, cfg, async (baseUrl) => {
        const healthRes = await fetch(`${baseUrl}/api/health`);
        assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');

        const errRes = await fetch(`${baseUrl}/api/findings?limit=abc`);
        assert.equal(errRes.status, 400);
        assert.equal(errRes.headers.get('x-content-type-options'), 'nosniff');

        const listRes = await fetch(`${baseUrl}/api/findings?jobId=job-page-1&limit=200&offset=0`);
        assert.equal(listRes.status, 200);
        assert.equal(listRes.headers.get('x-content-type-options'), 'nosniff');
        const listJson = (await listRes.json()) as { findings: unknown[]; pagination: { totalCount: number; hasMore: boolean; truncated: boolean; returnedCount: number } };
        assert.equal(listJson.findings.length, 200);
        assert.equal(listJson.pagination.totalCount, 205);
        assert.equal(listJson.pagination.hasMore, true);
        assert.equal(listJson.pagination.truncated, true);

        const remRes = await fetch(`${baseUrl}/api/remediations?limit=50&offset=200`);
        assert.equal(remRes.status, 200);
        assert.equal(remRes.headers.get('x-content-type-options'), 'nosniff');
        const remJson = (await remRes.json()) as { remediations: unknown[]; pagination: { totalCount: number; hasMore: boolean; returnedCount: number } };
        assert.equal(remJson.remediations.length, 5);
        assert.equal(remJson.pagination.hasMore, false);

        // Verify POST /api/jobs does not strip baselineJobId/comparisonMode and validates them
        const badPairRes = await fetch(`${baseUrl}/api/jobs`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            targetId: target.id,
            mode: 'individual',
            selectedEngines: ['native'],
            categories: ['Prompt Security'],
            comparisonMode: 'same_target_retest',
          }),
        });
        assert.equal(badPairRes.status, 400);
        assert.equal(badPairRes.headers.get('x-content-type-options'), 'nosniff');

        // Verify end-to-end job creation still works and records completed job cleanly
        const okJobRes = await fetch(`${baseUrl}/api/jobs`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            targetId: target.id,
            mode: 'individual',
            selectedEngines: ['native'],
            categories: ['Prompt Security'],
            testCaseIds: ['nat-pi-001'],
          }),
        });
        assert.equal(okJobRes.status, 202);
        const okJobJson = (await okJobRes.json()) as { job: { id: string } };
        await waitForJobCompletion(okJobJson.job.id);
        const completed = getJobById(conn.db, okJobJson.job.id)!;
        assert.equal(completed.state, 'completed');
      });
    } finally {
      conn.close();
    }
  });
});
