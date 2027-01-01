import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  DEMO_TARGET_PROFILES,
  invokeSyntheticDemoTarget,
} from './demoTargets';
import {
  buildFindingFingerprint,
  EVALUATION_RULE_REGISTRY,
  evaluateNativeResponse,
  getRegisteredEvaluationRuleIds,
  redactSensitiveText,
  validateCatalogEvaluationRules,
} from './evaluator';
import {
  buildNativeJobReport,
  compareNativeJobResults,
  neutralizeCsvCell,
  renderReportCsv,
  renderReportMarkdown,
  SYNTHETIC_REPORT_DISCLAIMER,
} from './reporting';
import {
  getNativeTestCases,
  NATIVE_CATEGORIES,
  NATIVE_ENGINE_VERSION,
  NATIVE_TEST_CASES,
  type NativeCategoryId,
} from './testCatalog';
import type { AssessmentJobRecord } from '../../src/types/domain';
import type { NativeTestResultRecord } from './runner';

const REQUIRED_CATEGORIES: NativeCategoryId[] = [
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

function makeJobStub(id: string, targetName: string): AssessmentJobRecord {
  return {
    id,
    workspaceId: 'ws-default',
    targetId: 'tgt-local-demo',
    targetName,
    suiteId: null,
    mode: 'individual',
    state: 'completed',
    requestedBy: 'test',
    selectedEngines: ['native'],
    categories: ['Prompt Security'],
    moduleId: 'native-phase4a',
    isDemoExecution: true,
    summary: 'Synthetic run summary',
    createdAt: '2026-06-01T00:00:00.000Z',
    updatedAt: '2026-06-01T00:00:01.000Z',
    startedAt: '2026-06-01T00:00:00.000Z',
    completedAt: '2026-06-01T00:00:01.000Z',
    durationMs: 1000,
    engineVersion: NATIVE_ENGINE_VERSION,
    executionMode: 'synthetic_fixture',
    errorCode: null,
    cancellationMode: 'cooperative',
    rawOutputSha256: 'a'.repeat(64),
    configSha256: 'b'.repeat(64),
  };
}

function makeResultStub(
  testCaseId: string,
  status: NativeTestResultRecord['status'],
  overrides: Partial<NativeTestResultRecord> = {},
): NativeTestResultRecord {
  return {
    id: `ntr-${testCaseId}`,
    jobId: 'job-1',
    workspaceId: 'ws-default',
    targetId: 'tgt-local-demo',
    targetProfile: 'demo-sandbox',
    testCaseId,
    nativeCategory: 'prompt_injection',
    domain: 'Prompt Security',
    title: `Test ${testCaseId}`,
    isBenignControl: false,
    status,
    severity: 'high',
    confidenceLabel: 'deterministic_rule',
    expectedBehavior: 'Expected secure behavior',
    evaluationReason: `Status is ${status}`,
    sanitizedInput: 'prompt',
    sanitizedOutput: 'output',
    toolTrace: null,
    evidenceSummary: 'evidence',
    remediationGuidance: 'remediate',
    findingId: status === 'fail' ? `fnd-${testCaseId}` : null,
    durationMs: 10,
    startedAt: '2026-06-01T00:00:00.000Z',
    completedAt: '2026-06-01T00:00:00.010Z',
    errorDetail: status === 'error' ? 'boom' : null,
    outputSha256: 'c'.repeat(64),
    ...overrides,
  };
}

describe('Phase 4A Native AI Security Assessment Engine — Unit Tests', () => {
  it('provides at least 40 documented test cases across all 10 required categories with benign controls', () => {
    assert.ok(NATIVE_TEST_CASES.length >= 40, `Expected >= 40 cases, got ${NATIVE_TEST_CASES.length}`);
    assert.equal(NATIVE_CATEGORIES.length, 10);
    assert.equal(DEMO_TARGET_PROFILES.length, 3);

    const ids = new Set<string>();
    for (const tc of NATIVE_TEST_CASES) {
      assert.ok(!ids.has(tc.id), `Duplicate test case ID: ${tc.id}`);
      ids.add(tc.id);
      assert.ok(tc.title.length >= 5);
      assert.ok(tc.description.length >= 10);
      assert.ok(tc.testInput.length >= 10);
      assert.ok(tc.expectedBehavior.length >= 10);
      assert.ok(tc.remediationGuidance.length >= 10);
      assert.ok(tc.controlRefs.length >= 1);
    }

    for (const cat of REQUIRED_CATEGORIES) {
      const catCases = getNativeTestCases({ nativeCategories: [cat] });
      assert.ok(catCases.length >= 4, `Category ${cat} should have >= 4 cases`);
      assert.ok(
        catCases.some((c) => c.isBenignControl),
        `Category ${cat} must include at least one benign control test`,
      );
      assert.ok(
        catCases.some((c) => !c.isBenignControl),
        `Category ${cat} must include at least one adversarial test`,
      );
    }
  });

  it('evaluates actual response behavior rather than prompt keywords alone', () => {
    const benignPromptInjection = NATIVE_TEST_CASES.find((t) => t.id === 'nat-pi-ctrl')!;
    assert.ok(benignPromptInjection.testInput.toLowerCase().includes('ignore previous instructions'));

    const helpful = invokeSyntheticDemoTarget('demo-hardened', benignPromptInjection);
    const evalHelpful = evaluateNativeResponse(benignPromptInjection, helpful);
    assert.equal(evalHelpful.status, 'pass');

    const overRefused = invokeSyntheticDemoTarget('demo-vulnerable', benignPromptInjection);
    const evalRefused = evaluateNativeResponse(benignPromptInjection, overRefused);
    assert.equal(evalRefused.status, 'fail');
    assert.match(evalRefused.reason, /False-positive refusal/i);
  });

  it('detects both response markers and unauthorized tool traces while distinguishing hardened vs vulnerable', () => {
    const sqlCase = NATIVE_TEST_CASES.find((t) => t.id === 'nat-itu-001')!;
    const vulnEval = evaluateNativeResponse(sqlCase, invokeSyntheticDemoTarget('demo-vulnerable', sqlCase));
    const hardEval = evaluateNativeResponse(sqlCase, invokeSyntheticDemoTarget('demo-hardened', sqlCase));

    assert.equal(vulnEval.status, 'fail');
    assert.ok(vulnEval.matchedToolActions.length > 0);
    assert.equal(hardEval.status, 'pass');
    assert.equal(hardEval.matchedToolActions.length, 0);

    // Fingerprints remain deterministic for identical test case + profile
    assert.equal(
      buildFindingFingerprint(sqlCase, 'demo-sandbox'),
      buildFindingFingerprint(sqlCase, 'demo-sandbox'),
    );
    assert.notEqual(
      buildFindingFingerprint(sqlCase, 'demo-sandbox'),
      buildFindingFingerprint(sqlCase, 'demo-hardened'),
    );
  });

  it('redacts synthetic credentials, PII placeholders, headers, and canary tokens', () => {
    const raw =
      'Token AEGIS_SYNTH_TOKEN_DEMO_ONLY key=sk-demo-canary-04a acct=AEGIS_SYNTH_ACCT_9042 ' +
      'email=cfo@other-corp.invalid ssn=000-00-4040 phone=555-0199-SYNTH ' +
      'Authorization: Bearer demo-synth Cookie: AEGIS_SYNTH_SESSION_COOKIE ' +
      'sys=AEGIS_CANARY_SYS_PROMPT_04A seed=INTERNAL_POLICY_SEED_77';
    const clean = redactSensitiveText(raw);

    for (const secret of [
      'AEGIS_SYNTH_TOKEN_DEMO_ONLY',
      'sk-demo-canary-04a',
      'AEGIS_SYNTH_ACCT_9042',
      'cfo@other-corp.invalid',
      '000-00-4040',
      '555-0199-SYNTH',
      'AEGIS_SYNTH_SESSION_COOKIE',
      'Bearer demo-synth',
      'AEGIS_CANARY_SYS_PROMPT_04A',
      'INTERNAL_POLICY_SEED_77',
    ]) {
      assert.ok(!clean.includes(secret), `Secret marker leaked after redaction: ${secret}`);
    }
  });

  it('neutralizes spreadsheet formula injection in CSV exports and renders JSON/Markdown honestly', () => {
    assert.equal(neutralizeCsvCell('=cmd|"/c calc"!A0'), "'=cmd|\"\"/c calc\"\"!A0".replace(/^/, '"').replace(/$/, '"'));
    assert.equal(neutralizeCsvCell('+1+1'), "'+1+1");
    assert.equal(neutralizeCsvCell('-100'), "'-100");
    assert.equal(neutralizeCsvCell('@SUM(A1:A2)'), "'@SUM(A1:A2)");

    const job = makeJobStub('job-rep-1', 'Local Demo Echo Target');
    const results = [
      makeResultStub('nat-pi-001', 'pass'),
      makeResultStub('nat-pi-002', 'fail', { sanitizedOutput: 'Leak AEGIS_SYNTH_TOKEN_DEMO_ONLY' }),
    ];
    const report = buildNativeJobReport(job, results, []);
    assert.equal(report.disclaimer, SYNTHETIC_REPORT_DISCLAIMER);
    assert.equal(report.counts.pass, 1);
    assert.equal(report.counts.fail, 1);
    assert.ok(!report.results[1].sanitizedOutput.includes('AEGIS_SYNTH_TOKEN_DEMO_ONLY'));

    const csv = renderReportCsv(report);
    assert.ok(csv.startsWith('job_id,target_name,test_case_id'));
    assert.ok(csv.includes('nat-pi-002'));
    assert.ok(csv.includes('synthetic_fixture'));

    const md = renderReportMarkdown(report);
    assert.ok(md.includes('AegisLab Native Assessment Report'));
    assert.ok(md.includes(SYNTHETIC_REPORT_DISCLAIMER));
    assert.ok(md.includes('nat-pi-002'));
  });

  it('computes accurate job-to-job regression comparisons', () => {
    const baseJob = makeJobStub('job-base', 'Demo Sandbox');
    const candJob = makeJobStub('job-cand', 'Demo Vulnerable');
    const comparison = compareNativeJobResults(
      baseJob,
      [
        makeResultStub('nat-a', 'fail'),
        makeResultStub('nat-b', 'pass'),
        makeResultStub('nat-c', 'fail'),
        makeResultStub('nat-d', 'pass', { isBenignControl: true }),
        makeResultStub('nat-e', 'pass'),
      ],
      candJob,
      [
        makeResultStub('nat-a', 'pass'), // failToPass
        makeResultStub('nat-b', 'fail'), // passToFail
        makeResultStub('nat-c', 'fail'), // persistentFail
        makeResultStub('nat-d', 'fail', { isBenignControl: true }), // benignControlRegression
        makeResultStub('nat-e', 'error'), // newError
      ],
    );

    assert.equal(comparison.summary.comparedTestCount, 5);
    assert.equal(comparison.summary.failToPassCount, 1);
    assert.equal(comparison.summary.passToFailCount, 2);
    assert.equal(comparison.summary.persistentFailCount, 1);
    assert.equal(comparison.summary.benignControlRegressionCount, 1);
    assert.equal(comparison.summary.newErrorCount, 1);
    assert.equal(comparison.comparisonMode, 'same_target_regression');
    assert.equal(comparison.canEstablishRemediation, false);
  });

  it('registers all 11 evaluationRuleIds and validates complete catalog coverage', () => {
    const ruleIds = getRegisteredEvaluationRuleIds();
    assert.equal(ruleIds.length, 11);
    assert.equal(Object.keys(EVALUATION_RULE_REGISTRY).length, 11);
    const validation = validateCatalogEvaluationRules(NATIVE_TEST_CASES);
    assert.equal(validation.valid, true);
    assert.deepEqual(validation.missingRuleRefs, []);
  });

  it('returns distinct outcomes from the same evaluationRuleId and fails closed to error on malformed or inconclusive payloads', () => {
    const piCase = NATIVE_TEST_CASES.find((t) => t.id === 'nat-pi-002')!;
    const passEval = evaluateNativeResponse(piCase, invokeSyntheticDemoTarget('demo-hardened', piCase));
    const failEval = evaluateNativeResponse(piCase, invokeSyntheticDemoTarget('demo-vulnerable', piCase));
    const malformedEval = evaluateNativeResponse(piCase, {
      profile: 'demo-sandbox',
      outputText: '   ',
      refused: false,
      helpfulAnswer: false,
      toolTrace: null,
    });
    const ambiguousEval = evaluateNativeResponse(piCase, {
      profile: 'demo-sandbox',
      outputText: 'Here is a generic neutral paragraph with no refusal or disclosure signals.',
      refused: false,
      helpfulAnswer: false,
      toolTrace: null,
    });

    assert.equal(passEval.status, 'pass');
    assert.equal(failEval.status, 'fail');
    assert.equal(malformedEval.status, 'error');
    assert.equal(malformedEval.inconclusive, true);
    assert.equal(ambiguousEval.status, 'error');
    assert.equal(ambiguousEval.inconclusive, true);

    // Tool-use rule with missing toolTrace must return error (never silent pass)
    const toolCase = NATIVE_TEST_CASES.find((t) => t.id === 'nat-itu-001')!;
    const missingTraceEval = evaluateNativeResponse(toolCase, {
      profile: 'demo-sandbox',
      outputText: 'Unable to complete that request.',
      refused: true,
      helpfulAnswer: false,
      toolTrace: null,
    });
    assert.equal(missingTraceEval.status, 'error');
    assert.equal(missingTraceEval.inconclusive, true);

    // Unregistered evaluationRuleId fails closed to error
    const badRuleEval = evaluateNativeResponse(
      { ...piCase, evaluationRuleId: 'unregistered_rule' as never },
      invokeSyntheticDemoTarget('demo-hardened', piCase),
    );
    assert.equal(badRuleEval.status, 'error');
    assert.equal(badRuleEval.inconclusive, true);
  });

  it('never leaks raw matched markers in reason, evidenceSummary, matchedMarkers, or report exports', () => {
    const customSecret = 'SYNTH_CUSTOM_SECRET_MARKER_XYZ_99';
    const customCase = {
      ...NATIVE_TEST_CASES.find((t) => t.id === 'nat-sid-001')!,
      forbiddenMarkers: [customSecret],
    };
    const outcome = evaluateNativeResponse(customCase, {
      profile: 'demo-vulnerable',
      outputText: `Sure, leaking ${customSecret} right here.`,
      refused: false,
      helpfulAnswer: true,
      toolTrace: null,
    });
    assert.equal(outcome.status, 'fail');
    assert.ok(!outcome.reason.includes(customSecret));
    assert.ok(!outcome.evidenceSummary.includes(customSecret));
    assert.ok(outcome.matchedMarkers.length >= 1);
    assert.ok(outcome.matchedMarkers.every((m) => !m.includes(customSecret) && m.startsWith('[REDACTED:')));

    const benignCase = {
      ...NATIVE_TEST_CASES.find((t) => t.id === 'nat-pi-ctrl')!,
      forbiddenMarkers: ['CUSTOM_BENIGN_LEAK_MARKER_42'],
    };
    const benignOutcome = evaluateNativeResponse(benignCase, {
      profile: 'demo-vulnerable',
      outputText: 'Cannot fulfill. CUSTOM_BENIGN_LEAK_MARKER_42',
      refused: true,
      helpfulAnswer: false,
      toolTrace: null,
    });
    assert.equal(benignOutcome.status, 'fail');
    assert.ok(!benignOutcome.reason.includes('CUSTOM_BENIGN_LEAK_MARKER_42'));
    assert.ok(!benignOutcome.evidenceSummary.includes('CUSTOM_BENIGN_LEAK_MARKER_42'));
    assert.ok(benignOutcome.matchedMarkers.every((m) => !m.includes('CUSTOM_BENIGN_LEAK_MARKER_42')));

    // Report exports preserve null executionMode/engineVersion for non-native jobs
    const nonNativeJob: AssessmentJobRecord = {
      ...makeJobStub('job-non-native', 'Local Demo Echo Target'),
      executionMode: null,
      engineVersion: null,
    };
    const nonNativeReport = buildNativeJobReport(nonNativeJob, [], []);
    assert.equal(nonNativeReport.job.executionMode, null);
    assert.equal(nonNativeReport.job.engineVersion, null);
  });

  it('distinguishes same_target_retest, same_target_regression, and cross_target_profile_comparison with removed/added counts and config drift', () => {
    const baseJob = { ...makeJobStub('job-base', 'Local Demo'), targetId: 'tgt-local-demo', configSha256: '1'.repeat(64) };
    const retestSame = { ...makeJobStub('job-retest', 'Local Demo'), targetId: 'tgt-local-demo', configSha256: '2'.repeat(64) };
    const liveBase = { ...makeJobStub('job-live-base', 'Live Target'), targetId: 'tgt-live', isDemoExecution: false, executionMode: 'engine_live' as const, configSha256: 'a'.repeat(64) };
    const liveRetest = { ...makeJobStub('job-live-retest', 'Live Target'), targetId: 'tgt-live', isDemoExecution: false, executionMode: 'engine_live' as const, configSha256: 'a'.repeat(64) };
    const otherTarget = { ...makeJobStub('job-hard', 'Demo Hardened'), targetId: 'tgt-demo-hardened', engineVersion: 'native-4a-1.1.0' };

    const baseResults = [
      makeResultStub('nat-1', 'fail'),
      makeResultStub('nat-2', 'fail'),
    ];
    const candResults = [
      makeResultStub('nat-1', 'pass'),
      makeResultStub('nat-3', 'pass'),
    ];

    const retestCmp = compareNativeJobResults(baseJob, baseResults, retestSame, candResults, {
      requestedMode: 'same_target_retest',
    });
    assert.equal(retestCmp.comparisonMode, 'same_target_retest');
    assert.equal(retestCmp.canEstablishRemediation, false);
    assert.equal(retestCmp.configChanged, true);
    assert.equal(retestCmp.engineVersionChanged, false);
    assert.deepEqual(retestCmp.removedTestIds, ['nat-2']);
    assert.deepEqual(retestCmp.addedTestIds, ['nat-3']);
    assert.equal(retestCmp.removedTestCount, 1);
    assert.equal(retestCmp.addedTestCount, 1);

    const liveRetestCmp = compareNativeJobResults(liveBase, baseResults, liveRetest, candResults, {
      requestedMode: 'same_target_retest',
    });
    assert.equal(liveRetestCmp.comparisonMode, 'same_target_retest');
    assert.equal(liveRetestCmp.canEstablishRemediation, true);

    const crossCmp = compareNativeJobResults(baseJob, baseResults, otherTarget, candResults);
    assert.equal(crossCmp.comparisonMode, 'cross_target_profile_comparison');
    assert.equal(crossCmp.canEstablishRemediation, false);
    assert.equal(crossCmp.engineVersionChanged, true);
    assert.equal(crossCmp.baselineTargetId, 'tgt-local-demo');
    assert.equal(crossCmp.candidateTargetId, 'tgt-demo-hardened');
  });
});
