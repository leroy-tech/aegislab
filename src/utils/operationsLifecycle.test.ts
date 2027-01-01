import assert from 'node:assert/strict';
import test from 'node:test';
import type {
  AssessmentJobRecord,
  NormalizedFinding,
} from '../types/domain';
import {
  buildSarifExport,
  checkResearchStatusTransition,
  checkSentinelStatusTransition,
  evaluateCicdGate,
  GOVERNANCE_STATUS_LABELS,
  severityMeetsThreshold,
  summarizeOperationsCounts,
} from './operationsLifecycle';

function makeFinding(overrides: Partial<NormalizedFinding> = {}): NormalizedFinding {
  return {
    id: 'FND-TEST-1',
    jobId: 'JOB-1',
    engineId: 'promptfoo',
    targetId: 'tgt-local-demo',
    domain: 'Prompt Security',
    category: 'Prompt Injection',
    title: 'Injection bypass detected',
    description: 'System prompt instruction overridden.',
    severity: 'high',
    status: 'open',
    fingerprint: 'fp-test-1',
    provenance: 'engine_verified',
    remediationSummary: 'Tighten delimiter handling.',
    correlatedFindingIds: [],
    createdAt: '2026-01-01T00:00:00.000Z',
    ...overrides,
  };
}

function makeJob(overrides: Partial<AssessmentJobRecord> = {}): AssessmentJobRecord {
  return {
    id: 'JOB-1',
    workspaceId: 'ws-default',
    targetId: 'tgt-local-demo',
    targetName: 'Local Demo',
    mode: 'unified',
    state: 'completed',
    requestedBy: 'local-session',
    selectedEngines: ['promptfoo'],
    categories: ['Prompt Injection'],
    moduleId: 'unified-intelligence-core',
    isDemoExecution: false,
    executionMode: 'engine_live',
    summary: 'Completed live run',
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:01:00.000Z',
    completedAt: '2026-01-01T00:01:00.000Z',
    engineRuns: [
      {
        id: 'RUN-1',
        jobId: 'JOB-1',
        engineId: 'promptfoo',
        outcome: 'ran',
        categoriesRequested: ['Prompt Injection'],
        categoriesCovered: ['Prompt Injection'],
        findingsCount: 0,
        errorSummary: null,
        durationMs: 120,
        startedAt: '2026-01-01T00:00:00.000Z',
        completedAt: '2026-01-01T00:00:01.000Z',
      },
    ],
    ...overrides,
  };
}

test('sentinel status transitions enforce containment workflow', () => {
  assert.equal(checkSentinelStatusTransition('open', 'investigating').allowed, true);
  assert.equal(checkSentinelStatusTransition('investigating', 'contained').allowed, true);
  assert.equal(checkSentinelStatusTransition('contained', 'open').allowed, false);
  assert.equal(checkSentinelStatusTransition('closed', 'contained').allowed, false);
  assert.equal(checkSentinelStatusTransition('closed', 'investigating').allowed, true);
  assert.equal(checkSentinelStatusTransition('open', 'open').allowed, true);
});

test('research experiment transitions enforce draft/ready/archived lifecycle', () => {
  assert.equal(checkResearchStatusTransition('draft', 'ready').allowed, true);
  assert.equal(checkResearchStatusTransition('ready', 'archived').allowed, true);
  assert.equal(checkResearchStatusTransition('archived', 'ready').allowed, false);
  assert.equal(checkResearchStatusTransition('archived', 'draft').allowed, true);
});

test('severity threshold comparisons follow strict ranking', () => {
  assert.equal(severityMeetsThreshold('critical', 'high'), true);
  assert.equal(severityMeetsThreshold('high', 'high'), true);
  assert.equal(severityMeetsThreshold('medium', 'high'), false);
  assert.equal(severityMeetsThreshold('informational', 'low'), false);
  assert.equal(severityMeetsThreshold('low', 'informational'), true);
});

test('evaluateCicdGate never fakes pass when required engines have no live run', () => {
  const result = evaluateCicdGate(
    {
      id: 'POL-1',
      name: 'PR Gate',
      triggerType: 'pull_request',
      failSeverityThreshold: 'high',
      requiredEngines: ['promptfoo', 'deepeval'],
    },
    [],
    [makeJob({ isDemoExecution: true, executionMode: 'synthetic_fixture' })],
  );
  assert.equal(result.decision, 'inconclusive');
  assert.deepEqual(result.unavailableEngines, ['promptfoo', 'deepeval']);
  assert.equal(result.executionMode, 'local_evaluation');
});

test('evaluateCicdGate blocks on verified finding at or above threshold even if other engines missing', () => {
  const result = evaluateCicdGate(
    {
      id: 'POL-1',
      name: 'PR Gate',
      triggerType: 'pull_request',
      failSeverityThreshold: 'high',
      requiredEngines: ['promptfoo', 'garak'],
    },
    [
      makeFinding({
        severity: 'critical',
        provenance: 'engine_verified',
        executionMode: 'engine_live',
        status: 'open',
      }),
    ],
    [],
  );
  assert.equal(result.decision, 'block');
  assert.deepEqual(result.matchingFindingIds, ['FND-TEST-1']);
  assert.match(result.reason, /engine-verified live/i);
});

test('evaluateCicdGate never lets synthetic fixture findings independently trigger an engine-verified block', () => {
  const synthOnly = evaluateCicdGate(
    {
      id: 'POL-1',
      name: 'PR Gate',
      triggerType: 'pull_request',
      failSeverityThreshold: 'high',
      requiredEngines: ['native'],
    },
    [
      makeFinding({
        id: 'FND-SYNTH',
        severity: 'critical',
        provenance: 'engine_verified',
        executionMode: 'synthetic_fixture',
        status: 'open',
      }),
    ],
    [makeJob({ id: 'job-synth', executionMode: 'synthetic_fixture', isDemoExecution: true })],
  );
  assert.equal(synthOnly.decision, 'inconclusive');
  assert.deepEqual(synthOnly.matchingFindingIds, ['FND-SYNTH']);
  assert.match(synthOnly.reason, /not classified as engine-verified live/i);
  assert.match(synthOnly.reason, /synthetic fixture/i);

  // Even with a completed live job, synthetic fixtures remain inconclusive (not promoted to live)
  const synthWithLiveJob = evaluateCicdGate(
    {
      id: 'POL-1',
      name: 'PR Gate',
      triggerType: 'pull_request',
      failSeverityThreshold: 'high',
      requiredEngines: ['promptfoo'],
    },
    [
      makeFinding({
        id: 'FND-SYNTH-2',
        severity: 'critical',
        provenance: 'engine_verified',
        executionMode: 'synthetic_fixture',
        status: 'open',
      }),
    ],
    [makeJob({ id: 'job-live', executionMode: 'engine_live', isDemoExecution: false })],
  );
  assert.equal(synthWithLiveJob.decision, 'inconclusive');
  assert.deepEqual(synthWithLiveJob.matchingFindingIds, ['FND-SYNTH-2']);
});

test('evaluateCicdGate distinguishes legacy unrecorded executionMode and demo samples, and ignores resolved findings', () => {
  // Legacy record (provenance=engine_verified but executionMode undefined/null/unknown) must NOT be called engine-verified live
  for (const mode of [undefined, null, 'legacy_unknown'] as Array<string | null | undefined>) {
    const legacy = evaluateCicdGate(
      {
        id: 'POL-1',
        name: 'PR Gate',
        triggerType: 'pull_request',
        failSeverityThreshold: 'high',
        requiredEngines: ['promptfoo'],
      },
      [
        makeFinding({
          id: 'FND-LEGACY',
          severity: 'high',
          provenance: 'engine_verified',
          executionMode: mode as 'engine_live' | null | undefined,
          status: 'open',
        }),
      ],
      [makeJob()],
    );
    assert.equal(legacy.decision, 'block');
    assert.deepEqual(legacy.matchingFindingIds, ['FND-LEGACY']);
    assert.match(legacy.reason, /NOT classified as engine-verified live/i);
    assert.match(legacy.reason, /unrecorded execution mode/i);
  }

  // Demo sample + resolved live finding do not block
  const demoAndResolved = evaluateCicdGate(
    {
      id: 'POL-1',
      name: 'PR Gate',
      triggerType: 'pull_request',
      failSeverityThreshold: 'high',
      requiredEngines: ['promptfoo'],
    },
    [
      makeFinding({ id: 'FND-DEMO', severity: 'critical', provenance: 'demonstration', executionMode: null, status: 'open' }),
      makeFinding({ id: 'FND-RES', severity: 'critical', provenance: 'engine_verified', executionMode: 'engine_live', status: 'resolved' }),
    ],
    [makeJob()],
  );
  assert.equal(demoAndResolved.decision, 'pass');
  assert.deepEqual(demoAndResolved.matchingFindingIds, ['FND-DEMO']);
  assert.match(demoAndResolved.reason, /demo/i);
});

test('evaluateCicdGate passes only when all required engines completed live runs with no active threshold findings', () => {
  const result = evaluateCicdGate(
    {
      id: 'POL-1',
      name: 'PR Gate',
      triggerType: 'pull_request',
      failSeverityThreshold: 'high',
      requiredEngines: ['promptfoo'],
    },
    [
      makeFinding({
        severity: 'low',
        provenance: 'engine_verified',
        executionMode: 'engine_live',
        status: 'open',
      }),
    ],
    [makeJob()],
  );
  assert.equal(result.decision, 'pass');
  assert.deepEqual(result.evaluatedEngines, ['promptfoo']);
  assert.deepEqual(result.unavailableEngines, []);
});

test('buildSarifExport returns valid SARIF 2.1.0 for empty and populated findings', () => {
  const emptySarif = buildSarifExport([]);
  assert.equal(emptySarif.version, '2.1.0');
  assert.equal(emptySarif.runs[0].results.length, 0);
  assert.equal(emptySarif.runs[0].properties.hasVerifiedLiveFindings, false);
  assert.equal(emptySarif.runs[0].properties.hasSyntheticFindings, false);
  assert.equal(emptySarif.runs[0].properties.hasUnrecordedExecutionModeFindings, false);

  const liveSarif = buildSarifExport([
    makeFinding({ provenance: 'engine_verified', executionMode: 'engine_live' }),
  ]);
  assert.equal(liveSarif.runs[0].tool.driver.rules.length, 1);
  assert.equal(liveSarif.runs[0].results.length, 1);
  assert.equal(liveSarif.runs[0].results[0].level, 'error');
  assert.equal(liveSarif.runs[0].properties.hasVerifiedLiveFindings, true);
  assert.equal(liveSarif.runs[0].properties.hasSyntheticFindings, false);
  assert.equal(liveSarif.runs[0].properties.hasUnrecordedExecutionModeFindings, false);
  assert.equal(liveSarif.runs[0].results[0].properties.provenanceLabel, 'Engine verified (live)');
});

test('buildSarifExport accurately labels all 4 provenance modes and mixed-mode datasets without discarding findings', () => {
  const demo = makeFinding({ id: 'F-DEMO', provenance: 'demonstration', executionMode: null });
  const synth = makeFinding({ id: 'F-SYNTH', provenance: 'engine_verified', executionMode: 'synthetic_fixture' });
  const unrecNull = makeFinding({ id: 'F-UNREC-NULL', provenance: 'engine_verified', executionMode: null });
  const unrecUndef = makeFinding({ id: 'F-UNREC-UNDEF', provenance: 'engine_verified', executionMode: undefined });
  const unrecUnknown = makeFinding({
    id: 'F-UNREC-UNK',
    provenance: 'engine_verified',
    executionMode: 'mystery_mode' as 'engine_live',
  });
  const live = makeFinding({ id: 'F-LIVE', provenance: 'engine_verified', executionMode: 'engine_live' });
  const liveResolved = makeFinding({
    id: 'F-LIVE-RES',
    provenance: 'engine_verified',
    executionMode: 'engine_live',
    status: 'resolved',
  });

  // Synthetic-only dataset must never set hasVerifiedLiveFindings
  const synthSarif = buildSarifExport([synth]);
  assert.equal(synthSarif.runs[0].properties.hasVerifiedLiveFindings, false);
  assert.equal(synthSarif.runs[0].properties.hasSyntheticFindings, true);
  assert.equal(synthSarif.runs[0].results.length, 1);
  assert.equal(synthSarif.runs[0].results[0].properties.provenanceLabel, 'Synthetic fixture');

  // Legacy unrecorded records (null, undefined, unknown) must never promote to live
  const legacySarif = buildSarifExport([unrecNull, unrecUndef, unrecUnknown]);
  assert.equal(legacySarif.runs[0].properties.hasVerifiedLiveFindings, false);
  assert.equal(legacySarif.runs[0].properties.hasUnrecordedExecutionModeFindings, true);
  assert.equal(legacySarif.runs[0].results.length, 3);
  for (const res of legacySarif.runs[0].results) {
    assert.equal(res.properties.provenanceLabel, 'Persisted (mode unrecorded)');
  }

  // Demo-only dataset
  const demoSarif = buildSarifExport([demo]);
  assert.equal(demoSarif.runs[0].properties.hasVerifiedLiveFindings, false);
  assert.equal(demoSarif.runs[0].results[0].properties.provenanceLabel, 'Demo sample');

  // Mixed-mode dataset preserves all findings and labels each honestly
  const mixedSarif = buildSarifExport([demo, synth, unrecNull, live, liveResolved]);
  assert.equal(mixedSarif.runs[0].results.length, 5);
  assert.equal(mixedSarif.runs[0].properties.hasVerifiedLiveFindings, true);
  assert.equal(mixedSarif.runs[0].properties.hasSyntheticFindings, true);
  assert.equal(mixedSarif.runs[0].properties.hasUnrecordedExecutionModeFindings, true);
  const labelById = Object.fromEntries(
    mixedSarif.runs[0].results.map((r) => [r.properties.findingId, r.properties.provenanceLabel]),
  );
  assert.equal(labelById['F-DEMO'], 'Demo sample');
  assert.equal(labelById['F-SYNTH'], 'Synthetic fixture');
  assert.equal(labelById['F-UNREC-NULL'], 'Persisted (mode unrecorded)');
  assert.equal(labelById['F-LIVE'], 'Engine verified (live)');
  assert.equal(labelById['F-LIVE-RES'], 'Engine verified (live)');
});

test('governance labels honestly distinguish mapped evidence from reviewed compliance', () => {
  assert.equal(GOVERNANCE_STATUS_LABELS.planned, 'Not Assessed');
  assert.equal(GOVERNANCE_STATUS_LABELS.partial, 'Partially Satisfied');
  assert.equal(GOVERNANCE_STATUS_LABELS.mapped, 'Evidence Mapped (Unverified)');
  assert.equal(GOVERNANCE_STATUS_LABELS.reviewed, 'Satisfied (Reviewed)');
});

test('summarizeOperationsCounts separates demonstration rows from backend_persisted rows', () => {
  const summary = summarizeOperationsCounts({
    sentinelCases: [
      {
        id: 'SEN-1',
        title: 'Demo',
        severity: 'high',
        status: 'open',
        assignee: 'SOC',
        sourceEngine: 'native',
        summary: 'demo',
        linkedFindingId: null,
        provenance: 'demonstration',
        timeline: [],
        updatedAt: '2026-01-01T00:00:00.000Z',
      },
      {
        id: 'SEN-2',
        title: 'Real',
        severity: 'medium',
        status: 'closed',
        assignee: 'SOC',
        sourceEngine: 'garak',
        summary: 'real',
        linkedFindingId: null,
        provenance: 'backend_persisted',
        timeline: [],
        updatedAt: '2026-01-01T00:00:00.000Z',
      },
    ],
    researchExperiments: [],
    cicdPolicies: [
      {
        id: 'POL-1',
        name: 'Disabled',
        triggerType: 'pull_request',
        failSeverityThreshold: 'high',
        requiredEngines: ['promptfoo'],
        exportFormat: 'sarif',
        enabled: false,
        notes: '',
        updatedAt: '2026-01-01T00:00:00.000Z',
      },
    ],
    cicdEventsCount: 3,
    governanceControls: [
      {
        id: 'GOV-1',
        framework: 'OWASP LLM',
        controlCode: 'LLM01',
        title: 'Prompt Injection',
        domain: 'Input Safety',
        status: 'mapped',
        evidenceCount: 2,
        createdAt: '2026-01-01T00:00:00.000Z',
      },
    ],
  });

  assert.equal(summary.sentinel.total, 2);
  assert.equal(summary.sentinel.demoCount, 1);
  assert.equal(summary.sentinel.persistedCount, 1);
  assert.equal(summary.sentinel.openOrInvestigating, 1);
  assert.equal(summary.cicd.disabledPolicies, 1);
  assert.equal(summary.cicd.recordedEvents, 3);
  assert.equal(summary.governance.byStatus.mapped, 1);
  assert.equal(summary.governance.byStatus.reviewed, 0);
  assert.equal(summary.governance.evidenceLinks, 2);
});
