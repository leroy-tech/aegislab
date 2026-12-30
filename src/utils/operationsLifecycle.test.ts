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
    [makeFinding({ severity: 'critical', provenance: 'engine_verified', status: 'open' })],
    [],
  );
  assert.equal(result.decision, 'block');
  assert.deepEqual(result.matchingFindingIds, ['FND-TEST-1']);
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
    [makeFinding({ severity: 'low', provenance: 'engine_verified', status: 'open' })],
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

  const populated = buildSarifExport([makeFinding()]);
  assert.equal(populated.runs[0].tool.driver.rules.length, 1);
  assert.equal(populated.runs[0].results.length, 1);
  assert.equal(populated.runs[0].results[0].level, 'error');
  assert.equal(populated.runs[0].properties.hasVerifiedLiveFindings, true);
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
