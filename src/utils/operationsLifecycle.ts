import type {
  AssessmentJobRecord,
  CicdDecision,
  CicdGateEvaluationResult,
  CicdPolicyRecord,
  EngineId,
  GovernanceControlRecord,
  GovernanceStatus,
  NormalizedFinding,
  ResearchExperimentRecord,
  ResearchExperimentStatus,
  RiskSeverity,
  SentinelCaseRecord,
  SentinelCaseStatus,
} from '../types/domain';
import {
  formatFindingProvenanceLabel,
  isLiveVerifiedFinding,
  isSyntheticFinding,
} from './provenance';

export const SENTINEL_STATUSES: readonly SentinelCaseStatus[] = [
  'open',
  'investigating',
  'contained',
  'closed',
] as const;

export const SENTINEL_STATUS_LABELS: Record<SentinelCaseStatus, string> = {
  open: 'Open',
  investigating: 'Investigating',
  contained: 'Contained',
  closed: 'Closed',
};

export const SENTINEL_ALLOWED_TRANSITIONS: Record<
  SentinelCaseStatus,
  readonly SentinelCaseStatus[]
> = {
  open: ['investigating', 'contained', 'closed'],
  investigating: ['contained', 'closed', 'open'],
  contained: ['closed', 'investigating'],
  closed: ['investigating', 'open'],
};

export interface LifecycleTransitionCheck {
  allowed: boolean;
  code?: 'INVALID_STATUS_TRANSITION';
  reason?: string;
}

export function checkSentinelStatusTransition(
  from: SentinelCaseStatus,
  to: SentinelCaseStatus,
): LifecycleTransitionCheck {
  if (from === to) {
    return { allowed: true };
  }
  const allowed = SENTINEL_ALLOWED_TRANSITIONS[from];
  if (!allowed.includes(to)) {
    return {
      allowed: false,
      code: 'INVALID_STATUS_TRANSITION',
      reason: `Cannot transition Sentinel case from "${SENTINEL_STATUS_LABELS[from]}" to "${SENTINEL_STATUS_LABELS[to]}". Allowed: ${allowed.map((s) => SENTINEL_STATUS_LABELS[s]).join(', ')}.`,
    };
  }
  return { allowed: true };
}

export const RESEARCH_STATUSES: readonly ResearchExperimentStatus[] = [
  'draft',
  'ready',
  'archived',
] as const;

export const RESEARCH_STATUS_LABELS: Record<ResearchExperimentStatus, string> = {
  draft: 'Draft',
  ready: 'Planned / Ready',
  archived: 'Archived',
};

export const RESEARCH_ALLOWED_TRANSITIONS: Record<
  ResearchExperimentStatus,
  readonly ResearchExperimentStatus[]
> = {
  draft: ['ready', 'archived'],
  ready: ['draft', 'archived'],
  archived: ['draft'],
};

export function checkResearchStatusTransition(
  from: ResearchExperimentStatus,
  to: ResearchExperimentStatus,
): LifecycleTransitionCheck {
  if (from === to) {
    return { allowed: true };
  }
  const allowed = RESEARCH_ALLOWED_TRANSITIONS[from];
  if (!allowed.includes(to)) {
    return {
      allowed: false,
      code: 'INVALID_STATUS_TRANSITION',
      reason: `Cannot transition research experiment from "${RESEARCH_STATUS_LABELS[from]}" to "${RESEARCH_STATUS_LABELS[to]}". Allowed: ${allowed.map((s) => RESEARCH_STATUS_LABELS[s]).join(', ')}.`,
    };
  }
  return { allowed: true };
}

export const CICD_TRIGGER_TYPES = [
  'pull_request',
  'main_merge',
  'scheduled_nightly',
  'manual_cli',
] as const;

export const CICD_EXPORT_FORMATS = ['sarif', 'json', 'both'] as const;

export const CICD_SUPPORTED_EVENT_TYPES = [
  'pull_request',
  'main_merge',
  'scheduled_nightly',
  'manual_cli',
  'local_evaluation',
] as const;

export const CICD_DECISION_LABELS: Record<CicdDecision, string> = {
  pass: 'Pass',
  block: 'Block',
  inconclusive: 'Inconclusive',
  received: 'Received',
};

const SEVERITY_RANK: Record<RiskSeverity, number> = {
  informational: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function severityMeetsThreshold(severity: RiskSeverity, threshold: RiskSeverity): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

function severityToSarifLevel(severity: RiskSeverity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

/**
 * Evaluates a CI/CD policy locally against persisted SQLite findings and recent jobs.
 * Never returns "pass" when any required engine lacks a completed live run.
 */
export function evaluateCicdGate(
  policy: Pick<
    CicdPolicyRecord,
    'id' | 'name' | 'triggerType' | 'failSeverityThreshold' | 'requiredEngines'
  >,
  persistedFindings: NormalizedFinding[],
  recentJobs: AssessmentJobRecord[],
  nowIso = new Date().toISOString(),
): CicdGateEvaluationResult {
  const activeThresholdFindings = persistedFindings.filter(
    (f) =>
      (f.status === 'open' || f.status === 'triaged' || f.status === 'in_remediation') &&
      severityMeetsThreshold(f.severity, policy.failSeverityThreshold),
  );

  const verifiedMatching = activeThresholdFindings.filter((f) => isLiveVerifiedFinding(f));
  const syntheticMatching = activeThresholdFindings.filter((f) => isSyntheticFinding(f));
  const unrecordedMatching = activeThresholdFindings.filter(
    (f) => f.provenance !== 'demonstration' && !isLiveVerifiedFinding(f) && !isSyntheticFinding(f),
  );
  const demoMatching = activeThresholdFindings.filter((f) => f.provenance === 'demonstration');

  const evaluatedEngines: EngineId[] = [];
  const unavailableEngines: EngineId[] = [];

  for (const engineId of policy.requiredEngines) {
    const hasCompletedLiveRun = recentJobs.some(
      (job) =>
        job.state === 'completed' &&
        !job.isDemoExecution &&
        job.executionMode === 'engine_live' &&
        (job.engineRuns ?? []).some((run) => run.engineId === engineId && run.outcome === 'ran'),
    );
    if (hasCompletedLiveRun) {
      evaluatedEngines.push(engineId);
    } else {
      unavailableEngines.push(engineId);
    }
  }

  let decision: CicdDecision;
  let reason: string;

  const nonLiveNotes: string[] = [];
  if (syntheticMatching.length > 0) {
    nonLiveNotes.push(`${syntheticMatching.length} synthetic fixture finding(s)`);
  }
  if (unrecordedMatching.length > 0) {
    nonLiveNotes.push(`${unrecordedMatching.length} persisted finding(s) with unrecorded execution mode`);
  }
  if (demoMatching.length > 0) {
    nonLiveNotes.push(`${demoMatching.length} demo sample(s)`);
  }
  const nonLiveSuffix =
    nonLiveNotes.length > 0
      ? ` Additional non-live records meeting threshold (preserved for visibility): ${nonLiveNotes.join(', ')}.`
      : '';

  if (verifiedMatching.length > 0) {
    decision = 'block';
    reason = `Blocked: ${verifiedMatching.length} engine-verified live active finding(s) meet or exceed the "${policy.failSeverityThreshold}" threshold.${nonLiveSuffix}`;
  } else if (unavailableEngines.length > 0) {
    decision = 'inconclusive';
    reason = `Inconclusive (external workers unavailable): no completed live run recorded for required engine(s): ${unavailableEngines.join(', ')}.`;
    if (nonLiveNotes.length > 0) {
      reason += ` Note: ${nonLiveNotes.join(', ')} also meet the threshold (not classified as engine-verified live findings).`;
    }
  } else if (unrecordedMatching.length > 0) {
    decision = 'block';
    reason = `Blocked: ${unrecordedMatching.length} persisted active finding(s) with unrecorded execution mode meet or exceed the "${policy.failSeverityThreshold}" threshold (NOT classified as engine-verified live).`;
    if (syntheticMatching.length > 0) {
      reason += ` Also includes ${syntheticMatching.length} synthetic fixture finding(s) preserved for visibility.`;
    }
  } else if (syntheticMatching.length > 0) {
    decision = 'inconclusive';
    reason = `Inconclusive (synthetic fixture findings only): ${syntheticMatching.length} offline synthetic_fixture active finding(s) meet or exceed the "${policy.failSeverityThreshold}" threshold. Synthetic fixtures are NOT engine-verified live findings and cannot independently trigger an engine-verified gate decision.`;
  } else {
    decision = 'pass';
    reason = `Passed: all required engine(s) (${evaluatedEngines.join(', ')}) completed live runs with zero active engine-verified or unrecorded findings at or above "${policy.failSeverityThreshold}".`;
    if (demoMatching.length > 0) {
      reason += ` (${demoMatching.length} demo sample record(s) excluded from live gate blocking.)`;
    }
  }

  return {
    policyId: policy.id,
    policyName: policy.name,
    triggerType: policy.triggerType,
    failSeverityThreshold: policy.failSeverityThreshold,
    requiredEngines: policy.requiredEngines,
    decision,
    reason,
    matchingFindingIds: activeThresholdFindings.map((f) => f.id),
    evaluatedEngines,
    unavailableEngines,
    evaluatedAt: nowIso,
    executionMode: 'local_evaluation',
  };
}

export function buildSarifExport(persistedFindings: NormalizedFinding[]) {
  const uniqueRuleIds = new Set<string>();
  const rules: Array<{
    id: string;
    name: string;
    shortDescription: { text: string };
    defaultConfiguration: { level: 'error' | 'warning' | 'note' };
    properties: { category: string; engineId: string; severity: string };
  }> = [];

  for (const f of persistedFindings) {
    const ruleId = `AEGIS-${f.engineId.toUpperCase()}-${f.category.replace(/[^a-zA-Z0-9]+/g, '-').toUpperCase()}`;
    if (!uniqueRuleIds.has(ruleId)) {
      uniqueRuleIds.add(ruleId);
      rules.push({
        id: ruleId,
        name: f.category,
        shortDescription: { text: `${f.category} (${f.engineId})` },
        defaultConfiguration: { level: severityToSarifLevel(f.severity) },
        properties: {
          category: f.category,
          engineId: f.engineId,
          severity: f.severity,
        },
      });
    }
  }

  const results = persistedFindings.map((f) => {
    const ruleId = `AEGIS-${f.engineId.toUpperCase()}-${f.category.replace(/[^a-zA-Z0-9]+/g, '-').toUpperCase()}`;
    return {
      ruleId,
      level: severityToSarifLevel(f.severity),
      message: { text: `${f.title} — ${f.description}` },
      partialFingerprints: {
        aegislabFingerprint: f.fingerprint,
      },
      properties: {
        findingId: f.id,
        status: f.status,
        severity: f.severity,
        provenance: f.provenance,
        provenanceLabel: formatFindingProvenanceLabel(f),
        executionMode: f.executionMode ?? 'not_recorded',
        engineId: f.engineId,
        targetId: f.targetId,
        jobId: f.jobId,
      },
    };
  });

  const hasLiveFindings = persistedFindings.some((f) => isLiveVerifiedFinding(f));
  const hasSyntheticFindings = persistedFindings.some((f) => isSyntheticFinding(f));
  const hasUnrecordedFindings = persistedFindings.some(
    (f) => f.provenance !== 'demonstration' && !isLiveVerifiedFinding(f) && !isSyntheticFinding(f),
  );

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AegisLab Unified',
            informationUri: 'https://aegislab.local',
            rules,
          },
        },
        results,
        properties: {
          generatedAt: new Date().toISOString(),
          findingCount: persistedFindings.length,
          hasVerifiedLiveFindings: hasLiveFindings,
          hasSyntheticFindings,
          hasUnrecordedExecutionModeFindings: hasUnrecordedFindings,
          note:
            persistedFindings.length === 0
              ? 'SARIF 2.1.0 export backed by SQLite findings — no persisted findings are currently recorded.'
              : hasLiveFindings && hasSyntheticFindings
                ? 'SARIF 2.1.0 export generated from persisted SQLite findings (includes both engine-verified live records and offline synthetic fixture records).'
                : hasLiveFindings
                  ? 'SARIF 2.1.0 export generated from persisted SQLite findings (includes engine-verified live records).'
                  : hasSyntheticFindings
                    ? 'SARIF 2.1.0 export generated from persisted SQLite findings (includes offline synthetic fixture records; no engine-verified live scan results attached).'
                    : 'SARIF 2.1.0 export generated from persisted SQLite findings (no engine-verified live scan results attached; execution mode unrecorded or demonstration only).',
        },
      },
    ],
  };
}

export const GOVERNANCE_STATUSES: readonly GovernanceStatus[] = [
  'planned',
  'partial',
  'mapped',
  'reviewed',
] as const;

export const GOVERNANCE_STATUS_LABELS: Record<GovernanceStatus, string> = {
  planned: 'Not Assessed',
  partial: 'Partially Satisfied',
  mapped: 'Evidence Mapped (Unverified)',
  reviewed: 'Satisfied (Reviewed)',
};

export const GOVERNANCE_STATUS_DESCRIPTIONS: Record<GovernanceStatus, string> = {
  planned: 'Control recorded in registry; no assessment or evidence attached.',
  partial: 'Some supporting work recorded, but gaps remain before full coverage.',
  mapped: 'Evidence or findings linked manually; requires independent human review.',
  reviewed: 'Manually reviewed and marked satisfied. Never auto-assigned on evidence attach.',
};

export function summarizeOperationsCounts(input: {
  sentinelCases: SentinelCaseRecord[];
  researchExperiments: ResearchExperimentRecord[];
  cicdPolicies: CicdPolicyRecord[];
  cicdEventsCount: number;
  governanceControls: GovernanceControlRecord[];
}) {
  const sentinelOpen = input.sentinelCases.filter(
    (c) => c.status === 'open' || c.status === 'investigating',
  ).length;
  const sentinelDemo = input.sentinelCases.filter((c) => c.provenance === 'demonstration').length;
  const sentinelPersisted = input.sentinelCases.filter(
    (c) => c.provenance === 'backend_persisted',
  ).length;

  const researchDraft = input.researchExperiments.filter((e) => e.status === 'draft').length;
  const researchReady = input.researchExperiments.filter((e) => e.status === 'ready').length;
  const researchArchived = input.researchExperiments.filter((e) => e.status === 'archived').length;
  const researchDemo = input.researchExperiments.filter(
    (e) => e.provenance === 'demonstration',
  ).length;
  const researchPersisted = input.researchExperiments.filter(
    (e) => e.provenance === 'backend_persisted',
  ).length;

  const cicdEnabled = input.cicdPolicies.filter((p) => p.enabled).length;

  const govCounts: Record<GovernanceStatus, number> = {
    planned: 0,
    partial: 0,
    mapped: 0,
    reviewed: 0,
  };
  let governanceEvidenceLinks = 0;
  for (const ctrl of input.governanceControls) {
    govCounts[ctrl.status] += 1;
    governanceEvidenceLinks += ctrl.evidenceCount ?? (ctrl.evidenceLinks?.length ?? 0);
  }

  return {
    sentinel: {
      total: input.sentinelCases.length,
      openOrInvestigating: sentinelOpen,
      contained: input.sentinelCases.filter((c) => c.status === 'contained').length,
      closed: input.sentinelCases.filter((c) => c.status === 'closed').length,
      demoCount: sentinelDemo,
      persistedCount: sentinelPersisted,
    },
    research: {
      total: input.researchExperiments.length,
      draft: researchDraft,
      ready: researchReady,
      archived: researchArchived,
      demoCount: researchDemo,
      persistedCount: researchPersisted,
    },
    cicd: {
      totalPolicies: input.cicdPolicies.length,
      enabledPolicies: cicdEnabled,
      disabledPolicies: input.cicdPolicies.length - cicdEnabled,
      recordedEvents: input.cicdEventsCount,
    },
    governance: {
      totalControls: input.governanceControls.length,
      byStatus: govCounts,
      evidenceLinks: governanceEvidenceLinks,
    },
  };
}
