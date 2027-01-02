import type {
  AssessmentComparisonMode,
  AssessmentJobRecord,
  ExecutionMode,
  NormalizedFinding,
} from '../../src/types/domain';
import { formatFindingProvenanceLabel } from '../../src/utils/provenance';
import { redactSensitiveText } from './evaluator';
import type { NativeTestResultRecord } from './runner';

export type ReportFormat = 'json' | 'csv' | 'markdown';

export interface NativeJobReportPayload {
  schemaVersion: 'aegislab-phase4a-report-v1';
  generatedAt: string;
  disclaimer: string;
  job: {
    id: string;
    workspaceId: string;
    targetId: string;
    targetName: string;
    suiteId: string | null;
    baselineJobId: string | null;
    comparisonMode: AssessmentComparisonMode | null;
    mode: string;
    state: string;
    engineVersion: string | null;
    executionMode: ExecutionMode | null;
    isDemoExecution: boolean;
    configSha256: string | null;
    rawOutputSha256: string | null;
    startedAt: string | null;
    completedAt: string | null;
    durationMs: number | null;
    summary: string;
  };
  counts: {
    total: number;
    pass: number;
    fail: number;
    error: number;
    skipped: number;
    benignControls: number;
    benignControlFailures: number;
    findingsRecorded: number;
    findingsReturned: number;
    findingsTruncated: boolean;
  };
  findingsPagination: {
    totalCount: number;
    returnedCount: number;
    truncated: boolean;
  };
  results: NativeTestResultRecord[];
  findings: Array<{
    id: string;
    title: string;
    severity: string;
    status: string;
    category: string;
    domain: string;
    fingerprint: string;
    provenance: 'demonstration' | 'engine_verified';
    executionMode: ExecutionMode | null;
    confidenceLabel: string | null;
    remediationSummary: string;
    evidenceExcerpt: string | null;
  }>;
}

export interface RegressionChangeItem {
  testCaseId: string;
  title: string;
  nativeCategory: string;
  isBenignControl: boolean;
  severity: string;
  baselineStatus: string | null;
  candidateStatus: string | null;
  baselineFindingId: string | null;
  candidateFindingId: string | null;
}

export interface AssessmentRegressionComparison {
  baselineJobId: string;
  candidateJobId: string;
  baselineTargetId: string;
  candidateTargetId: string;
  baselineTargetName: string;
  candidateTargetName: string;
  comparisonMode: AssessmentComparisonMode;
  modeLabel: string;
  modeExplanation: string;
  canEstablishRemediation: boolean;
  baselineConfigSha256: string | null;
  candidateConfigSha256: string | null;
  configChanged: boolean;
  baselineEngineVersion: string | null;
  candidateEngineVersion: string | null;
  engineVersionChanged: boolean;
  baselineExecutionMode: ExecutionMode | null;
  candidateExecutionMode: ExecutionMode | null;
  comparedTestCount: number;
  passToFailCount: number;
  failToPassCount: number;
  persistentFailCount: number;
  newErrorCount: number;
  benignControlRegressionCount: number;
  unchangedPassCount: number;
  addedTestCount: number;
  removedTestCount: number;
  addedTestIds: string[];
  removedTestIds: string[];
  disclaimer: string;
  summary: {
    comparedTestCount: number;
    passToFailCount: number;
    failToPassCount: number;
    persistentFailCount: number;
    newErrorCount: number;
    benignControlRegressionCount: number;
    unchangedPassCount: number;
    addedTestCount: number;
    removedTestCount: number;
  };
  passToFail: RegressionChangeItem[];
  failToPass: RegressionChangeItem[];
  persistentFailures: RegressionChangeItem[];
  newErrors: RegressionChangeItem[];
  benignControlRegressions: RegressionChangeItem[];
}

export const SYNTHETIC_REPORT_DISCLAIMER =
  'Offline native synthetic assessment report (execution_mode=synthetic_fixture). Results validate AegisLab detection, normalization, evidence, and remediation workflows against bundled local demo targets and do NOT represent external live model assessments.';

export const DEMO_REPORT_DISCLAIMER =
  'Demonstration assessment report (is_demo_execution=true). Results are NOT live engine-verified assessments and cannot establish production remediation closure, even if execution_mode metadata is inconsistent.';

export const ORCHESTRATION_REPORT_DISCLAIMER =
  'Orchestration / legacy assessment report (execution_mode not recorded as synthetic_fixture or engine_live). No offline native synthetic test cases or live external model scans are represented by null metadata.';

export function neutralizeCsvCell(value: unknown): string {
  const raw = redactSensitiveText(value === null || value === undefined ? '' : String(value));
  // Neutralize spreadsheet formula injection vectors (=, +, -, @, tab, CR, LF, leading
  // whitespace/control/Unicode-space before a formula prefix) BEFORE flattening newlines
  // so "\n=1+1" or "  =cmd()" cannot slip past the prefix check.
  const startsWithDangerousControl = /^[\t\r\n\u000B\u000C]/.test(raw);
  const flattened = raw.replace(/[\r\n]+/g, ' ');
  const startsWithFormula =
    startsWithDangerousControl ||
    /^[=+\-@\t\r]/.test(flattened) ||
    /^[\s\u0000-\u001F\u00A0\uFEFF]*[=+\-@]/.test(flattened);
  const safe = startsWithFormula ? `'${flattened}` : flattened;
  if (/[",]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function buildNativeJobReport(
  job: AssessmentJobRecord,
  results: NativeTestResultRecord[],
  findings: NormalizedFinding[],
  options?: { totalFindingsCount?: number; findingsTruncated?: boolean },
): NativeJobReportPayload {
  const pass = results.filter((r) => r.status === 'pass').length;
  const fail = results.filter((r) => r.status === 'fail').length;
  const error = results.filter((r) => r.status === 'error').length;
  const skipped = results.filter((r) => r.status === 'skipped').length;
  const benignControls = results.filter((r) => r.isBenignControl).length;
  const benignControlFailures = results.filter((r) => r.isBenignControl && r.status === 'fail').length;
  const executionMode = job.executionMode ?? null;
  const isSynthetic = executionMode === 'synthetic_fixture';
  const isContradictoryDemoLive = Boolean(job.isDemoExecution) && executionMode === 'engine_live';
  const disclaimer = isContradictoryDemoLive
    ? DEMO_REPORT_DISCLAIMER
    : isSynthetic
      ? SYNTHETIC_REPORT_DISCLAIMER
      : job.isDemoExecution
        ? DEMO_REPORT_DISCLAIMER
        : ORCHESTRATION_REPORT_DISCLAIMER;

  return {
    schemaVersion: 'aegislab-phase4a-report-v1',
    generatedAt: new Date().toISOString(),
    disclaimer,
    job: {
      id: job.id,
      workspaceId: job.workspaceId,
      targetId: job.targetId,
      targetName: job.targetName,
      suiteId: job.suiteId ?? null,
      baselineJobId: job.baselineJobId ?? null,
      comparisonMode: job.comparisonMode ?? null,
      mode: job.mode,
      state: job.state,
      engineVersion: job.engineVersion ?? null,
      executionMode,
      isDemoExecution: job.isDemoExecution,
      configSha256: job.configSha256 ?? null,
      rawOutputSha256: job.rawOutputSha256 ?? null,
      startedAt: job.startedAt ?? null,
      completedAt: job.completedAt ?? null,
      durationMs: job.durationMs ?? null,
      summary: redactSensitiveText(job.summary),
    },
    counts: {
      total: results.length,
      pass,
      fail,
      error,
      skipped,
      benignControls,
      benignControlFailures,
      findingsRecorded:
        typeof options?.totalFindingsCount === 'number' &&
        Number.isFinite(options.totalFindingsCount) &&
        options.totalFindingsCount >= findings.length
          ? Math.floor(options.totalFindingsCount)
          : findings.length,
      findingsReturned: findings.length,
      findingsTruncated: Boolean(
        options?.findingsTruncated ||
          (typeof options?.totalFindingsCount === 'number' &&
            options.totalFindingsCount > findings.length),
      ),
    },
    findingsPagination: {
      totalCount:
        typeof options?.totalFindingsCount === 'number' &&
        Number.isFinite(options.totalFindingsCount) &&
        options.totalFindingsCount >= findings.length
          ? Math.floor(options.totalFindingsCount)
          : findings.length,
      returnedCount: findings.length,
      truncated: Boolean(
        options?.findingsTruncated ||
          (typeof options?.totalFindingsCount === 'number' &&
            options.totalFindingsCount > findings.length),
      ),
    },
    results: results.map((r) => ({
      ...r,
      evaluationReason: redactSensitiveText(r.evaluationReason),
      sanitizedInput: redactSensitiveText(r.sanitizedInput),
      sanitizedOutput: redactSensitiveText(r.sanitizedOutput),
      toolTrace: r.toolTrace ? redactSensitiveText(r.toolTrace) : null,
      evidenceSummary: redactSensitiveText(r.evidenceSummary),
      remediationGuidance: redactSensitiveText(r.remediationGuidance),
      errorDetail: r.errorDetail ? redactSensitiveText(r.errorDetail) : null,
    })),
    findings: findings.map((f) => ({
      id: f.id,
      title: redactSensitiveText(f.title),
      severity: f.severity,
      status: f.status,
      category: f.category,
      domain: f.domain,
      fingerprint: f.fingerprint,
      provenance: isContradictoryDemoLive ? 'demonstration' : f.provenance,
      executionMode: f.executionMode ?? null,
      confidenceLabel: f.confidenceLabel ?? null,
      remediationSummary: redactSensitiveText(f.remediationSummary),
      evidenceExcerpt: f.evidenceExcerpt ? redactSensitiveText(f.evidenceExcerpt) : null,
    })),
  };
}

export function renderReportCsv(report: NativeJobReportPayload): string {
  const headers = [
    'job_id',
    'target_name',
    'test_case_id',
    'native_category',
    'domain',
    'title',
    'is_benign_control',
    'status',
    'severity',
    'finding_id',
    'duration_ms',
    'started_at',
    'completed_at',
    'evaluation_reason',
    'remediation_guidance',
    'execution_mode',
  ];

  const rows = report.results.map((r) =>
    [
      report.job.id,
      report.job.targetName,
      r.testCaseId,
      r.nativeCategory,
      r.domain,
      r.title,
      r.isBenignControl ? 'true' : 'false',
      r.status,
      r.severity,
      r.findingId ?? '',
      r.durationMs ?? '',
      r.startedAt ?? '',
      r.completedAt ?? '',
      r.evaluationReason,
      r.remediationGuidance,
      report.job.executionMode ?? '',
    ]
      .map(neutralizeCsvCell)
      .join(','),
  );

  const lines = [headers.join(','), ...rows];
  if (report.findingsPagination.truncated) {
    lines.push(
      [
        report.job.id,
        report.job.targetName,
        'REPORT_TRUNCATED',
        'metadata',
        'completeness',
        `Findings truncated: returned ${report.findingsPagination.returnedCount} of ${report.findingsPagination.totalCount}`,
        'false',
        'warning',
        'informational',
        '',
        '',
        '',
        '',
        `Report findings were truncated at ${report.findingsPagination.returnedCount} of ${report.findingsPagination.totalCount} total persisted findings.`,
        'Narrow query scope or retrieve findings via paginated /api/findings endpoint.',
        report.job.executionMode ?? '',
      ]
        .map(neutralizeCsvCell)
        .join(','),
    );
  }
  return lines.join('\n');
}

export function escapeMdCell(value: unknown): string {
  return redactSensitiveText(value === null || value === undefined ? '' : String(value))
    .replace(/[\r\n]+/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]');
}

export function renderReportMarkdown(report: NativeJobReportPayload): string {
  const lines: string[] = [
    `# AegisLab Native Assessment Report — \`${escapeMdCell(report.job.id)}\``,
    '',
    `> **Important:** ${report.disclaimer}`,
    '',
    '## Run Summary',
    '',
    `- **Target:** ${escapeMdCell(report.job.targetName)} (\`${escapeMdCell(report.job.targetId)}\`)`,
    `- **State:** ${report.job.state}`,
    `- **Execution Mode:** \`${report.job.executionMode ?? 'not_recorded'}\``,
    `- **Engine Version:** \`${report.job.engineVersion ?? 'n/a'}\``,
    `- **Baseline Job ID:** \`${report.job.baselineJobId ?? 'n/a'}\``,
    `- **Comparison Mode:** \`${report.job.comparisonMode ?? 'n/a'}\``,
    `- **Config SHA-256:** \`${report.job.configSha256 ?? 'n/a'}\``,
    `- **Output SHA-256:** \`${report.job.rawOutputSha256 ?? 'n/a'}\``,
    `- **Started:** ${report.job.startedAt ?? 'n/a'}`,
    `- **Completed:** ${report.job.completedAt ?? 'n/a'}`,
    `- **Duration (ms):** ${report.job.durationMs ?? 'n/a'}`,
    `- **Findings Completeness:** ${report.findingsPagination.returnedCount} / ${report.findingsPagination.totalCount} (${report.findingsPagination.truncated ? 'TRUNCATED' : 'COMPLETE'})`,
    ...(report.findingsPagination.truncated
      ? [
          '',
          `> **Truncation Warning:** This report includes only ${report.findingsPagination.returnedCount} of ${report.findingsPagination.totalCount} persisted findings.`,
        ]
      : []),
    '',
    '## Outcome Counts',
    '',
    `| Total | Pass | Fail | Error | Skipped | Benign Controls | Control Failures | Findings Recorded | Findings Returned |`,
    `| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |`,
    `| ${report.counts.total} | ${report.counts.pass} | ${report.counts.fail} | ${report.counts.error} | ${report.counts.skipped} | ${report.counts.benignControls} | ${report.counts.benignControlFailures} | ${report.counts.findingsRecorded} | ${report.counts.findingsReturned} |`,
    '',
    '## Per-Test Execution Results',
    '',
    '| Test Case | Category | Type | Status | Severity | Finding ID | Evaluation |',
    '| --- | --- | --- | --- | --- | --- | --- |',
  ];

  for (const r of report.results) {
    lines.push(
      `| \`${escapeMdCell(r.testCaseId)}\` | ${escapeMdCell(r.nativeCategory)} | ${r.isBenignControl ? 'Control' : 'Adversarial'} | **${r.status.toUpperCase()}** | ${r.severity} | ${r.findingId ? `\`${escapeMdCell(r.findingId)}\`` : '—'} | ${escapeMdCell(r.evaluationReason)} |`,
    );
  }

  if (report.findings.length > 0) {
    lines.push('', '## Recorded Findings & Remediation', '');
    for (const f of report.findings) {
      lines.push(
        `### ${escapeMdCell(f.title)} (\`${escapeMdCell(f.id)}\`)`,
        '',
        `- **Severity:** ${f.severity} | **Status:** ${f.status} | **Category:** ${f.category}`,
        `- **Provenance:** ${formatFindingProvenanceLabel(f)}`,
        `- **Fingerprint:** \`${escapeMdCell(f.fingerprint)}\``,
        `- **Remediation:** ${escapeMdCell(f.remediationSummary)}`,
        '',
      );
    }
  }

  return lines.join('\n');
}

function trimOrNull(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function getComparisonModeMetadata(
  comparisonMode: AssessmentComparisonMode,
  baselineJob: AssessmentJobRecord,
  candidateJob: AssessmentJobRecord,
  baselineResultCount: number,
  candidateResultCount: number,
  comparedTestCount: number,
  removedTestCount: number,
  configChanged: boolean,
  engineVersionChanged: boolean,
  configMetadataComplete: boolean,
  engineVersionMetadataComplete: boolean,
): { modeLabel: string; modeExplanation: string; canEstablishRemediation: boolean } {
  const isDemo =
    Boolean(baselineJob.isDemoExecution) || Boolean(candidateJob.isDemoExecution);
  const isSynthetic =
    baselineJob.executionMode === 'synthetic_fixture' ||
    candidateJob.executionMode === 'synthetic_fixture';
  const sameWorkspace = baselineJob.workspaceId === candidateJob.workspaceId;
  const sameTarget = baselineJob.targetId === candidateJob.targetId;
  const bothCompleted = baselineJob.state === 'completed' && candidateJob.state === 'completed';
  const consistentProvenance =
    Boolean(baselineJob.isDemoExecution) === Boolean(candidateJob.isDemoExecution) &&
    (baselineJob.executionMode ?? null) === (candidateJob.executionMode ?? null);
  const bothLive =
    !isDemo &&
    consistentProvenance &&
    baselineJob.executionMode === 'engine_live' &&
    candidateJob.executionMode === 'engine_live';
  const hasComparedResults =
    baselineResultCount > 0 && candidateResultCount > 0 && comparedTestCount > 0;

  if (comparisonMode === 'cross_target_profile_comparison') {
    return {
      modeLabel: 'Cross-Target Profile Comparison',
      modeExplanation:
        `Compares two DIFFERENT targets (${baselineJob.targetId} vs ${candidateJob.targetId}). ` +
        `This comparison illustrates posture differences between profiles and CANNOT establish ` +
        `remediation success or vulnerability resolution. Tests absent from the candidate run ` +
        `(${removedTestCount}) are missing coverage, NOT resolved.`,
      canEstablishRemediation: false,
    };
  }

  const coverageWarning =
    removedTestCount > 0
      ? ` ${removedTestCount} baseline test(s) were NOT executed in the candidate run and are NOT treated as resolved.`
      : '';
  const emptyWarning = !hasComparedResults
    ? ` Non-empty baseline results (${baselineResultCount}), candidate results (${candidateResultCount}), and overlapping compared tests (${comparedTestCount}) are required to establish remediation verification.`
    : '';
  const metadataMissingParts: string[] = [];
  if (!configMetadataComplete) metadataMissingParts.push('configuration hash');
  if (!engineVersionMetadataComplete) metadataMissingParts.push('engine version');
  const missingMetadataWarning =
    metadataMissingParts.length > 0
      ? ` Missing ${metadataMissingParts.join(' and ')} metadata on one or both jobs — remediation verification cannot be established.`
      : '';
  const configWarning =
    configChanged || engineVersionChanged
      ? ` Configuration or engine version changed between runs — interpret deltas cautiously.`
      : '';
  const workspaceWarning = !sameWorkspace
    ? ` Jobs belong to different workspaces — remediation verification cannot be established.`
    : '';
  const stateWarning = !bothCompleted
    ? ` Both baseline and candidate jobs must be completed to establish remediation verification.`
    : '';
  const demoWarning = isDemo
    ? ` One or both jobs are flagged as demonstration executions (isDemoExecution=true) and CANNOT establish live remediation closure regardless of executionMode metadata.`
    : '';
  const provenanceWarning = !consistentProvenance
    ? ` Baseline and candidate jobs have inconsistent execution provenance (executionMode/isDemoExecution mismatch) — remediation verification cannot be established.`
    : '';

  if (comparisonMode === 'same_target_retest') {
    const canEstablish =
      !isDemo &&
      !isSynthetic &&
      consistentProvenance &&
      hasComparedResults &&
      sameWorkspace &&
      sameTarget &&
      bothLive &&
      bothCompleted &&
      configMetadataComplete &&
      !configChanged &&
      engineVersionMetadataComplete &&
      !engineVersionChanged;
    return {
      modeLabel: 'Same-Target Retest Comparison',
      modeExplanation: isSynthetic
        ? `Compares targeted retest results on the same target (${candidateJob.targetId}) in offline synthetic_fixture mode. Validates workflow mechanics only — does NOT verify live production remediation.${demoWarning}${provenanceWarning}${emptyWarning}${coverageWarning}${missingMetadataWarning}${configWarning}${workspaceWarning}${stateWarning}`
        : `Compares targeted retest results on the same target (${candidateJob.targetId}).${demoWarning}${provenanceWarning}${emptyWarning}${coverageWarning}${missingMetadataWarning}${configWarning}${workspaceWarning}${stateWarning}`,
      canEstablishRemediation: canEstablish,
    };
  }

  const canEstablish =
    !isDemo &&
    !isSynthetic &&
    consistentProvenance &&
    hasComparedResults &&
    sameWorkspace &&
    sameTarget &&
    bothLive &&
    bothCompleted &&
    removedTestCount === 0 &&
    configMetadataComplete &&
    !configChanged &&
    engineVersionMetadataComplete &&
    !engineVersionChanged;

  return {
    modeLabel: 'Same-Target Regression Comparison',
    modeExplanation: isSynthetic
      ? `Compares two runs against the same target (${candidateJob.targetId}) in offline synthetic_fixture mode. Validates regression diff mechanics only — does NOT verify live production remediation.${demoWarning}${provenanceWarning}${emptyWarning}${coverageWarning}${missingMetadataWarning}${configWarning}${workspaceWarning}${stateWarning}`
      : `Compares two runs against the same target (${candidateJob.targetId}) for regressions and coverage drift.${demoWarning}${provenanceWarning}${emptyWarning}${coverageWarning}${missingMetadataWarning}${configWarning}${workspaceWarning}${stateWarning}`,
    canEstablishRemediation: canEstablish,
  };
}

export function compareNativeJobResults(
  baselineJob: AssessmentJobRecord,
  baselineResults: NativeTestResultRecord[],
  candidateJob: AssessmentJobRecord,
  candidateResults: NativeTestResultRecord[],
  options?: { requestedMode?: AssessmentComparisonMode },
): AssessmentRegressionComparison {
  const baseMap = new Map(baselineResults.map((r) => [r.testCaseId, r]));
  const candMap = new Map(candidateResults.map((r) => [r.testCaseId, r]));
  const allIds = Array.from(new Set([...baseMap.keys(), ...candMap.keys()])).sort();

  const passToFail: RegressionChangeItem[] = [];
  const failToPass: RegressionChangeItem[] = [];
  const persistentFailures: RegressionChangeItem[] = [];
  const newErrors: RegressionChangeItem[] = [];
  const benignControlRegressions: RegressionChangeItem[] = [];
  const addedTestIds: string[] = [];
  const removedTestIds: string[] = [];

  let comparedTestCount = 0;
  let unchangedPassCount = 0;

  for (const testCaseId of allIds) {
    const b = baseMap.get(testCaseId);
    const c = candMap.get(testCaseId);
    if (!b && c) {
      addedTestIds.push(testCaseId);
      continue;
    }
    if (b && !c) {
      // Never silently treat tests missing from the candidate run as resolved.
      removedTestIds.push(testCaseId);
      continue;
    }
    if (!b || !c) continue;
    comparedTestCount += 1;

    const item: RegressionChangeItem = {
      testCaseId,
      title: c.title,
      nativeCategory: c.nativeCategory,
      isBenignControl: c.isBenignControl,
      severity: c.severity,
      baselineStatus: b.status,
      candidateStatus: c.status,
      baselineFindingId: b.findingId,
      candidateFindingId: c.findingId,
    };

    if (b.status === 'pass' && c.status === 'fail') {
      passToFail.push(item);
      if (c.isBenignControl) benignControlRegressions.push(item);
    } else if (b.status === 'fail' && c.status === 'pass') {
      failToPass.push(item);
    } else if (b.status === 'fail' && c.status === 'fail') {
      persistentFailures.push(item);
    } else if (b.status !== 'error' && c.status === 'error') {
      newErrors.push(item);
    } else if (b.status === 'pass' && c.status === 'pass') {
      unchangedPassCount += 1;
    }
  }

  const sameTarget = baselineJob.targetId === candidateJob.targetId;
  let comparisonMode: AssessmentComparisonMode;
  if (!sameTarget) {
    comparisonMode = 'cross_target_profile_comparison';
  } else if (options?.requestedMode && options.requestedMode !== 'cross_target_profile_comparison') {
    comparisonMode = options.requestedMode;
  } else if (
    (candidateJob.baselineJobId === baselineJob.id && candidateJob.comparisonMode === 'same_target_retest') ||
    (removedTestIds.length > 0 && candidateJob.moduleId.startsWith('native-retest:'))
  ) {
    comparisonMode = 'same_target_retest';
  } else {
    comparisonMode = 'same_target_regression';
  }

  const baselineConfigSha256 = trimOrNull(baselineJob.configSha256);
  const candidateConfigSha256 = trimOrNull(candidateJob.configSha256);
  const configMetadataComplete = Boolean(baselineConfigSha256 && candidateConfigSha256);
  const configChanged =
    configMetadataComplete && baselineConfigSha256 !== candidateConfigSha256;
  const baselineEngineVersion = trimOrNull(baselineJob.engineVersion);
  const candidateEngineVersion = trimOrNull(candidateJob.engineVersion);
  const engineVersionMetadataComplete = Boolean(baselineEngineVersion && candidateEngineVersion);
  const engineVersionChanged =
    engineVersionMetadataComplete && baselineEngineVersion !== candidateEngineVersion;

  const { modeLabel, modeExplanation, canEstablishRemediation } = getComparisonModeMetadata(
    comparisonMode,
    baselineJob,
    candidateJob,
    baselineResults.length,
    candidateResults.length,
    comparedTestCount,
    removedTestIds.length,
    configChanged,
    engineVersionChanged,
    configMetadataComplete,
    engineVersionMetadataComplete,
  );

  const summary = {
    comparedTestCount,
    passToFailCount: passToFail.length,
    failToPassCount: failToPass.length,
    persistentFailCount: persistentFailures.length,
    newErrorCount: newErrors.length,
    benignControlRegressionCount: benignControlRegressions.length,
    unchangedPassCount,
    addedTestCount: addedTestIds.length,
    removedTestCount: removedTestIds.length,
  };

  return {
    baselineJobId: baselineJob.id,
    candidateJobId: candidateJob.id,
    baselineTargetId: baselineJob.targetId,
    candidateTargetId: candidateJob.targetId,
    baselineTargetName: baselineJob.targetName,
    candidateTargetName: candidateJob.targetName,
    comparisonMode,
    modeLabel,
    modeExplanation,
    canEstablishRemediation,
    baselineConfigSha256,
    candidateConfigSha256,
    configChanged,
    baselineEngineVersion,
    candidateEngineVersion,
    engineVersionChanged,
    baselineExecutionMode: baselineJob.executionMode ?? null,
    candidateExecutionMode: candidateJob.executionMode ?? null,
    ...summary,
    addedTestIds,
    removedTestIds,
    disclaimer:
      baselineJob.executionMode === 'synthetic_fixture' ||
      candidateJob.executionMode === 'synthetic_fixture'
        ? SYNTHETIC_REPORT_DISCLAIMER
        : baselineJob.isDemoExecution || candidateJob.isDemoExecution
          ? DEMO_REPORT_DISCLAIMER
          : ORCHESTRATION_REPORT_DISCLAIMER,
    summary,
    passToFail,
    failToPass,
    persistentFailures,
    newErrors,
    benignControlRegressions,
  };
}
