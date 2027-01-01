import type { ExecutionMode } from '../types/domain';

export interface FindingProvenanceLike {
  provenance: 'demonstration' | 'engine_verified';
  executionMode?: ExecutionMode | null;
  engineId?: string | null;
}

/**
 * Returns true when a finding originated from an offline synthetic fixture run
 * (never an external live model assessment).
 */
export function isSyntheticFinding(finding: FindingProvenanceLike): boolean {
  return finding.provenance !== 'demonstration' && finding.executionMode === 'synthetic_fixture';
}

/**
 * Returns true only when a finding explicitly came from a live external engine run.
 */
export function isLiveVerifiedFinding(finding: FindingProvenanceLike): boolean {
  return finding.provenance === 'engine_verified' && finding.executionMode === 'engine_live';
}

/**
 * Concise, honest provenance label for tables and badges.
 * Distinguishes demonstration samples, offline synthetic fixtures, live engine
 * results, and legacy persisted rows whose execution mode was not recorded.
 */
export function formatFindingProvenanceLabel(finding: FindingProvenanceLike): string {
  if (finding.provenance === 'demonstration') {
    return 'Demo sample';
  }
  if (finding.executionMode === 'synthetic_fixture') {
    return 'Synthetic fixture';
  }
  if (finding.executionMode === 'engine_live') {
    return 'Engine verified (live)';
  }
  return 'Persisted (mode unrecorded)';
}

/**
 * Descriptive provenance subtitle for Evidence Drawer and detail headers.
 */
export function formatFindingProvenanceSubtitle(finding: FindingProvenanceLike): string {
  if (finding.provenance === 'demonstration') {
    return 'Demonstration Sample';
  }
  if (finding.executionMode === 'synthetic_fixture') {
    return 'Offline Synthetic Fixture (SQLite)';
  }
  if (finding.executionMode === 'engine_live') {
    return 'Live Engine Verified (SQLite)';
  }
  return 'Persisted SQLite Record (Mode Unrecorded)';
}

/**
 * Formats an assessment job execution mode honestly without defaulting NULL to
 * synthetic_fixture or implying live verification.
 */
export function formatExecutionModeLabel(
  executionMode: ExecutionMode | null | undefined,
): string {
  if (executionMode === 'synthetic_fixture') {
    return 'Synthetic fixture (offline)';
  }
  if (executionMode === 'engine_live') {
    return 'Live engine execution';
  }
  return 'Not recorded / orchestration only';
}
