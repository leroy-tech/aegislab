import type {
  FindingStatus,
  NormalizedFinding,
  PersistedIntelligenceSummary,
  RemediationItemRecord,
  RemediationStatus,
  RiskSeverity,
} from '../types/domain';

export const FINDING_STATUSES: FindingStatus[] = [
  'open',
  'triaged',
  'in_remediation',
  'resolved',
  'accepted',
];

export const REMEDIATION_STATUSES: RemediationStatus[] = [
  'open',
  'in_progress',
  'awaiting_retest',
  'verified_closed',
  'reopened',
];

export const SEVERITY_ORDER: RiskSeverity[] = [
  'critical',
  'high',
  'medium',
  'low',
  'informational',
];

export const FINDING_STATUS_LABELS: Record<FindingStatus, string> = {
  open: 'Open',
  triaged: 'Triaged',
  in_remediation: 'In Remediation',
  resolved: 'Resolved',
  accepted: 'Risk Accepted',
};

export const REMEDIATION_STATUS_LABELS: Record<RemediationStatus, string> = {
  open: 'Open',
  in_progress: 'In Progress',
  awaiting_retest: 'Awaiting Retest',
  verified_closed: 'Verified Closed',
  reopened: 'Reopened',
};

export const ALLOWED_FINDING_TRANSITIONS: Record<FindingStatus, FindingStatus[]> = {
  open: ['triaged', 'in_remediation', 'accepted'],
  triaged: ['open', 'in_remediation', 'accepted'],
  in_remediation: ['triaged', 'open', 'accepted', 'resolved'],
  accepted: ['open', 'triaged', 'in_remediation'],
  resolved: ['open', 'in_remediation'],
};

export const ALLOWED_REMEDIATION_TRANSITIONS: Record<RemediationStatus, RemediationStatus[]> = {
  open: ['in_progress', 'awaiting_retest'],
  in_progress: ['open', 'awaiting_retest'],
  awaiting_retest: ['in_progress', 'reopened', 'verified_closed'],
  verified_closed: ['in_progress', 'reopened'],
  reopened: ['in_progress', 'awaiting_retest'],
};

export interface TransitionCheckResult {
  allowed: boolean;
  code?: 'INVALID_STATUS_TRANSITION' | 'RETEST_VERIFICATION_REQUIRED';
  reason?: string;
}

export function checkFindingStatusTransition(
  current: FindingStatus,
  next: FindingStatus,
  options?: { hasVerifiedLiveRetest?: boolean },
): TransitionCheckResult {
  if (current === next) {
    return { allowed: true };
  }
  const allowedTargets = ALLOWED_FINDING_TRANSITIONS[current] ?? [];
  if (!allowedTargets.includes(next)) {
    return {
      allowed: false,
      code: 'INVALID_STATUS_TRANSITION',
      reason: `Cannot move finding from "${FINDING_STATUS_LABELS[current]}" directly to "${FINDING_STATUS_LABELS[next]}".`,
    };
  }
  if (next === 'resolved' && !options?.hasVerifiedLiveRetest) {
    return {
      allowed: false,
      code: 'RETEST_VERIFICATION_REQUIRED',
      reason:
        'A finding cannot be marked Resolved without a completed, verified live retest assessment backing the fix. Completing a remediation task alone does not prove resolution.',
    };
  }
  return { allowed: true };
}

export function checkRemediationStatusTransition(
  current: RemediationStatus,
  next: RemediationStatus,
  options?: { hasVerifiedLiveRetest?: boolean },
): TransitionCheckResult {
  if (current === next) {
    return { allowed: true };
  }
  const allowedTargets = ALLOWED_REMEDIATION_TRANSITIONS[current] ?? [];
  if (!allowedTargets.includes(next)) {
    return {
      allowed: false,
      code: 'INVALID_STATUS_TRANSITION',
      reason: `Cannot move remediation from "${REMEDIATION_STATUS_LABELS[current]}" directly to "${REMEDIATION_STATUS_LABELS[next]}".`,
    };
  }
  if (next === 'verified_closed' && !options?.hasVerifiedLiveRetest) {
    return {
      allowed: false,
      code: 'RETEST_VERIFICATION_REQUIRED',
      reason:
        'Cannot mark remediation Verified Closed without a completed, verified live retest assessment result. Keep status as Awaiting Retest until external verification runs.',
    };
  }
  return { allowed: true };
}

export interface FindingFilters {
  q?: string;
  severity?: RiskSeverity | '';
  status?: FindingStatus | '';
  category?: string;
  engineId?: string;
  jobId?: string;
  domain?: string | null;
}

export function filterFindings(
  findings: NormalizedFinding[],
  filters: FindingFilters,
): NormalizedFinding[] {
  const query = filters.q?.trim().toLowerCase() ?? '';
  return findings.filter((item) => {
    if (filters.domain && item.domain.toLowerCase() !== filters.domain.toLowerCase()) {
      return false;
    }
    if (filters.severity && item.severity !== filters.severity) {
      return false;
    }
    if (filters.status && item.status !== filters.status) {
      return false;
    }
    if (filters.category && item.category.toLowerCase() !== filters.category.toLowerCase()) {
      return false;
    }
    if (filters.engineId && item.engineId !== filters.engineId) {
      return false;
    }
    if (filters.jobId && item.jobId !== filters.jobId) {
      return false;
    }
    if (query) {
      const haystack = [
        item.id,
        item.title,
        item.description,
        item.domain,
        item.category,
        item.engineId,
        item.jobId,
        item.targetName ?? '',
        item.fingerprint,
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(query)) {
        return false;
      }
    }
    return true;
  });
}

export function summarizePersistedIntelligence(
  findings: NormalizedFinding[],
  remediations: RemediationItemRecord[],
): PersistedIntelligenceSummary {
  const bySeverity: Record<RiskSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
  };
  const byStatus: Record<FindingStatus, number> = {
    open: 0,
    triaged: 0,
    in_remediation: 0,
    resolved: 0,
    accepted: 0,
  };

  for (const finding of findings) {
    if (finding.severity in bySeverity) {
      bySeverity[finding.severity] += 1;
    }
    if (finding.status in byStatus) {
      byStatus[finding.status] += 1;
    }
  }

  let openRemediations = 0;
  let awaitingRetest = 0;
  let verifiedClosed = 0;
  for (const rem of remediations) {
    if (rem.status === 'open' || rem.status === 'in_progress' || rem.status === 'reopened') {
      openRemediations += 1;
    } else if (rem.status === 'awaiting_retest') {
      awaitingRetest += 1;
    } else if (rem.status === 'verified_closed') {
      verifiedClosed += 1;
    }
  }

  const recentlyUpdatedFindings = [...findings]
    .sort((a, b) => (b.updatedAt ?? b.createdAt).localeCompare(a.updatedAt ?? a.createdAt))
    .slice(0, 5)
    .map((f) => ({
      id: f.id,
      title: f.title,
      severity: f.severity,
      status: f.status,
      engineId: f.engineId,
      updatedAt: f.updatedAt ?? f.createdAt,
    }));

  const recentlyUpdatedRemediations = [...remediations]
    .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
    .slice(0, 5)
    .map((r) => ({
      id: r.id,
      findingId: r.findingId,
      findingTitle: r.findingTitle ?? r.findingId,
      owner: r.owner,
      priority: r.priority,
      status: r.status,
      updatedAt: r.updatedAt,
    }));

  return {
    totalPersistedFindings: findings.length,
    bySeverity,
    byStatus,
    totalRemediations: remediations.length,
    openRemediations,
    awaitingRetest,
    verifiedClosed,
    recentlyUpdatedFindings,
    recentlyUpdatedRemediations,
  };
}
