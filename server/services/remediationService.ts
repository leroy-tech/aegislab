import type { DatabaseSync } from 'node:sqlite';
import type {
  EngineId,
  EngineRunOutcome,
  ExecutionMode,
  FindingInvestigationNote,
  FindingStatus,
  JobState,
  NormalizedFinding,
  OperatingMode,
  RemediationItemRecord,
  RemediationPriority,
  RemediationRetestLink,
  RemediationStatus,
  RiskSeverity,
  TargetKind,
} from '../../src/types/domain';
import { appendServerAuditLog } from './jobManager';

export function getFindingInvestigationNotes(
  db: DatabaseSync,
  findingId: string,
): FindingInvestigationNote[] {
  const rows = db
    .prepare(
      `SELECT id, resource_id, actor, details, created_at
       FROM audit_logs
       WHERE resource_type = 'finding'
         AND resource_id = ?
         AND action = 'finding_investigation_note'
       ORDER BY created_at DESC`,
    )
    .all(findingId) as Array<Record<string, unknown>>;

  return rows.map((row) => ({
    id: String(row.id),
    findingId: String(row.resource_id),
    author: String(row.actor),
    note: String(row.details),
    createdAt: String(row.created_at),
  }));
}

export function mapEnrichedFindingRow(
  db: DatabaseSync,
  row: Record<string, unknown>,
  options?: { includeNotes?: boolean; includeRemediations?: boolean },
): NormalizedFinding {
  const id = String(row.id);
  const corrRows = db
    .prepare(
      `SELECT CASE
                WHEN primary_finding_id = ? THEN related_finding_id
                ELSE primary_finding_id
              END AS linked_id
       FROM finding_correlations
       WHERE primary_finding_id = ? OR related_finding_id = ?`,
    )
    .all(id, id, id) as Array<{ linked_id: string }>;

  const evidenceRows = db
    .prepare(
      `SELECT id, finding_id, evidence_type, content, redacted, artifact_ref, created_at
       FROM finding_evidence
       WHERE finding_id = ?
       ORDER BY created_at ASC`,
    )
    .all(id) as Array<Record<string, unknown>>;

  const remCountRow = db
    .prepare('SELECT COUNT(*) AS count FROM remediation_items WHERE finding_id = ?')
    .get(id) as { count: number };

  const finding: NormalizedFinding = {
    id,
    jobId: String(row.job_id),
    engineId: String(row.engine_id) as EngineId,
    targetId: String(row.target_id),
    targetName: row.target_name ? String(row.target_name) : null,
    targetKind: row.target_kind ? (String(row.target_kind) as TargetKind) : null,
    jobState: row.job_state ? (String(row.job_state) as JobState) : null,
    jobMode: row.job_mode ? (String(row.job_mode) as OperatingMode) : null,
    suiteId: row.job_suite_id ? String(row.job_suite_id) : null,
    domain: String(row.domain),
    category: String(row.category),
    title: String(row.title),
    description: String(row.description),
    severity: String(row.severity) as RiskSeverity,
    status: String(row.status) as FindingStatus,
    fingerprint: String(row.fingerprint),
    provenance: String(row.provenance) as NormalizedFinding['provenance'],
    remediationSummary: String(row.remediation_summary),
    findingKind: row.finding_kind ? (String(row.finding_kind) as NormalizedFinding['findingKind']) : null,
    originalCategory: row.original_category ? String(row.original_category) : null,
    originalSeverity: row.original_severity ? String(row.original_severity) : null,
    confidenceLabel: row.confidence_label ? String(row.confidence_label) : null,
    executionMode: row.execution_mode ? (String(row.execution_mode) as ExecutionMode) : null,
    engineVersion: row.engine_version ? String(row.engine_version) : null,
    evidenceExcerpt: row.evidence_excerpt ? String(row.evidence_excerpt) : null,
    rawOutputSha256: row.raw_output_sha256 ? String(row.raw_output_sha256) : null,
    correlatedFindingIds: Array.from(new Set(corrRows.map((c) => c.linked_id))),
    evidence: evidenceRows.map((ev) => ({
      id: String(ev.id),
      findingId: String(ev.finding_id),
      evidenceType: String(ev.evidence_type) as NonNullable<NormalizedFinding['evidence']>[number]['evidenceType'],
      content: String(ev.content),
      redacted: Boolean(ev.redacted),
      artifactRef: ev.artifact_ref ? String(ev.artifact_ref) : null,
      createdAt: String(ev.created_at),
    })),
    remediationCount: Number(remCountRow.count),
    createdAt: String(row.created_at),
    updatedAt: row.updated_at ? String(row.updated_at) : String(row.created_at),
  };

  if (options?.includeNotes) {
    finding.investigationNotes = getFindingInvestigationNotes(db, id);
  }
  if (options?.includeRemediations) {
    finding.remediations = listRemediations(db, { findingId: id });
  }
  return finding;
}

const FINDING_BASE_SELECT = `
  SELECT f.*,
         t.name AS target_name,
         t.target_kind AS target_kind,
         j.state AS job_state,
         j.mode AS job_mode,
         j.suite_id AS job_suite_id
  FROM findings f
  LEFT JOIN targets t ON t.id = f.target_id
  LEFT JOIN assessment_jobs j ON j.id = f.job_id
`;

export function getFindingById(
  db: DatabaseSync,
  findingId: string,
  options?: { includeNotes?: boolean; includeRemediations?: boolean },
): NormalizedFinding | null {
  const row = db
    .prepare(`${FINDING_BASE_SELECT} WHERE f.id = ?`)
    .get(findingId) as Record<string, unknown> | undefined;
  if (!row) return null;
  return mapEnrichedFindingRow(db, row, options);
}

export function listFindings(
  db: DatabaseSync,
  filters?: {
    q?: string;
    severity?: string;
    status?: string;
    category?: string;
    engineId?: string;
    jobId?: string;
  },
): NormalizedFinding[] {
  const clauses: string[] = [];
  const params: Array<string> = [];

  if (filters?.severity) {
    clauses.push('f.severity = ?');
    params.push(filters.severity);
  }
  if (filters?.status) {
    clauses.push('f.status = ?');
    params.push(filters.status);
  }
  if (filters?.category) {
    clauses.push('LOWER(f.category) = LOWER(?)');
    params.push(filters.category);
  }
  if (filters?.engineId) {
    clauses.push('f.engine_id = ?');
    params.push(filters.engineId);
  }
  if (filters?.jobId) {
    clauses.push('f.job_id = ?');
    params.push(filters.jobId);
  }
  if (filters?.q?.trim()) {
    const pattern = `%${filters.q.trim().toLowerCase()}%`;
    clauses.push(
      `(LOWER(f.id) LIKE ? OR LOWER(f.title) LIKE ? OR LOWER(f.description) LIKE ?
        OR LOWER(f.category) LIKE ? OR LOWER(f.domain) LIKE ? OR LOWER(f.engine_id) LIKE ?
        OR LOWER(COALESCE(t.name, '')) LIKE ? OR LOWER(f.fingerprint) LIKE ?)`,
    );
    params.push(pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = db
    .prepare(`${FINDING_BASE_SELECT} ${whereSql} ORDER BY f.updated_at DESC, f.created_at DESC LIMIT 200`)
    .all(...params) as Array<Record<string, unknown>>;

  return rows.map((row) => mapEnrichedFindingRow(db, row));
}

/**
 * Inspects persisted assessment_jobs linked to a remediation via
 * module_id = 'remediation-retest:<remediationId>' or audit_logs.
 * Only a completed, non-demo, engine_live job whose engine run covered the
 * finding's category with outcome='ran' and did not reproduce the same
 * finding fingerprint counts as a verified live retest pass.
 */
export function getRemediationRetestHistory(
  db: DatabaseSync,
  remediationId: string,
  finding: { engineId: string; category: string; fingerprint: string },
): RemediationRetestLink[] {
  const auditRows = db
    .prepare(
      `SELECT id, details, created_at
       FROM audit_logs
       WHERE resource_type = 'remediation_item'
         AND resource_id = ?
         AND action = 'remediation_retest_requested'
       ORDER BY created_at DESC`,
    )
    .all(remediationId) as Array<{ id: string; details: string; created_at: string }>;

  const seenJobIds = new Set<string>();
  const links: RemediationRetestLink[] = [];

  for (const audit of auditRows) {
    const match = audit.details.match(/jobId=([^\s;,]+)/);
    const jobId = match ? match[1] : null;
    if (!jobId || seenJobIds.has(jobId)) continue;
    seenJobIds.add(jobId);

    const jobRow = db
      .prepare('SELECT id, state, is_demo_execution, execution_mode, summary FROM assessment_jobs WHERE id = ?')
      .get(jobId) as
      | {
          id: string;
          state: JobState;
          is_demo_execution: number;
          execution_mode: ExecutionMode | null;
          summary: string;
        }
      | undefined;

    if (!jobRow) {
      links.push({
        auditId: audit.id,
        remediationId,
        jobId,
        jobState: 'unknown',
        executionMode: null,
        engineOutcome: null,
        verifiedLivePass: false,
        summary: 'Referenced retest job record was not found.',
        requestedAt: audit.created_at,
      });
      continue;
    }

    const runRow = db
      .prepare(
        `SELECT outcome, categories_covered_json
         FROM job_engine_runs
         WHERE job_id = ? AND engine_id = ?`,
      )
      .get(jobId, finding.engineId) as
      | { outcome: EngineRunOutcome; categories_covered_json: string }
      | undefined;

    const covered = runRow
      ? (JSON.parse(runRow.categories_covered_json) as string[]).some(
          (cat) => cat.toLowerCase() === finding.category.toLowerCase(),
        )
      : false;

    const reproduced = db
      .prepare('SELECT COUNT(*) AS count FROM findings WHERE job_id = ? AND fingerprint = ?')
      .get(jobId, finding.fingerprint) as { count: number };

    const verifiedLivePass =
      jobRow.state === 'completed' &&
      jobRow.is_demo_execution === 0 &&
      jobRow.execution_mode === 'engine_live' &&
      runRow?.outcome === 'ran' &&
      covered &&
      reproduced.count === 0;

    links.push({
      auditId: audit.id,
      remediationId,
      jobId: jobRow.id,
      jobState: jobRow.state,
      executionMode: jobRow.execution_mode,
      engineOutcome: runRow?.outcome ?? null,
      verifiedLivePass,
      summary: jobRow.summary,
      requestedAt: audit.created_at,
    });
  }

  return links;
}

export function findingHasVerifiedLiveRetest(db: DatabaseSync, findingId: string): boolean {
  const finding = db
    .prepare('SELECT engine_id, category, fingerprint FROM findings WHERE id = ?')
    .get(findingId) as { engine_id: string; category: string; fingerprint: string } | undefined;
  if (!finding) return false;

  const remRows = db
    .prepare('SELECT id FROM remediation_items WHERE finding_id = ?')
    .all(findingId) as Array<{ id: string }>;

  for (const rem of remRows) {
    const history = getRemediationRetestHistory(db, rem.id, {
      engineId: finding.engine_id,
      category: finding.category,
      fingerprint: finding.fingerprint,
    });
    if (history.some((entry) => entry.verifiedLivePass)) {
      return true;
    }
  }
  return false;
}

export function remediationHasVerifiedLiveRetest(db: DatabaseSync, remediationId: string): boolean {
  const row = db
    .prepare(
      `SELECT r.id, f.engine_id, f.category, f.fingerprint
       FROM remediation_items r
       JOIN findings f ON f.id = r.finding_id
       WHERE r.id = ?`,
    )
    .get(remediationId) as
    | { id: string; engine_id: string; category: string; fingerprint: string }
    | undefined;
  if (!row) return false;

  const history = getRemediationRetestHistory(db, row.id, {
    engineId: row.engine_id,
    category: row.category,
    fingerprint: row.fingerprint,
  });
  return history.some((entry) => entry.verifiedLivePass);
}

const REMEDIATION_BASE_SELECT = `
  SELECT r.*,
         f.title AS finding_title,
         f.severity AS finding_severity,
         f.status AS finding_status,
         f.category AS finding_category,
         f.engine_id AS finding_engine_id,
         f.fingerprint AS finding_fingerprint,
         f.provenance AS finding_provenance,
         f.target_id AS target_id,
         t.name AS target_name,
         t.target_kind AS target_kind
  FROM remediation_items r
  JOIN findings f ON f.id = r.finding_id
  LEFT JOIN targets t ON t.id = f.target_id
`;

function mapRemediationRow(
  db: DatabaseSync,
  row: Record<string, unknown>,
  options?: { includeDetails?: boolean },
): RemediationItemRecord {
  const id = String(row.id);
  const retestHistory = getRemediationRetestHistory(db, id, {
    engineId: String(row.finding_engine_id),
    category: String(row.finding_category),
    fingerprint: String(row.finding_fingerprint),
  });

  const item: RemediationItemRecord = {
    id,
    findingId: String(row.finding_id),
    owner: String(row.owner),
    priority: String(row.priority) as RemediationPriority,
    status: String(row.status) as RemediationStatus,
    dueDate: row.due_date ? String(row.due_date) : null,
    mitigationNotes: String(row.mitigation_notes),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    findingTitle: String(row.finding_title),
    findingSeverity: String(row.finding_severity) as RiskSeverity,
    findingStatus: String(row.finding_status) as FindingStatus,
    findingCategory: String(row.finding_category),
    findingEngineId: String(row.finding_engine_id) as EngineId,
    findingProvenance: String(row.finding_provenance) as RemediationItemRecord['findingProvenance'],
    targetId: row.target_id ? String(row.target_id) : undefined,
    targetName: row.target_name ? String(row.target_name) : undefined,
    targetKind: row.target_kind ? (String(row.target_kind) as TargetKind) : undefined,
    latestRetest: retestHistory[0] ?? null,
    hasVerifiedLiveRetest: retestHistory.some((entry) => entry.verifiedLivePass),
  };

  if (options?.includeDetails) {
    item.retestHistory = retestHistory;
    item.finding =
      getFindingById(db, item.findingId, { includeNotes: true, includeRemediations: false }) ??
      undefined;
    const auditRows = db
      .prepare(
        `SELECT id, actor, action, details, created_at
         FROM audit_logs
         WHERE resource_type = 'remediation_item' AND resource_id = ?
         ORDER BY created_at DESC`,
      )
      .all(id) as Array<Record<string, unknown>>;
    item.auditEvents = auditRows.map((a) => ({
      id: String(a.id),
      timestamp: String(a.created_at),
      actor: String(a.actor),
      action: String(a.action),
      details: String(a.details),
    }));
  }

  return item;
}

export function listRemediations(
  db: DatabaseSync,
  filters?: { status?: string; priority?: string; findingId?: string; owner?: string; q?: string },
): RemediationItemRecord[] {
  const clauses: string[] = [];
  const params: string[] = [];

  if (filters?.status) {
    clauses.push('r.status = ?');
    params.push(filters.status);
  }
  if (filters?.priority) {
    clauses.push('r.priority = ?');
    params.push(filters.priority);
  }
  if (filters?.findingId) {
    clauses.push('r.finding_id = ?');
    params.push(filters.findingId);
  }
  if (filters?.owner?.trim()) {
    clauses.push('LOWER(r.owner) LIKE ?');
    params.push(`%${filters.owner.trim().toLowerCase()}%`);
  }
  if (filters?.q?.trim()) {
    const pattern = `%${filters.q.trim().toLowerCase()}%`;
    clauses.push(
      `(LOWER(r.id) LIKE ? OR LOWER(r.owner) LIKE ? OR LOWER(r.mitigation_notes) LIKE ?
        OR LOWER(f.id) LIKE ? OR LOWER(f.title) LIKE ? OR LOWER(f.category) LIKE ?)`,
    );
    params.push(pattern, pattern, pattern, pattern, pattern, pattern);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = db
    .prepare(`${REMEDIATION_BASE_SELECT} ${whereSql} ORDER BY r.updated_at DESC, r.created_at DESC LIMIT 200`)
    .all(...params) as Array<Record<string, unknown>>;

  return rows.map((row) => mapRemediationRow(db, row));
}

export function getRemediationById(
  db: DatabaseSync,
  remediationId: string,
  options?: { includeDetails?: boolean },
): RemediationItemRecord | null {
  const row = db
    .prepare(`${REMEDIATION_BASE_SELECT} WHERE r.id = ?`)
    .get(remediationId) as Record<string, unknown> | undefined;
  if (!row) return null;
  return mapRemediationRow(db, row, options);
}

export function recordRemediationRetestAudit(
  db: DatabaseSync,
  remediationId: string,
  jobId: string,
  summaryNote: string,
): void {
  appendServerAuditLog(db, {
    actor: 'local-session',
    action: 'remediation_retest_requested',
    resourceType: 'remediation_item',
    resourceId: remediationId,
    details: `jobId=${jobId}; ${summaryNote}`,
  });
}
