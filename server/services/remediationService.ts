import { randomUUID } from 'node:crypto';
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

export function appendFindingInvestigationNote(
  db: DatabaseSync,
  input: { findingId: string; author: string; note: string; workspaceId?: string | null },
): FindingInvestigationNote {
  const id = `FN-${randomUUID().slice(0, 8).toUpperCase()}`;
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO finding_notes (id, finding_id, author, note, created_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(id, input.findingId, input.author, input.note, now);

  appendServerAuditLog(db, {
    workspaceId: input.workspaceId ?? null,
    actor: input.author,
    action: 'finding_investigation_note',
    resourceType: 'finding',
    resourceId: input.findingId,
    details: input.note,
  });

  return {
    id,
    findingId: input.findingId,
    author: input.author,
    note: input.note,
    createdAt: now,
  };
}

export function getFindingInvestigationNotes(
  db: DatabaseSync,
  findingId: string,
  workspaceId?: string | null,
): FindingInvestigationNote[] {
  const noteRows = db
    .prepare(
      `SELECT id, finding_id, author, note, created_at
       FROM finding_notes
       WHERE finding_id = ?
       ORDER BY created_at DESC`,
    )
    .all(findingId) as Array<Record<string, unknown>>;

  const results: FindingInvestigationNote[] = noteRows.map((row) => ({
    id: String(row.id),
    findingId: String(row.finding_id),
    author: String(row.author),
    note: String(row.note),
    createdAt: String(row.created_at),
  }));

  // Preserve read compatibility for any legacy audit-only entries not backfilled by ID.
  const seenIds = new Set(results.map((r) => r.id));
  const auditRows = (workspaceId
    ? db
        .prepare(
          `SELECT id, resource_id, actor, details, created_at
           FROM audit_logs
           WHERE resource_type = 'finding'
             AND resource_id = ?
             AND action = 'finding_investigation_note'
             AND workspace_id = ?
           ORDER BY created_at DESC`,
        )
        .all(findingId, workspaceId)
    : db
        .prepare(
          `SELECT id, resource_id, actor, details, created_at
           FROM audit_logs
           WHERE resource_type = 'finding'
             AND resource_id = ?
             AND action = 'finding_investigation_note'
           ORDER BY created_at DESC`,
        )
        .all(findingId)) as Array<Record<string, unknown>>;

  const seenFingerprints = new Set(
    results.map((r) => `${r.author}|${r.note}|${r.createdAt.slice(0, 19)}`),
  );

  for (const row of auditRows) {
    const id = String(row.id);
    const author = String(row.actor);
    const note = String(row.details);
    const createdAt = String(row.created_at);
    const fp = `${author}|${note}|${createdAt.slice(0, 19)}`;
    if (seenIds.has(id) || seenFingerprints.has(fp)) continue;
    results.push({ id, findingId: String(row.resource_id), author, note, createdAt });
  }

  return results.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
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
    workspaceId: row.workspace_id ? String(row.workspace_id) : undefined,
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
    finding.investigationNotes = getFindingInvestigationNotes(db, id, finding.workspaceId);
  }
  if (options?.includeRemediations) {
    finding.remediations = listRemediations(db, {
      findingId: id,
      workspaceIds: finding.workspaceId ? [finding.workspaceId] : [],
    });
  }
  return finding;
}

const FINDING_BASE_SELECT = `
  SELECT f.*,
         COALESCE(j.workspace_id, t.workspace_id) AS workspace_id,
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
    workspaceIds?: string[] | null;
  },
): NormalizedFinding[] {
  const clauses: string[] = [];
  const params: Array<string> = [];

  if (Array.isArray(filters?.workspaceIds)) {
    if (filters.workspaceIds.length === 0) {
      return [];
    }
    const placeholders = filters.workspaceIds.map(() => '?').join(', ');
    clauses.push(`COALESCE(j.workspace_id, t.workspace_id) IN (${placeholders})`);
    params.push(...filters.workspaceIds);
  }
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
  finding: { engineId: string; category: string; fingerprint: string; workspaceId?: string | null },
): RemediationRetestLink[] {
  const auditRows = (finding.workspaceId
    ? db
        .prepare(
          `SELECT id, details, created_at
           FROM audit_logs
           WHERE resource_type = 'remediation_item'
             AND resource_id = ?
             AND action = 'remediation_retest_requested'
             AND workspace_id = ?
           ORDER BY created_at DESC`,
        )
        .all(remediationId, finding.workspaceId)
    : db
        .prepare(
          `SELECT id, details, created_at
           FROM audit_logs
           WHERE resource_type = 'remediation_item'
             AND resource_id = ?
             AND action = 'remediation_retest_requested'
           ORDER BY created_at DESC`,
        )
        .all(remediationId)) as Array<{ id: string; details: string; created_at: string }>;

  const seenJobIds = new Set<string>();
  const links: RemediationRetestLink[] = [];

  const candidateEntries: Array<{ auditId: string; jobId: string; createdAt: string }> = [];

  // Prefer the relational remediation_items.retest_job_id foreign key when present.
  const remRow = db
    .prepare('SELECT retest_job_id, updated_at FROM remediation_items WHERE id = ?')
    .get(remediationId) as { retest_job_id: string | null; updated_at: string } | undefined;
  if (remRow?.retest_job_id) {
    candidateEntries.push({
      auditId: `fk:${remediationId}`,
      jobId: remRow.retest_job_id,
      createdAt: remRow.updated_at,
    });
  }

  for (const audit of auditRows) {
    const match = audit.details.match(/jobId=([^\s;,]+)/);
    const jobId = match ? match[1] : null;
    if (jobId) {
      candidateEntries.push({ auditId: audit.id, jobId, createdAt: audit.created_at });
    }
  }

  for (const entry of candidateEntries) {
    const { jobId } = entry;
    if (!jobId || seenJobIds.has(jobId)) continue;
    seenJobIds.add(jobId);

    const jobRow = db
      .prepare('SELECT id, workspace_id, state, is_demo_execution, execution_mode, summary FROM assessment_jobs WHERE id = ?')
      .get(jobId) as
      | {
          id: string;
          workspace_id: string;
          state: JobState;
          is_demo_execution: number;
          execution_mode: ExecutionMode | null;
          summary: string;
        }
      | undefined;

    if (!jobRow || (finding.workspaceId && jobRow.workspace_id !== finding.workspaceId)) {
      links.push({
        auditId: entry.auditId,
        remediationId,
        jobId,
        jobState: 'unknown',
        executionMode: null,
        engineOutcome: null,
        verifiedLivePass: false,
        summary: jobRow
          ? 'Referenced retest job does not belong to the finding workspace.'
          : 'Referenced retest job record was not found.',
        requestedAt: entry.createdAt,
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
      auditId: entry.auditId,
      remediationId,
      jobId: jobRow.id,
      jobState: jobRow.state,
      executionMode: jobRow.execution_mode,
      engineOutcome: runRow?.outcome ?? null,
      verifiedLivePass,
      summary: jobRow.summary,
      requestedAt: entry.createdAt,
    });
  }

  return links;
}

export function findingHasVerifiedLiveRetest(db: DatabaseSync, findingId: string): boolean {
  const finding = db
    .prepare(
      `SELECT f.engine_id, f.category, f.fingerprint, COALESCE(j.workspace_id, t.workspace_id) AS workspace_id
       FROM findings f
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE f.id = ?`,
    )
    .get(findingId) as
    | { engine_id: string; category: string; fingerprint: string; workspace_id: string | null }
    | undefined;
  if (!finding) return false;

  const remRows = db
    .prepare('SELECT id FROM remediation_items WHERE finding_id = ?')
    .all(findingId) as Array<{ id: string }>;

  for (const rem of remRows) {
    const history = getRemediationRetestHistory(db, rem.id, {
      engineId: finding.engine_id,
      category: finding.category,
      fingerprint: finding.fingerprint,
      workspaceId: finding.workspace_id,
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
      `SELECT r.id, f.engine_id, f.category, f.fingerprint, COALESCE(j.workspace_id, t.workspace_id) AS workspace_id
       FROM remediation_items r
       JOIN findings f ON f.id = r.finding_id
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE r.id = ?`,
    )
    .get(remediationId) as
    | { id: string; engine_id: string; category: string; fingerprint: string; workspace_id: string | null }
    | undefined;
  if (!row) return false;

  const history = getRemediationRetestHistory(db, row.id, {
    engineId: row.engine_id,
    category: row.category,
    fingerprint: row.fingerprint,
    workspaceId: row.workspace_id,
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
         COALESCE(j.workspace_id, t.workspace_id) AS workspace_id,
         t.name AS target_name,
         t.target_kind AS target_kind
  FROM remediation_items r
  JOIN findings f ON f.id = r.finding_id
  LEFT JOIN assessment_jobs j ON j.id = f.job_id
  LEFT JOIN targets t ON t.id = f.target_id
`;

function mapRemediationRow(
  db: DatabaseSync,
  row: Record<string, unknown>,
  options?: { includeDetails?: boolean },
): RemediationItemRecord {
  const id = String(row.id);
  const workspaceId = row.workspace_id ? String(row.workspace_id) : undefined;
  const retestHistory = getRemediationRetestHistory(db, id, {
    engineId: String(row.finding_engine_id),
    category: String(row.finding_category),
    fingerprint: String(row.finding_fingerprint),
    workspaceId: workspaceId ?? null,
  });

  const item: RemediationItemRecord = {
    id,
    findingId: String(row.finding_id),
    owner: String(row.owner),
    priority: String(row.priority) as RemediationPriority,
    status: String(row.status) as RemediationStatus,
    dueDate: row.due_date ? String(row.due_date) : null,
    mitigationNotes: String(row.mitigation_notes),
    retestJobId: row.retest_job_id ? String(row.retest_job_id) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    findingTitle: String(row.finding_title),
    findingSeverity: String(row.finding_severity) as RiskSeverity,
    findingStatus: String(row.finding_status) as FindingStatus,
    findingCategory: String(row.finding_category),
    findingEngineId: String(row.finding_engine_id) as EngineId,
    findingProvenance: String(row.finding_provenance) as RemediationItemRecord['findingProvenance'],
    targetId: row.target_id ? String(row.target_id) : undefined,
    workspaceId: row.workspace_id ? String(row.workspace_id) : undefined,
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
    const auditRows = (workspaceId
      ? db
          .prepare(
            `SELECT id, actor, action, details, created_at
             FROM audit_logs
             WHERE resource_type = 'remediation_item' AND resource_id = ? AND workspace_id = ?
             ORDER BY created_at DESC`,
          )
          .all(id, workspaceId)
      : db
          .prepare(
            `SELECT id, actor, action, details, created_at
             FROM audit_logs
             WHERE resource_type = 'remediation_item' AND resource_id = ?
             ORDER BY created_at DESC`,
          )
          .all(id)) as Array<Record<string, unknown>>;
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
  filters?: {
    status?: string;
    priority?: string;
    findingId?: string;
    owner?: string;
    q?: string;
    workspaceIds?: string[] | null;
  },
): RemediationItemRecord[] {
  const clauses: string[] = [];
  const params: string[] = [];

  if (Array.isArray(filters?.workspaceIds)) {
    if (filters.workspaceIds.length === 0) {
      return [];
    }
    const placeholders = filters.workspaceIds.map(() => '?').join(', ');
    clauses.push(`COALESCE(j.workspace_id, t.workspace_id) IN (${placeholders})`);
    params.push(...filters.workspaceIds);
  }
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
  actor = 'unauthenticated-local-preview',
  workspaceId: string | null = null,
): void {
  const remRow = db
    .prepare(
      `SELECT r.id, COALESCE(j.workspace_id, t.workspace_id) AS finding_workspace_id
       FROM remediation_items r
       JOIN findings f ON f.id = r.finding_id
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE r.id = ?`,
    )
    .get(remediationId) as { id: string; finding_workspace_id: string | null } | undefined;
  if (!remRow) {
    throw new Error(`REMEDIATION_NOT_FOUND:${remediationId}`);
  }
  const jobRow = db
    .prepare('SELECT id, workspace_id FROM assessment_jobs WHERE id = ?')
    .get(jobId) as { id: string; workspace_id: string } | undefined;
  if (!jobRow) {
    throw new Error(`JOB_NOT_FOUND:${jobId}`);
  }
  if (!remRow.finding_workspace_id || jobRow.workspace_id !== remRow.finding_workspace_id) {
    throw new Error(`WORKSPACE_FORBIDDEN:retest job "${jobId}" does not match remediation finding workspace.`);
  }
  if (workspaceId && workspaceId !== remRow.finding_workspace_id) {
    throw new Error(`WORKSPACE_FORBIDDEN:provided workspaceId "${workspaceId}" does not match finding workspace.`);
  }

  const now = new Date().toISOString();
  db.prepare('UPDATE remediation_items SET retest_job_id = ?, updated_at = ? WHERE id = ?').run(
    jobId,
    now,
    remediationId,
  );
  appendServerAuditLog(db, {
    workspaceId: remRow.finding_workspace_id,
    actor,
    action: 'remediation_retest_requested',
    resourceType: 'remediation_item',
    resourceId: remediationId,
    details: `jobId=${jobId}; ${summaryNote}`,
  });
}
