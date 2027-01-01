import { createHash, randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AssessmentJobRecord,
  CicdDecision,
  CicdExportFormat,
  CicdGateEvaluationResult,
  CicdPolicyRecord,
  CicdTriggerType,
  CicdWebhookEventRecord,
  EngineId,
  FindingStatus,
  GovernanceControlRecord,
  GovernanceEvidenceLinkRecord,
  GovernanceStatus,
  Phase2COperationsSummary,
  ResearchExperimentNote,
  ResearchExperimentRecord,
  ResearchExperimentStatus,
  RiskSeverity,
  SentinelCaseRecord,
  SentinelCaseStatus,
} from '../../src/types/domain';
import {
  evaluateCicdGate,
  summarizeOperationsCounts,
} from '../../src/utils/operationsLifecycle';
import {
  appendServerAuditLog,
  getJobById,
  normalizeRequiredIdentity,
  normalizeRequiredWorkspaceId,
} from './jobManager';
import { listFindings, VERIFIED_FINDING_WORKSPACE_SQL } from './remediationService';

// ---------- Helper Utilities ----------

function parseJsonArray<T>(raw: unknown): T[] {
  try {
    const parsed = JSON.parse(String(raw ?? '[]'));
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  } catch {
    return [];
  }
}

function getAuditRows(
  db: DatabaseSync,
  action: string,
  resourceType: string,
  resourceId: string,
  workspaceId: string | null | undefined,
) {
  const normalizedWorkspaceId = normalizeRequiredWorkspaceId(workspaceId);
  if (!normalizedWorkspaceId) {
    return [];
  }
  return db
    .prepare(
      `SELECT id, actor, details, created_at
       FROM audit_logs
       WHERE action = ? AND resource_type = ? AND resource_id = ? AND workspace_id = ?
       ORDER BY created_at DESC`,
    )
    .all(action, resourceType, resourceId, normalizedWorkspaceId) as Array<{
    id: string;
    actor: string;
    details: string;
    created_at: string;
  }>;
}

// ---------- Sentinel Investigation Centre ----------

export interface SentinelFilters {
  q?: string;
  status?: string;
  severity?: string;
  sourceEngine?: string;
  workspaceIds?: string[] | null;
}

export class WorkspaceInvariantError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function linkSentinelCaseFinding(
  db: DatabaseSync,
  input: { caseId: string; findingId: string; linkedBy: string },
): void {
  const linkedBy = normalizeRequiredIdentity(input.linkedBy);
  if (!linkedBy) {
    throw new WorkspaceInvariantError(400, 'ACTOR_REQUIRED', 'Explicit linkedBy actor is required.');
  }
  const caseRow = db
    .prepare('SELECT id, workspace_id FROM sentinel_cases WHERE id = ?')
    .get(input.caseId) as { id: string; workspace_id: string | null } | undefined;
  if (!caseRow) {
    throw new WorkspaceInvariantError(404, 'SENTINEL_CASE_NOT_FOUND', 'Sentinel case not found.');
  }
  const findingRow = db
    .prepare(
      `SELECT f.id, ${VERIFIED_FINDING_WORKSPACE_SQL} AS workspace_id
       FROM findings f
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE f.id = ?`,
    )
    .get(input.findingId) as { id: string; workspace_id: string | null } | undefined;
  if (!findingRow) {
    throw new WorkspaceInvariantError(404, 'FINDING_NOT_FOUND', 'Referenced finding not found.');
  }
  const caseWorkspaceId = normalizeRequiredWorkspaceId(caseRow.workspace_id);
  const findingWorkspaceId = normalizeRequiredWorkspaceId(findingRow.workspace_id);
  if (!caseWorkspaceId || !findingWorkspaceId || findingWorkspaceId !== caseWorkspaceId) {
    throw new WorkspaceInvariantError(
      403,
      'WORKSPACE_FORBIDDEN',
      'Forbidden: linked finding must belong to the same valid workspace as the Sentinel case.',
    );
  }

  db.prepare(
    `INSERT OR IGNORE INTO sentinel_case_findings (id, case_id, finding_id, linked_by, created_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(
    `scf-${randomUUID().slice(0, 8)}`,
    input.caseId,
    input.findingId,
    linkedBy,
    new Date().toISOString(),
  );
}

function collectSentinelLinkedFindingIds(
  db: DatabaseSync,
  caseId: string,
  primaryFindingId: string | null,
  caseWorkspaceId: string | null | undefined,
): string[] {
  const normalizedCaseWs = normalizeRequiredWorkspaceId(caseWorkspaceId);
  if (!normalizedCaseWs) {
    return [];
  }

  const ids = new Set<string>();
  if (primaryFindingId) ids.add(primaryFindingId);

  const relRows = db
    .prepare('SELECT finding_id FROM sentinel_case_findings WHERE case_id = ? ORDER BY created_at DESC')
    .all(caseId) as Array<{ finding_id: string }>;
  for (const row of relRows) {
    ids.add(String(row.finding_id));
  }

  // Fallback compatibility for any pre-004 audit-only finding links, strictly scoped to verified workspace.
  const linkLogs = getAuditRows(
    db,
    'sentinel_finding_linked',
    'sentinel_case',
    caseId,
    normalizedCaseWs,
  );
  for (const row of linkLogs) {
    const match = row.details.match(/findingId=([^\s;]+)/);
    if (match?.[1]) ids.add(match[1]);
  }
  return Array.from(ids);
}

function mapSentinelCaseRow(
  db: DatabaseSync,
  row: Record<string, unknown>,
  includeLinkedDetails = false,
): SentinelCaseRecord {
  const id = String(row.id);
  const caseWorkspaceId = normalizeRequiredWorkspaceId(row.workspace_id);
  const primaryFindingId = row.linked_finding_id ? String(row.linked_finding_id) : null;
  const candidateFindingIds = collectSentinelLinkedFindingIds(
    db,
    id,
    primaryFindingId,
    caseWorkspaceId,
  );

  let linkedFindingIds: string[] = [];
  let linkedFindings: SentinelCaseRecord['linkedFindings'];
  if (caseWorkspaceId && candidateFindingIds.length > 0) {
    const placeholders = candidateFindingIds.map(() => '?').join(', ');
    const foundRows = db
      .prepare(
        `SELECT f.id, f.title, f.severity, f.status, f.engine_id, f.provenance
         FROM findings f
         LEFT JOIN assessment_jobs j ON j.id = f.job_id
         LEFT JOIN targets t ON t.id = f.target_id
         WHERE f.id IN (${placeholders})
           AND ${VERIFIED_FINDING_WORKSPACE_SQL} = ?`,
      )
      .all(...candidateFindingIds, caseWorkspaceId) as Array<Record<string, unknown>>;
    linkedFindingIds = foundRows.map((fr) => String(fr.id));
    if (includeLinkedDetails) {
      linkedFindings = foundRows.map((fr) => ({
        id: String(fr.id),
        title: String(fr.title),
        severity: String(fr.severity) as RiskSeverity,
        status: String(fr.status) as FindingStatus,
        engineId: String(fr.engine_id) as EngineId,
        provenance: String(fr.provenance) as 'demonstration' | 'engine_verified',
      }));
    }
  } else if (includeLinkedDetails) {
    linkedFindings = [];
  }

  // Derive singular linkedFindingId strictly from workspace-filtered linkedFindingIds
  // so legacy or cross-workspace raw column references are never exposed.
  const safeLinkedFindingId =
    primaryFindingId && linkedFindingIds.includes(primaryFindingId)
      ? primaryFindingId
      : linkedFindingIds[0] ?? null;

  return {
    id,
    workspaceId: caseWorkspaceId ?? '',
    title: String(row.title),
    severity: String(row.severity) as RiskSeverity,
    status: String(row.status) as SentinelCaseStatus,
    assignee: String(row.assignee),
    sourceEngine: String(row.source_engine) as EngineId,
    summary: String(row.summary),
    linkedFindingId: safeLinkedFindingId,
    linkedFindingIds,
    linkedFindings,
    provenance: String(row.provenance) as 'demonstration' | 'backend_persisted',
    timeline: parseJsonArray<{ timestamp: string; actor: string; event: string }>(row.timeline_json),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

export function listSentinelCases(db: DatabaseSync, filters: SentinelFilters = {}): SentinelCaseRecord[] {
  const clauses: string[] = [];
  const params: Array<string> = [];

  if (Array.isArray(filters.workspaceIds)) {
    if (filters.workspaceIds.length === 0) return [];
    const placeholders = filters.workspaceIds.map(() => '?').join(', ');
    clauses.push(`workspace_id IN (${placeholders})`);
    params.push(...filters.workspaceIds);
  }
  if (filters.status) {
    clauses.push('status = ?');
    params.push(filters.status);
  }
  if (filters.severity) {
    clauses.push('severity = ?');
    params.push(filters.severity);
  }
  if (filters.sourceEngine) {
    clauses.push('source_engine = ?');
    params.push(filters.sourceEngine);
  }
  if (filters.q) {
    const like = `%${filters.q.toLowerCase()}%`;
    clauses.push('(LOWER(id) LIKE ? OR LOWER(title) LIKE ? OR LOWER(summary) LIKE ? OR LOWER(assignee) LIKE ?)');
    params.push(like, like, like, like);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = db
    .prepare(`SELECT * FROM sentinel_cases ${where} ORDER BY updated_at DESC`)
    .all(...params) as Array<Record<string, unknown>>;

  return rows.map((row) => mapSentinelCaseRow(db, row, false));
}

export function getSentinelCaseById(db: DatabaseSync, id: string): SentinelCaseRecord | null {
  const row = db.prepare('SELECT * FROM sentinel_cases WHERE id = ?').get(id) as
    | Record<string, unknown>
    | undefined;
  return row ? mapSentinelCaseRow(db, row, true) : null;
}

export function appendSentinelTimelineEntry(
  db: DatabaseSync,
  caseId: string,
  entry: { actor: string; event: string; workspaceId?: string | null },
): SentinelCaseRecord | null {
  const actor = normalizeRequiredIdentity(entry.actor);
  if (!actor) {
    throw new WorkspaceInvariantError(400, 'ACTOR_REQUIRED', 'Explicit non-empty actor is required.');
  }
  const existingRow = db
    .prepare('SELECT timeline_json, workspace_id FROM sentinel_cases WHERE id = ?')
    .get(caseId) as { timeline_json: string; workspace_id: string | null } | undefined;
  if (!existingRow) return null;

  const caseWorkspaceId = normalizeRequiredWorkspaceId(existingRow.workspace_id);
  if (!caseWorkspaceId) {
    throw new WorkspaceInvariantError(
      403,
      'WORKSPACE_FORBIDDEN',
      'Sentinel case must belong to a valid non-empty workspace.',
    );
  }
  if (entry.workspaceId !== undefined && entry.workspaceId !== null) {
    const providedWorkspaceId = normalizeRequiredWorkspaceId(entry.workspaceId);
    if (!providedWorkspaceId || providedWorkspaceId !== caseWorkspaceId) {
      throw new WorkspaceInvariantError(
        403,
        'WORKSPACE_FORBIDDEN',
        'Forbidden: provided workspaceId does not match the Sentinel case workspace.',
      );
    }
  }

  const timeline = parseJsonArray<{ timestamp: string; actor: string; event: string }>(
    existingRow.timeline_json,
  );
  const now = new Date().toISOString();
  timeline.push({ timestamp: now, actor, event: entry.event });

  db.prepare('UPDATE sentinel_cases SET timeline_json = ?, updated_at = ? WHERE id = ?').run(
    JSON.stringify(timeline),
    now,
    caseId,
  );

  // Authoritative workspace attribution always comes from the persisted Sentinel case.
  appendServerAuditLog(db, {
    workspaceId: caseWorkspaceId,
    actor,
    action: 'sentinel_timeline_appended',
    resourceType: 'sentinel_case',
    resourceId: caseId,
    details: entry.event,
  });

  return getSentinelCaseById(db, caseId);
}

// ---------- Research Lab ----------

export interface ResearchFilters {
  q?: string;
  status?: string;
  category?: string;
  workspaceIds?: string[] | null;
}

export function appendResearchExperimentNote(
  db: DatabaseSync,
  input: { experimentId: string; author: string; note: string; workspaceId?: string | null },
): ResearchExperimentNote {
  const author = normalizeRequiredIdentity(input.author);
  if (!author) {
    throw new WorkspaceInvariantError(400, 'ACTOR_REQUIRED', 'Explicit non-empty author is required.');
  }
  const expRow = db
    .prepare('SELECT id, workspace_id FROM research_experiments WHERE id = ?')
    .get(input.experimentId) as { id: string; workspace_id: string | null } | undefined;
  if (!expRow) {
    throw new WorkspaceInvariantError(404, 'EXPERIMENT_NOT_FOUND', 'Research experiment not found.');
  }
  const expWorkspaceId = normalizeRequiredWorkspaceId(expRow.workspace_id);
  if (!expWorkspaceId) {
    throw new WorkspaceInvariantError(
      403,
      'WORKSPACE_FORBIDDEN',
      'Research experiment must belong to a valid non-empty workspace.',
    );
  }
  if (input.workspaceId !== undefined && input.workspaceId !== null) {
    const providedWorkspaceId = normalizeRequiredWorkspaceId(input.workspaceId);
    if (!providedWorkspaceId || providedWorkspaceId !== expWorkspaceId) {
      throw new WorkspaceInvariantError(
        403,
        'WORKSPACE_FORBIDDEN',
        'Forbidden: experiment note workspace must be non-empty and match experiment workspace.',
      );
    }
  }
  const id = `RN-${randomUUID().slice(0, 8).toUpperCase()}`;
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO research_experiment_notes (id, experiment_id, author, note, created_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(id, input.experimentId, author, input.note, now);

  // Authoritative workspace attribution always comes from the persisted experiment.
  appendServerAuditLog(db, {
    workspaceId: expWorkspaceId,
    actor: author,
    action: 'research_experiment_note',
    resourceType: 'research_experiment',
    resourceId: input.experimentId,
    details: input.note,
  });

  db.prepare('UPDATE research_experiments SET updated_at = ? WHERE id = ?').run(
    now,
    input.experimentId,
  );

  return {
    id,
    experimentId: input.experimentId,
    author,
    note: input.note,
    createdAt: now,
  };
}

export function linkResearchExperimentJob(
  db: DatabaseSync,
  input: { experimentId: string; jobId: string; linkedBy: string },
): void {
  const linkedBy = normalizeRequiredIdentity(input.linkedBy);
  if (!linkedBy) {
    throw new WorkspaceInvariantError(400, 'ACTOR_REQUIRED', 'Explicit linkedBy actor is required.');
  }
  const expRow = db
    .prepare('SELECT id, workspace_id FROM research_experiments WHERE id = ?')
    .get(input.experimentId) as { id: string; workspace_id: string | null } | undefined;
  if (!expRow) {
    throw new WorkspaceInvariantError(404, 'EXPERIMENT_NOT_FOUND', 'Research experiment not found.');
  }
  const jobRow = db
    .prepare('SELECT id, workspace_id FROM assessment_jobs WHERE id = ?')
    .get(input.jobId) as { id: string; workspace_id: string | null } | undefined;
  if (!jobRow) {
    throw new WorkspaceInvariantError(404, 'JOB_NOT_FOUND', 'Referenced assessment job not found.');
  }
  const expWorkspaceId = normalizeRequiredWorkspaceId(expRow.workspace_id);
  const jobWorkspaceId = normalizeRequiredWorkspaceId(jobRow.workspace_id);
  if (!expWorkspaceId || !jobWorkspaceId || jobWorkspaceId !== expWorkspaceId) {
    throw new WorkspaceInvariantError(
      403,
      'WORKSPACE_FORBIDDEN',
      'Forbidden: linked job must belong to the same valid workspace as the research experiment.',
    );
  }

  db.prepare(
    `INSERT OR IGNORE INTO research_experiment_jobs (id, experiment_id, job_id, linked_by, created_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(
    `rej-${randomUUID().slice(0, 8)}`,
    input.experimentId,
    input.jobId,
    linkedBy,
    new Date().toISOString(),
  );
}

function verifyExperimentWorkspace(
  db: DatabaseSync,
  experimentId: string,
  workspaceId: string | null | undefined,
): string | null {
  const normalizedWs = normalizeRequiredWorkspaceId(workspaceId);
  if (!normalizedWs) {
    return null;
  }
  const expRow = db
    .prepare('SELECT workspace_id FROM research_experiments WHERE id = ?')
    .get(experimentId) as { workspace_id: string | null } | undefined;
  const persistedWs = expRow ? normalizeRequiredWorkspaceId(expRow.workspace_id) : null;
  if (!persistedWs || persistedWs !== normalizedWs) {
    return null;
  }
  return persistedWs;
}

function getExperimentNotes(
  db: DatabaseSync,
  experimentId: string,
  workspaceId: string | null | undefined,
): ResearchExperimentNote[] {
  const verifiedWs = verifyExperimentWorkspace(db, experimentId, workspaceId);
  if (!verifiedWs) {
    return [];
  }

  const relRows = db
    .prepare(
      `SELECT id, experiment_id, author, note, created_at
       FROM research_experiment_notes
       WHERE experiment_id = ?
       ORDER BY created_at DESC`,
    )
    .all(experimentId) as Array<Record<string, unknown>>;

  const notes: ResearchExperimentNote[] = relRows.map((row) => ({
    id: String(row.id),
    experimentId: String(row.experiment_id),
    author: String(row.author),
    note: String(row.note),
    createdAt: String(row.created_at),
  }));

  const seenIds = new Set(notes.map((n) => n.id));
  const seenFingerprints = new Set(
    notes.map((n) => `${n.author}|${n.note}|${n.createdAt.slice(0, 19)}`),
  );

  for (const row of getAuditRows(
    db,
    'research_experiment_note',
    'research_experiment',
    experimentId,
    verifiedWs,
  )) {
    const fp = `${row.actor}|${row.details}|${row.created_at.slice(0, 19)}`;
    if (seenIds.has(row.id) || seenFingerprints.has(fp)) continue;
    notes.push({
      id: row.id,
      experimentId,
      author: row.actor,
      note: row.details,
      createdAt: row.created_at,
    });
  }

  return notes.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

function getExperimentLinkedJobIds(
  db: DatabaseSync,
  experimentId: string,
  workspaceId: string | null | undefined,
): string[] {
  const verifiedWs = verifyExperimentWorkspace(db, experimentId, workspaceId);
  if (!verifiedWs) {
    return [];
  }

  const ids = new Set<string>();
  const relRows = db
    .prepare('SELECT job_id FROM research_experiment_jobs WHERE experiment_id = ? ORDER BY created_at DESC')
    .all(experimentId) as Array<{ job_id: string }>;
  for (const row of relRows) {
    ids.add(String(row.job_id));
  }

  const rows = getAuditRows(
    db,
    'research_experiment_job_linked',
    'research_experiment',
    experimentId,
    verifiedWs,
  );
  for (const row of rows) {
    const match = row.details.match(/jobId=([^\s;]+)/);
    if (match?.[1]) ids.add(match[1]);
  }
  return Array.from(ids);
}

function mapResearchRow(
  db: DatabaseSync,
  row: Record<string, unknown>,
  includeDetails = false,
): ResearchExperimentRecord {
  const id = String(row.id);
  const expWorkspaceId = normalizeRequiredWorkspaceId(row.workspace_id);
  const candidateJobIds =
    includeDetails && expWorkspaceId ? getExperimentLinkedJobIds(db, id, expWorkspaceId) : [];
  let linkedJobIds: string[] = [];
  let linkedJobs: ResearchExperimentRecord['linkedJobs'];

  if (includeDetails && expWorkspaceId && candidateJobIds.length > 0) {
    const matchedJobs = candidateJobIds
      .map((jid) => getJobById(db, jid))
      .filter((job): job is AssessmentJobRecord => Boolean(job) && job!.workspaceId === expWorkspaceId);
    linkedJobIds = matchedJobs.map((job) => job.id);
    linkedJobs = matchedJobs.map((job) => ({
      id: job.id,
      state: job.state,
      mode: job.mode,
      isDemoExecution: job.isDemoExecution,
      executionMode: job.executionMode ?? null,
      summary: job.summary,
      createdAt: job.createdAt,
    }));
  } else if (includeDetails) {
    linkedJobs = [];
  }

  let datasetMetadata: Record<string, unknown> | null = null;
  if (row.dataset_metadata_json) {
    try {
      const parsed = JSON.parse(String(row.dataset_metadata_json));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        datasetMetadata = parsed as Record<string, unknown>;
      }
    } catch {
      datasetMetadata = null;
    }
  }

  return {
    id,
    workspaceId: expWorkspaceId ?? '',
    title: String(row.title),
    hypothesis: String(row.hypothesis),
    targetCategory: String(row.target_category),
    enginesPlanned: parseJsonArray<EngineId>(row.engines_planned_json),
    status: String(row.status) as ResearchExperimentStatus,
    datasetRef: String(row.dataset_ref),
    datasetSha256: row.dataset_sha256 ? String(row.dataset_sha256) : null,
    datasetMetadata,
    provenance: String(row.provenance) as 'demonstration' | 'backend_persisted',
    notes: includeDetails
      ? expWorkspaceId
        ? getExperimentNotes(db, id, expWorkspaceId)
        : []
      : undefined,
    linkedJobIds: includeDetails ? linkedJobIds : undefined,
    linkedJobs,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

export function listResearchExperiments(
  db: DatabaseSync,
  filters: ResearchFilters = {},
): ResearchExperimentRecord[] {
  const clauses: string[] = [];
  const params: Array<string> = [];

  if (Array.isArray(filters.workspaceIds)) {
    const validWs = filters.workspaceIds
      .map((ws) => normalizeRequiredWorkspaceId(ws))
      .filter((ws): ws is string => Boolean(ws));
    if (validWs.length === 0) return [];
    const placeholders = validWs.map(() => '?').join(', ');
    clauses.push(`workspace_id IN (${placeholders})`);
    params.push(...validWs);
  }
  if (filters.status) {
    clauses.push('status = ?');
    params.push(filters.status);
  }
  if (filters.category) {
    clauses.push('target_category = ?');
    params.push(filters.category);
  }
  if (filters.q) {
    const like = `%${filters.q.toLowerCase()}%`;
    clauses.push(
      '(LOWER(id) LIKE ? OR LOWER(title) LIKE ? OR LOWER(hypothesis) LIKE ? OR LOWER(dataset_ref) LIKE ?)',
    );
    params.push(like, like, like, like);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = db
    .prepare(`SELECT * FROM research_experiments ${where} ORDER BY updated_at DESC`)
    .all(...params) as Array<Record<string, unknown>>;

  return rows.map((row) => mapResearchRow(db, row, false));
}

export function getResearchExperimentById(
  db: DatabaseSync,
  id: string,
): ResearchExperimentRecord | null {
  const row = db.prepare('SELECT * FROM research_experiments WHERE id = ?').get(id) as
    | Record<string, unknown>
    | undefined;
  return row ? mapResearchRow(db, row, true) : null;
}

// ---------- CI/CD & DevSecOps ----------

function mapCicdPolicyRow(row: Record<string, unknown>): CicdPolicyRecord {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    name: String(row.name),
    triggerType: String(row.trigger_type) as CicdTriggerType,
    failSeverityThreshold: String(row.fail_severity_threshold) as RiskSeverity,
    requiredEngines: parseJsonArray<EngineId>(row.required_engines_json),
    exportFormat: String(row.export_format) as CicdExportFormat,
    enabled: Boolean(row.enabled),
    notes: String(row.notes),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

export function listCicdPolicies(
  db: DatabaseSync,
  options?: { workspaceIds?: string[] | null },
): CicdPolicyRecord[] {
  let sql = 'SELECT * FROM cicd_policies';
  const params: string[] = [];
  if (Array.isArray(options?.workspaceIds)) {
    if (options.workspaceIds.length === 0) return [];
    const placeholders = options.workspaceIds.map(() => '?').join(', ');
    sql += ` WHERE workspace_id IN (${placeholders})`;
    params.push(...options.workspaceIds);
  }
  sql += ' ORDER BY updated_at DESC';
  const rows = db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
  return rows.map(mapCicdPolicyRow);
}

export function getCicdPolicyById(
  db: DatabaseSync,
  id: string,
  options?: { workspaceIds?: string[] | null },
): CicdPolicyRecord | null {
  const clauses = ['id = ?'];
  const params: string[] = [id];
  if (Array.isArray(options?.workspaceIds)) {
    const validWs = options.workspaceIds
      .map((ws) => normalizeRequiredWorkspaceId(ws))
      .filter((ws): ws is string => Boolean(ws));
    if (validWs.length === 0) return null;
    const placeholders = validWs.map(() => '?').join(', ');
    clauses.push(`workspace_id IN (${placeholders})`);
    params.push(...validWs);
  }
  const row = db
    .prepare(`SELECT * FROM cicd_policies WHERE ${clauses.join(' AND ')}`)
    .get(...params) as Record<string, unknown> | undefined;
  return row ? mapCicdPolicyRow(row) : null;
}

export function listCicdWebhookEvents(
  db: DatabaseSync,
  policyId?: string,
  options?: { workspaceIds?: string[] | null },
): CicdWebhookEventRecord[] {
  const clauses: string[] = [];
  const params: string[] = [];
  if (policyId) {
    clauses.push('e.policy_id = ?');
    params.push(policyId);
  }
  if (Array.isArray(options?.workspaceIds)) {
    const validWs = options.workspaceIds
      .map((ws) => normalizeRequiredWorkspaceId(ws))
      .filter((ws): ws is string => Boolean(ws));
    if (validWs.length === 0) return [];
    const placeholders = validWs.map(() => '?').join(', ');
    clauses.push(`CASE WHEN e.workspace_id IS NOT NULL THEN e.workspace_id ELSE p.workspace_id END IN (${placeholders})`);
    params.push(...validWs);
  }
  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const sql = `SELECT e.*, p.name AS policy_name
     FROM cicd_webhook_events e
     LEFT JOIN cicd_policies p ON p.id = e.policy_id
     ${where}
     ORDER BY e.created_at DESC
     LIMIT 100`;

  const rows = db.prepare(sql).all(...params) as Array<Record<string, unknown>>;

  return rows.map((row) => ({
    id: String(row.id),
    policyId: row.policy_id ? String(row.policy_id) : null,
    policyName: row.policy_name ? String(row.policy_name) : null,
    eventType: String(row.event_type),
    idempotencyKey: String(row.idempotency_key),
    payloadSha256: String(row.payload_sha256),
    decision: String(row.decision) as CicdDecision,
    createdAt: String(row.created_at),
  }));
}

export function computeCicdPayloadSha256(payload: unknown): string {
  return createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

export function evaluatePolicyAgainstDatabase(
  db: DatabaseSync,
  policy: CicdPolicyRecord,
): CicdGateEvaluationResult {
  if (!policy.workspaceId || !policy.workspaceId.trim()) {
    throw new WorkspaceInvariantError(
      403,
      'WORKSPACE_FORBIDDEN',
      'CI/CD policy must belong to a valid workspace before evaluation.',
    );
  }
  const findings = listFindings(db, { workspaceIds: [policy.workspaceId] });
  const jobIdRows = db
    .prepare(
      'SELECT id FROM assessment_jobs WHERE workspace_id = ? ORDER BY created_at DESC LIMIT 50',
    )
    .all(policy.workspaceId) as Array<{ id: string }>;
  const jobs = jobIdRows
    .map((row) => getJobById(db, row.id))
    .filter((job): job is AssessmentJobRecord => Boolean(job));

  return evaluateCicdGate(policy, findings, jobs);
}

export function isSqliteUniqueConstraintError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const msg = error.message.toLowerCase();
  const code = (error as { code?: string }).code;
  return (
    code === 'SQLITE_CONSTRAINT_UNIQUE' ||
    code === 'SQLITE_CONSTRAINT' ||
    msg.includes('unique constraint failed')
  );
}

export type AtomicCicdEventResult =
  | { status: 'created'; event: CicdWebhookEventRecord }
  | {
      status: 'duplicate';
      sameWorkspace: boolean;
      existingEventId: string | null;
    };

function resolveDuplicateCicdOutcome(
  db: DatabaseSync,
  params: {
    idempotencyKey: string;
    policyWorkspaceId: string;
    actor: string;
    duplicateAuditAction?: string;
    concurrent: boolean;
  },
): AtomicCicdEventResult {
  const existing = db
    .prepare(
      `SELECT id, workspace_id
       FROM cicd_webhook_events
       WHERE workspace_id = ? AND idempotency_key = ?`,
    )
    .get(params.policyWorkspaceId, params.idempotencyKey) as
    | { id: string; workspace_id: string | null }
    | undefined;

  const existingWorkspaceId = existing ? normalizeRequiredWorkspaceId(existing.workspace_id) : null;
  const sameWorkspace = Boolean(existing && existingWorkspaceId && existingWorkspaceId === params.policyWorkspaceId);

  if (params.duplicateAuditAction) {
    const prefix = params.concurrent ? 'Rejected concurrent duplicate event' : 'Rejected duplicate event';
    appendServerAuditLog(db, {
      workspaceId: params.policyWorkspaceId,
      actor: params.actor,
      action: params.duplicateAuditAction,
      resourceType: 'cicd_webhook_event',
      resourceId: sameWorkspace && existing ? existing.id : 'idempotency_conflict',
      details:
        sameWorkspace && existing
          ? `${prefix} with existing idempotency key (existing event ${existing.id}).`
          : `${prefix}: request could not be recorded with the supplied idempotency key.`,
    });
  }

  // Never disclose another workspace's event ID through return value, response, or audit log.
  return {
    status: 'duplicate',
    sameWorkspace,
    existingEventId: sameWorkspace && existing ? existing.id : null,
  };
}

/**
 * Atomically checks idempotency and inserts a CI/CD event inside BEGIN IMMEDIATE.
 * Catches unique-constraint races so concurrent duplicates always return status='duplicate'.
 * Enforces workspace-scoped uniqueness UNIQUE(workspace_id, idempotency_key) and never
 * discloses cross-workspace event identifiers.
 */
export function recordCicdEventAtomic(
  db: DatabaseSync,
  input: {
    policy: CicdPolicyRecord;
    eventType: string;
    idempotencyKey: string;
    payloadSha256: string;
    decision: CicdDecision;
    details: string;
    actor: string;
    source?: 'local_evaluation' | 'local_event' | 'external_webhook';
    requireEnabledPolicy?: boolean;
    auditAction?: string;
    duplicateAuditAction?: string;
  },
): AtomicCicdEventResult {
  const actorLabel = normalizeRequiredIdentity(input.actor);
  if (!actorLabel) {
    throw new WorkspaceInvariantError(400, 'ACTOR_REQUIRED', 'Explicit non-empty actor is required.');
  }

  const policyWorkspaceId = normalizeRequiredWorkspaceId(input.policy.workspaceId);
  if (!policyWorkspaceId) {
    throw new WorkspaceInvariantError(
      403,
      'WORKSPACE_FORBIDDEN',
      'CI/CD policy must belong to a valid workspace before recording events.',
    );
  }

  const enforceEnabled =
    Boolean(input.requireEnabledPolicy) || input.source === 'external_webhook';
  if (enforceEnabled && !input.policy.enabled) {
    appendServerAuditLog(db, {
      workspaceId: policyWorkspaceId,
      actor: actorLabel,
      action:
        input.source === 'external_webhook'
          ? 'cicd_external_webhook_rejected'
          : 'cicd_event_rejected',
      resourceType: 'cicd_policy',
      resourceId: input.policy.id,
      details: `Rejected event targeting disabled policy "${input.policy.name}".`,
    });
    throw new WorkspaceInvariantError(
      409,
      'POLICY_DISABLED',
      `CI/CD policy "${input.policy.name}" is disabled and cannot accept this event.`,
    );
  }

  const id = `EVT-${randomUUID().slice(0, 8).toUpperCase()}`;
  const now = new Date().toISOString();

  db.exec('BEGIN IMMEDIATE');
  try {
    const dup = db
      .prepare('SELECT id FROM cicd_webhook_events WHERE workspace_id = ? AND idempotency_key = ?')
      .get(policyWorkspaceId, input.idempotencyKey) as { id: string } | undefined;
    if (dup) {
      const outcome = resolveDuplicateCicdOutcome(db, {
        idempotencyKey: input.idempotencyKey,
        policyWorkspaceId,
        actor: actorLabel,
        duplicateAuditAction: input.duplicateAuditAction,
        concurrent: false,
      });
      db.exec('COMMIT');
      return outcome;
    }

    db.prepare(
      `INSERT INTO cicd_webhook_events (
         id, workspace_id, policy_id, event_type, idempotency_key, payload_sha256, decision, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      policyWorkspaceId,
      input.policy.id,
      input.eventType,
      input.idempotencyKey,
      input.payloadSha256,
      input.decision,
      now,
    );

    appendServerAuditLog(db, {
      workspaceId: policyWorkspaceId,
      actor: actorLabel,
      action: input.auditAction ?? 'cicd_local_event_recorded',
      resourceType: 'cicd_webhook_event',
      resourceId: id,
      details: input.details,
    });

    db.exec('COMMIT');
    return {
      status: 'created',
      event: {
        id,
        policyId: input.policy.id,
        policyName: input.policy.name,
        eventType: input.eventType,
        idempotencyKey: input.idempotencyKey,
        payloadSha256: input.payloadSha256,
        decision: input.decision,
        createdAt: now,
      },
    };
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Ignore rollback error if transaction already closed.
    }
    if (isSqliteUniqueConstraintError(error)) {
      return resolveDuplicateCicdOutcome(db, {
        idempotencyKey: input.idempotencyKey,
        policyWorkspaceId,
        actor: actorLabel,
        duplicateAuditAction: input.duplicateAuditAction,
        concurrent: true,
      });
    }
    throw error;
  }
}

export function recordLocalCicdEvent(
  db: DatabaseSync,
  input: {
    policy: CicdPolicyRecord;
    eventType: string;
    idempotencyKey: string;
    payloadSha256: string;
    decision: CicdDecision;
    details: string;
    actor?: string;
    auditAction?: string;
    duplicateAuditAction?: string;
  },
): CicdWebhookEventRecord {
  const actorLabel =
    input.actor === undefined ? 'unauthenticated-local-preview' : normalizeRequiredIdentity(input.actor);
  if (!actorLabel) {
    throw new WorkspaceInvariantError(400, 'ACTOR_REQUIRED', 'Explicit non-empty actor is required.');
  }
  const result = recordCicdEventAtomic(db, {
    ...input,
    actor: actorLabel,
    source: 'local_event',
    duplicateAuditAction: input.duplicateAuditAction ?? 'cicd_local_event_replayed',
  });
  if (result.status === 'duplicate') {
    throw new Error(
      result.sameWorkspace && result.existingEventId
        ? `DUPLICATE_EVENT:${result.existingEventId}`
        : 'DUPLICATE_EVENT:',
    );
  }
  return result.event;
}

// ---------- Governance & Compliance ----------

export interface GovernanceFilters {
  q?: string;
  framework?: string;
  domain?: string;
  status?: string;
  workspaceIds?: string[] | null;
}

function buildGovernanceEvidenceScopeClause(
  workspaceIds?: string[] | null,
): { sql: string; params: string[]; emptyResult: boolean } {
  if (!Array.isArray(workspaceIds)) {
    return { sql: '', params: [], emptyResult: false };
  }
  if (workspaceIds.length === 0) {
    return { sql: 'AND 1 = 0', params: [], emptyResult: true };
  }
  const placeholders = workspaceIds.map(() => '?').join(', ');
  // For finding-linked evidence, ALWAYS verify against the finding's actual workspace.
  // For findingless evidence, require explicit matching l.workspace_id (NULL = global/admin-only).
  return {
    sql: `AND (
      (l.finding_id IS NOT NULL AND ${VERIFIED_FINDING_WORKSPACE_SQL} IN (${placeholders}))
      OR
      (l.finding_id IS NULL AND l.workspace_id IN (${placeholders}))
    )`,
    params: [...workspaceIds, ...workspaceIds],
    emptyResult: false,
  };
}

function getEvidenceLinksForControl(
  db: DatabaseSync,
  controlId: string,
  workspaceIds?: string[] | null,
): GovernanceEvidenceLinkRecord[] {
  const scope = buildGovernanceEvidenceScopeClause(workspaceIds);
  if (scope.emptyResult) {
    return [];
  }
  const rows = db
    .prepare(
      `SELECT l.*,
              CASE
                WHEN l.finding_id IS NOT NULL THEN ${VERIFIED_FINDING_WORKSPACE_SQL}
                ELSE l.workspace_id
              END AS resolved_workspace_id,
              f.title AS finding_title,
              f.severity AS finding_severity,
              f.status AS finding_status
       FROM governance_evidence_links l
       LEFT JOIN findings f ON f.id = l.finding_id
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE l.control_id = ? ${scope.sql}
       ORDER BY l.created_at DESC`,
    )
    .all(controlId, ...scope.params) as Array<Record<string, unknown>>;

  return rows.map((row) => ({
    id: String(row.id),
    controlId: String(row.control_id),
    workspaceId: row.resolved_workspace_id ? String(row.resolved_workspace_id) : null,
    findingId: row.finding_id ? String(row.finding_id) : null,
    findingTitle: row.finding_title ? String(row.finding_title) : null,
    findingSeverity: row.finding_severity ? (String(row.finding_severity) as RiskSeverity) : null,
    findingStatus: row.finding_status ? (String(row.finding_status) as FindingStatus) : null,
    evidenceNote: String(row.evidence_note),
    provenance: String(row.provenance) as 'demonstration' | 'backend_persisted',
    createdAt: String(row.created_at),
  }));
}

function countEvidenceLinksForControl(
  db: DatabaseSync,
  controlId: string,
  workspaceIds?: string[] | null,
): number {
  const scope = buildGovernanceEvidenceScopeClause(workspaceIds);
  if (scope.emptyResult) {
    return 0;
  }
  const row = db
    .prepare(
      `SELECT COUNT(*) AS count
       FROM governance_evidence_links l
       LEFT JOIN findings f ON f.id = l.finding_id
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE l.control_id = ? ${scope.sql}`,
    )
    .get(controlId, ...scope.params) as { count: number };
  return row.count;
}

function mapGovernanceControlRow(
  db: DatabaseSync,
  row: Record<string, unknown>,
  includeEvidence = false,
  workspaceIds?: string[] | null,
): GovernanceControlRecord {
  const id = String(row.id);
  const evidenceLinks = includeEvidence
    ? getEvidenceLinksForControl(db, id, workspaceIds)
    : undefined;
  const evidenceCount = includeEvidence
    ? evidenceLinks!.length
    : countEvidenceLinksForControl(db, id, workspaceIds);

  return {
    id,
    framework: String(row.framework),
    controlCode: String(row.control_code),
    title: String(row.title),
    domain: String(row.domain),
    status: String(row.status) as GovernanceStatus,
    evidenceCount,
    evidenceLinks,
    createdAt: String(row.created_at),
  };
}

export function listGovernanceControls(
  db: DatabaseSync,
  filters: GovernanceFilters = {},
): GovernanceControlRecord[] {
  const clauses: string[] = [];
  const params: Array<string> = [];

  if (filters.framework) {
    clauses.push('framework = ?');
    params.push(filters.framework);
  }
  if (filters.domain) {
    clauses.push('domain = ?');
    params.push(filters.domain);
  }
  if (filters.status) {
    clauses.push('status = ?');
    params.push(filters.status);
  }
  if (filters.q) {
    const like = `%${filters.q.toLowerCase()}%`;
    clauses.push(
      '(LOWER(id) LIKE ? OR LOWER(framework) LIKE ? OR LOWER(control_code) LIKE ? OR LOWER(title) LIKE ? OR LOWER(domain) LIKE ?)',
    );
    params.push(like, like, like, like, like);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = db
    .prepare(`SELECT * FROM governance_controls ${where} ORDER BY framework ASC, control_code ASC`)
    .all(...params) as Array<Record<string, unknown>>;

  return rows.map((row) => mapGovernanceControlRow(db, row, false, filters.workspaceIds));
}

export function getGovernanceControlById(
  db: DatabaseSync,
  id: string,
  options?: { workspaceIds?: string[] | null },
): GovernanceControlRecord | null {
  const row = db.prepare('SELECT * FROM governance_controls WHERE id = ?').get(id) as
    | Record<string, unknown>
    | undefined;
  return row ? mapGovernanceControlRow(db, row, true, options?.workspaceIds) : null;
}

// ---------- Cross-Module Operations Summary ----------

export function getPhase2COperationsSummary(
  db: DatabaseSync,
  options?: { workspaceIds?: string[] | null },
): Phase2COperationsSummary {
  const wsIds = options?.workspaceIds;
  const sentinelCases = listSentinelCases(db, { workspaceIds: wsIds });
  const researchExperiments = listResearchExperiments(db, { workspaceIds: wsIds });
  const cicdPolicies = listCicdPolicies(db, { workspaceIds: wsIds });

  let cicdEventsCount = 0;
  if (Array.isArray(wsIds)) {
    if (wsIds.length > 0) {
      const placeholders = wsIds.map(() => '?').join(', ');
      const row = db
        .prepare(
          `SELECT COUNT(*) AS count
           FROM cicd_webhook_events e
           LEFT JOIN cicd_policies p ON p.id = e.policy_id
           WHERE CASE WHEN e.workspace_id IS NOT NULL THEN e.workspace_id ELSE p.workspace_id END IN (${placeholders})`,
        )
        .get(...wsIds) as { count: number };
      cicdEventsCount = row.count;
    }
  } else {
    const row = db
      .prepare('SELECT COUNT(*) AS count FROM cicd_webhook_events')
      .get() as { count: number };
    cicdEventsCount = row.count;
  }

  const governanceControls = listGovernanceControls(db, { workspaceIds: wsIds });

  return summarizeOperationsCounts({
    sentinelCases,
    researchExperiments,
    cicdPolicies,
    cicdEventsCount,
    governanceControls,
  });
}
