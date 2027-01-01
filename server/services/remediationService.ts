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
import {
  appendServerAuditLog,
  normalizeRequiredIdentity,
  normalizeRequiredWorkspaceId,
} from './jobManager';

/**
 * Authoritative finding workspace SQL expression: requires BOTH the parent
 * assessment_job and target to exist, carry non-empty workspace IDs, and agree
 * on the exact same workspace. Returns NULL for orphaned or inconsistent rows
 * so every caller fails closed.
 */
export const VERIFIED_FINDING_WORKSPACE_SQL = `CASE
  WHEN j.id IS NOT NULL
   AND t.id IS NOT NULL
   AND j.workspace_id IS NOT NULL
   AND TRIM(j.workspace_id) <> ''
   AND t.workspace_id IS NOT NULL
   AND TRIM(t.workspace_id) <> ''
   AND j.workspace_id = t.workspace_id
  THEN j.workspace_id
  ELSE NULL
END`;

export const UNAVAILABLE_RETEST_JOB_ID = 'unavailable';
export const UNAVAILABLE_RETEST_JOB_SUMMARY = 'Referenced retest job is unavailable.';

export interface ParsedAuditJobIdReference {
  rawToken: string;
  jobId: string | null;
  malformed: boolean;
}

export interface ParsedAuditJobIdResult {
  references: ParsedAuditJobIdReference[];
  hasReferenceMarker: boolean;
  hasMalformedReference: boolean;
}

/**
 * Matches case-insensitive job ID key-value references across common legacy/corrupted
 * delimiters and whitespace variants:
 * - jobId=j-1, JOBID=j-1, jobid=j-1, job_id=j-1, job-id=j-1, job id: j-1
 * - spaces/tabs/newlines around separators (=, :, ==, :=, full-width equivalents)
 * - quoted values ("j-1", 'j-1', {"jobId":"j-1"}) and empty/trailing references (jobId=;)
 */
const AUDIT_JOB_ID_REF_REGEX =
  /job[\s_-]*id["']?\s*[:=\uff1a\uff1d]+\s*("[^"]*"|'[^']*'|[^\s;,]*)/gi;

function countChar(input: string, ch: string): number {
  let count = 0;
  for (let i = 0; i < input.length; i += 1) {
    if (input[i] === ch) count += 1;
  }
  return count;
}

function unwrapAuditJobIdToken(rawToken: string): { jobId: string | null; malformed: boolean } {
  if (!rawToken) {
    return { jobId: null, malformed: true };
  }

  let token = rawToken;
  if (token.startsWith('"') || token.startsWith("'")) {
    const quote = token[0];
    if (token.length < 2 || token[token.length - 1] !== quote) {
      return { jobId: null, malformed: true };
    }
    token = token.slice(1, -1);
  } else {
    // Strip trailing sentence punctuation unconditionally, and strip outer unmatched
    // closing/opening wrapper brackets while preserving balanced brackets inside IDs (e.g. job-a(1)).
    token = token.replace(/[.,;:!?]+$/g, '');
    let stripped = true;
    while (stripped && token.length > 0) {
      stripped = false;
      const last = token[token.length - 1];
      if (last === ')' && countChar(token, ')') > countChar(token, '(')) {
        token = token.slice(0, -1);
        stripped = true;
      } else if (last === ']' && countChar(token, ']') > countChar(token, '[')) {
        token = token.slice(0, -1);
        stripped = true;
      } else if (last === '}' && countChar(token, '}') > countChar(token, '{')) {
        token = token.slice(0, -1);
        stripped = true;
      } else if (token.startsWith('(') && token.endsWith(')') && countChar(token, '(') === 1 && countChar(token, ')') === 1) {
        token = token.slice(1, -1);
        stripped = true;
      } else if (token.startsWith('[') && token.endsWith(']') && countChar(token, '[') === 1 && countChar(token, ']') === 1) {
        token = token.slice(1, -1);
        stripped = true;
      } else if (token.startsWith('{') && token.endsWith('}') && countChar(token, '{') === 1 && countChar(token, '}') === 1) {
        token = token.slice(1, -1);
        stripped = true;
      } else if (token.startsWith('(') && countChar(token, '(') > countChar(token, ')')) {
        token = token.slice(1);
        stripped = true;
      } else if (token.startsWith('[') && countChar(token, '[') > countChar(token, ']')) {
        token = token.slice(1);
        stripped = true;
      } else if (token.startsWith('{') && countChar(token, '{') > countChar(token, '}')) {
        token = token.slice(1);
        stripped = true;
      }
      if (stripped) {
        token = token.replace(/[.,;:!?]+$/g, '');
      }
    }
    if (token.includes('"') || token.includes("'")) {
      return { jobId: null, malformed: true };
    }
  }

  if (!token || /\s/.test(token) || /[\x00-\x1f\x7f]/.test(token)) {
    return { jobId: null, malformed: true };
  }
  return { jobId: token, malformed: false };
}

export function parseAuditJobIdReferences(rawDetails: string): ParsedAuditJobIdResult {
  const references: ParsedAuditJobIdReference[] = [];
  let hasMalformedReference = false;

  AUDIT_JOB_ID_REF_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = AUDIT_JOB_ID_REF_REGEX.exec(rawDetails)) !== null) {
    const rawToken = match[1] ?? '';
    const unwrapped = unwrapAuditJobIdToken(rawToken);
    if (unwrapped.malformed) {
      hasMalformedReference = true;
    }
    references.push({
      rawToken,
      jobId: unwrapped.jobId,
      malformed: unwrapped.malformed,
    });
  }

  return {
    references,
    hasReferenceMarker: references.length > 0,
    hasMalformedReference,
  };
}

type AuditJobEvaluation =
  | { status: 'none' }
  | { status: 'authorized'; jobIds: string[] }
  | { status: 'unavailable' };

/**
 * Shared authorization evaluator for both getRemediationRetestHistory() and
 * redactAuditDetails() so history extraction and audit-detail redaction interpret
 * every jobId reference identically and fail closed on any malformed, mixed,
 * foreign, or nonexistent reference.
 */
function evaluateAuditJobReferences(
  action: string,
  rawDetails: string,
  authorizedWorkspaceId: string,
  checkJobWsStmt: { get: (jobId: string) => unknown },
): AuditJobEvaluation {
  const parsed = parseAuditJobIdReferences(rawDetails);
  const requiresRef = action === 'remediation_retest_requested';

  if (!parsed.hasReferenceMarker) {
    return requiresRef ? { status: 'unavailable' } : { status: 'none' };
  }
  if (parsed.hasMalformedReference) {
    return { status: 'unavailable' };
  }

  const authorizedJobIds: string[] = [];
  for (const ref of parsed.references) {
    if (!ref.jobId) {
      return { status: 'unavailable' };
    }
    const jobRow = checkJobWsStmt.get(ref.jobId) as
      | { workspace_id: string | null }
      | undefined;
    const jobWs = jobRow ? normalizeRequiredWorkspaceId(jobRow.workspace_id) : null;
    if (!jobRow || !jobWs || jobWs !== authorizedWorkspaceId) {
      return { status: 'unavailable' };
    }
    authorizedJobIds.push(ref.jobId);
  }

  return authorizedJobIds.length > 0
    ? { status: 'authorized', jobIds: authorizedJobIds }
    : { status: 'unavailable' };
}

export function appendFindingInvestigationNote(
  db: DatabaseSync,
  input: { findingId: string; author: string; note: string; workspaceId?: string | null },
): FindingInvestigationNote {
  const author = normalizeRequiredIdentity(input.author);
  if (!author) {
    throw new Error('ACTOR_REQUIRED:Explicit non-empty author is required.');
  }
  const providedWorkspaceId = normalizeRequiredWorkspaceId(input.workspaceId);
  if (!providedWorkspaceId) {
    throw new Error('WORKSPACE_FORBIDDEN:Explicit non-empty workspaceId is required.');
  }

  const findingRow = db
    .prepare(
      `SELECT f.id,
              j.id AS job_id,
              j.workspace_id AS job_workspace_id,
              t.id AS target_id,
              t.workspace_id AS target_workspace_id
       FROM findings f
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE f.id = ?`,
    )
    .get(input.findingId) as
    | {
        id: string;
        job_id: string | null;
        job_workspace_id: string | null;
        target_id: string | null;
        target_workspace_id: string | null;
      }
    | undefined;
  if (!findingRow) {
    throw new Error(`FINDING_NOT_FOUND:${input.findingId}`);
  }

  const jobWorkspaceId = findingRow.job_id
    ? normalizeRequiredWorkspaceId(findingRow.job_workspace_id)
    : null;
  const targetWorkspaceId = findingRow.target_id
    ? normalizeRequiredWorkspaceId(findingRow.target_workspace_id)
    : null;
  if (!jobWorkspaceId || !targetWorkspaceId || jobWorkspaceId !== targetWorkspaceId) {
    throw new Error(
      'WORKSPACE_FORBIDDEN:Finding parent job and target workspace ownership could not be verified consistently.',
    );
  }

  const persistedWorkspaceId = jobWorkspaceId;
  if (persistedWorkspaceId !== providedWorkspaceId) {
    throw new Error(
      'WORKSPACE_FORBIDDEN:Finding note workspaceId does not match the persisted finding workspace.',
    );
  }

  const id = `FN-${randomUUID().slice(0, 8).toUpperCase()}`;
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO finding_notes (id, finding_id, author, note, created_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(id, findingRow.id, author, input.note, now);

  // Authoritative workspace attribution always comes from the persisted finding.
  appendServerAuditLog(db, {
    workspaceId: persistedWorkspaceId,
    actor: author,
    action: 'finding_investigation_note',
    resourceType: 'finding',
    resourceId: findingRow.id,
    details: input.note,
  });

  return {
    id,
    findingId: findingRow.id,
    author,
    note: input.note,
    createdAt: now,
  };
}

export function getFindingInvestigationNotes(
  db: DatabaseSync,
  findingId: string,
  workspaceId?: string | null,
): FindingInvestigationNote[] {
  // Fail closed: require an explicit non-empty workspace ID AND verify it matches
  // the persisted finding's consistent job/target workspace before returning any notes or audit logs.
  const normalizedWs = normalizeRequiredWorkspaceId(workspaceId);
  if (!normalizedWs) {
    return [];
  }

  const findingWsRow = db
    .prepare(
      `SELECT ${VERIFIED_FINDING_WORKSPACE_SQL} AS workspace_id
       FROM findings f
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE f.id = ?`,
    )
    .get(findingId) as { workspace_id: string | null } | undefined;
  const persistedWs = findingWsRow ? normalizeRequiredWorkspaceId(findingWsRow.workspace_id) : null;
  if (!persistedWs || persistedWs !== normalizedWs) {
    return [];
  }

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

  // Preserve read compatibility for any legacy audit-only entries strictly scoped to verified workspace.
  const seenIds = new Set(results.map((r) => r.id));
  const auditRows = db
    .prepare(
      `SELECT id, resource_id, actor, details, created_at
       FROM audit_logs
       WHERE resource_type = 'finding'
         AND resource_id = ?
         AND action = 'finding_investigation_note'
         AND workspace_id = ?
       ORDER BY created_at DESC`,
    )
    .all(findingId, persistedWs) as Array<Record<string, unknown>>;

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
         ${VERIFIED_FINDING_WORKSPACE_SQL} AS workspace_id,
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

export interface PaginatedResult<T> {
  items: T[];
  totalCount: number;
  limit: number;
  offset: number;
  hasMore: boolean;
  truncated: boolean;
}

const DEFAULT_LIST_LIMIT = 200;
const MAX_LIST_LIMIT = 500;

function normalizePagination(limit?: number, offset?: number): { limit: number; offset: number } {
  const safeLimit =
    typeof limit === 'number' && Number.isFinite(limit)
      ? Math.max(1, Math.min(MAX_LIST_LIMIT, Math.floor(limit)))
      : DEFAULT_LIST_LIMIT;
  const safeOffset =
    typeof offset === 'number' && Number.isFinite(offset)
      ? Math.max(0, Math.floor(offset))
      : 0;
  return { limit: safeLimit, offset: safeOffset };
}

export interface ListFindingsFilters {
  q?: string;
  severity?: string;
  status?: string;
  category?: string;
  engineId?: string;
  jobId?: string;
  workspaceIds?: string[] | null;
  limit?: number;
  offset?: number;
}

export function listFindingsPage(
  db: DatabaseSync,
  filters?: ListFindingsFilters,
): PaginatedResult<NormalizedFinding> {
  const { limit, offset } = normalizePagination(filters?.limit, filters?.offset);
  const clauses: string[] = [];
  const params: Array<string> = [];

  if (Array.isArray(filters?.workspaceIds)) {
    if (filters.workspaceIds.length === 0) {
      return { items: [], totalCount: 0, limit, offset, hasMore: false, truncated: false };
    }
    const placeholders = filters.workspaceIds.map(() => '?').join(', ');
    clauses.push(`${VERIFIED_FINDING_WORKSPACE_SQL} IN (${placeholders})`);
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
  const countRow = db
    .prepare(
      `SELECT COUNT(*) AS count
       FROM findings f
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       ${whereSql}`,
    )
    .get(...params) as { count: number } | undefined;
  const totalCount = Number(countRow?.count ?? 0);

  const rows = db
    .prepare(
      `${FINDING_BASE_SELECT} ${whereSql} ORDER BY f.updated_at DESC, f.created_at DESC LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as Array<Record<string, unknown>>;
  const items = rows.map((row) => mapEnrichedFindingRow(db, row));
  const hasMore = offset + items.length < totalCount;
  const truncated = hasMore || offset > 0;

  return { items, totalCount, limit, offset, hasMore, truncated };
}

export function listFindings(
  db: DatabaseSync,
  filters?: ListFindingsFilters,
): NormalizedFinding[] {
  return listFindingsPage(db, filters).items;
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
  // Fail closed whenever workspace context is missing, null, empty, or whitespace-only.
  const normalizedFindingWs = normalizeRequiredWorkspaceId(finding.workspaceId);
  if (!normalizedFindingWs) {
    return [];
  }

  // Scope the remediation lookup itself to the finding's workspace so a mismatched
  // workspace caller never discovers another workspace's retest_job_id foreign key.
  const remRow = db
    .prepare(
      `SELECT r.retest_job_id, r.updated_at, ${VERIFIED_FINDING_WORKSPACE_SQL} AS finding_workspace_id
       FROM remediation_items r
       JOIN findings f ON f.id = r.finding_id
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE r.id = ?`,
    )
    .get(remediationId) as
    | { retest_job_id: string | null; updated_at: string; finding_workspace_id: string | null }
    | undefined;
  const persistedRemWs = remRow ? normalizeRequiredWorkspaceId(remRow.finding_workspace_id) : null;
  if (!remRow || !persistedRemWs || persistedRemWs !== normalizedFindingWs) {
    return [];
  }

  const auditRows = db
    .prepare(
      `SELECT id, details, created_at
       FROM audit_logs
       WHERE resource_type = 'remediation_item'
         AND resource_id = ?
         AND action = 'remediation_retest_requested'
         AND workspace_id = ?
       ORDER BY created_at DESC`,
    )
    .all(remediationId, normalizedFindingWs) as Array<{ id: string; details: string; created_at: string }>;

  // Deduplicate authorized same-workspace jobs by verified jobId; never deduplicate
  // foreign/nonexistent references by raw jobId so response shape cannot act as an oracle.
  const seenAuthorizedJobIds = new Set<string>();
  const seenUnavailableAuditIds = new Set<string>();
  const links: RemediationRetestLink[] = [];

  const candidateEntries: Array<{ auditId: string; jobId: string | null; createdAt: string }> = [];

  // Prefer the relational remediation_items.retest_job_id foreign key when present.
  if (remRow.retest_job_id) {
    candidateEntries.push({
      auditId: `fk:${remediationId}`,
      jobId: remRow.retest_job_id,
      createdAt: remRow.updated_at,
    });
  }

  const checkJobWsStmt = db.prepare('SELECT workspace_id FROM assessment_jobs WHERE id = ?');
  for (const audit of auditRows) {
    const evaluation = evaluateAuditJobReferences(
      'remediation_retest_requested',
      audit.details,
      normalizedFindingWs,
      checkJobWsStmt,
    );
    if (evaluation.status === 'authorized') {
      for (const jobId of evaluation.jobIds) {
        candidateEntries.push({ auditId: audit.id, jobId, createdAt: audit.created_at });
      }
    } else {
      // Fail closed identically for malformed, empty, mixed, foreign, or nonexistent references.
      candidateEntries.push({ auditId: audit.id, jobId: null, createdAt: audit.created_at });
    }
  }

  for (const entry of candidateEntries) {
    const { jobId } = entry;
    const jobRow = jobId
      ? (db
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
          | undefined)
      : undefined;

    const jobWorkspaceId = jobRow ? normalizeRequiredWorkspaceId(jobRow.workspace_id) : null;
    if (!jobRow || !jobWorkspaceId || jobWorkspaceId !== normalizedFindingWs) {
      if (seenUnavailableAuditIds.has(entry.auditId)) continue;
      seenUnavailableAuditIds.add(entry.auditId);
      // Return identical placeholder fields for foreign-workspace and nonexistent jobs
      // so callers cannot distinguish whether a foreign job record exists.
      links.push({
        auditId: entry.auditId,
        remediationId,
        jobId: UNAVAILABLE_RETEST_JOB_ID,
        jobState: 'unknown',
        executionMode: null,
        engineOutcome: null,
        verifiedLivePass: false,
        summary: UNAVAILABLE_RETEST_JOB_SUMMARY,
        requestedAt: entry.createdAt,
      });
      continue;
    }

    if (seenAuthorizedJobIds.has(jobRow.id)) continue;
    seenAuthorizedJobIds.add(jobRow.id);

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
      `SELECT f.engine_id, f.category, f.fingerprint, ${VERIFIED_FINDING_WORKSPACE_SQL} AS workspace_id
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
      `SELECT r.id, f.engine_id, f.category, f.fingerprint, ${VERIFIED_FINDING_WORKSPACE_SQL} AS workspace_id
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
         ${VERIFIED_FINDING_WORKSPACE_SQL} AS workspace_id,
         rj.workspace_id AS retest_job_workspace_id,
         t.name AS target_name,
         t.target_kind AS target_kind
  FROM remediation_items r
  JOIN findings f ON f.id = r.finding_id
  LEFT JOIN assessment_jobs j ON j.id = f.job_id
  LEFT JOIN targets t ON t.id = f.target_id
  LEFT JOIN assessment_jobs rj ON rj.id = r.retest_job_id
`;

function mapRemediationRow(
  db: DatabaseSync,
  row: Record<string, unknown>,
  options?: { includeDetails?: boolean },
): RemediationItemRecord {
  const id = String(row.id);
  const workspaceId = normalizeRequiredWorkspaceId(row.workspace_id) ?? undefined;
  const retestJobWorkspaceId = normalizeRequiredWorkspaceId(row.retest_job_workspace_id);
  const safeRetestJobId =
    row.retest_job_id && workspaceId && retestJobWorkspaceId && retestJobWorkspaceId === workspaceId
      ? String(row.retest_job_id)
      : null;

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
    retestJobId: safeRetestJobId,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    findingTitle: String(row.finding_title),
    findingSeverity: String(row.finding_severity) as RiskSeverity,
    findingStatus: String(row.finding_status) as FindingStatus,
    findingCategory: String(row.finding_category),
    findingEngineId: String(row.finding_engine_id) as EngineId,
    findingProvenance: String(row.finding_provenance) as RemediationItemRecord['findingProvenance'],
    targetId: row.target_id ? String(row.target_id) : undefined,
    workspaceId,
    targetName: row.target_name ? String(row.target_name) : undefined,
    targetKind: row.target_kind ? (String(row.target_kind) as TargetKind) : undefined,
    latestRetest: retestHistory[0] ?? null,
    hasVerifiedLiveRetest: retestHistory.some((entry) => entry.verifiedLivePass),
  };

  if (options?.includeDetails) {
    item.retestHistory = retestHistory;
    // Fail closed when the remediation finding has no verified consistent workspace:
    // never fall back to an unscoped audit_logs query or expose nested foreign details.
    if (!workspaceId) {
      item.finding = undefined;
      item.auditEvents = [];
    } else {
      item.finding =
        getFindingById(db, item.findingId, { includeNotes: true, includeRemediations: false }) ??
        undefined;
      const auditRows = db
        .prepare(
          `SELECT id, actor, action, details, created_at
           FROM audit_logs
           WHERE resource_type = 'remediation_item' AND resource_id = ? AND workspace_id = ?
           ORDER BY created_at DESC`,
        )
        .all(id, workspaceId) as Array<Record<string, unknown>>;
      const checkJobStmt = db.prepare('SELECT workspace_id FROM assessment_jobs WHERE id = ?');
      const redactAuditDetails = (action: string, rawDetails: string): string => {
        const evaluation = evaluateAuditJobReferences(
          action,
          rawDetails,
          workspaceId,
          checkJobStmt,
        );
        if (evaluation.status === 'unavailable') {
          // Identical placeholder for malformed, foreign-existing, and nonexistent jobs.
          return UNAVAILABLE_RETEST_JOB_SUMMARY;
        }
        return rawDetails;
      };
      item.auditEvents = auditRows.map((a) => {
        const action = String(a.action);
        return {
          id: String(a.id),
          timestamp: String(a.created_at),
          actor: String(a.actor),
          action,
          details: redactAuditDetails(action, String(a.details)),
        };
      });
    }
  }

  return item;
}

export interface ListRemediationsFilters {
  status?: string;
  priority?: string;
  findingId?: string;
  owner?: string;
  q?: string;
  workspaceIds?: string[] | null;
  limit?: number;
  offset?: number;
}

export function listRemediationsPage(
  db: DatabaseSync,
  filters?: ListRemediationsFilters,
): PaginatedResult<RemediationItemRecord> {
  const { limit, offset } = normalizePagination(filters?.limit, filters?.offset);
  const clauses: string[] = [];
  const params: string[] = [];

  if (Array.isArray(filters?.workspaceIds)) {
    if (filters.workspaceIds.length === 0) {
      return { items: [], totalCount: 0, limit, offset, hasMore: false, truncated: false };
    }
    const placeholders = filters.workspaceIds.map(() => '?').join(', ');
    clauses.push(`${VERIFIED_FINDING_WORKSPACE_SQL} IN (${placeholders})`);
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
  const countRow = db
    .prepare(
      `SELECT COUNT(*) AS count
       FROM remediation_items r
       JOIN findings f ON f.id = r.finding_id
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       ${whereSql}`,
    )
    .get(...params) as { count: number } | undefined;
  const totalCount = Number(countRow?.count ?? 0);

  const rows = db
    .prepare(
      `${REMEDIATION_BASE_SELECT} ${whereSql} ORDER BY r.updated_at DESC, r.created_at DESC LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as Array<Record<string, unknown>>;
  const items = rows.map((row) => mapRemediationRow(db, row));
  const hasMore = offset + items.length < totalCount;
  const truncated = hasMore || offset > 0;

  return { items, totalCount, limit, offset, hasMore, truncated };
}

export function listRemediations(
  db: DatabaseSync,
  filters?: ListRemediationsFilters,
): RemediationItemRecord[] {
  return listRemediationsPage(db, filters).items;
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
  const actorLabel = normalizeRequiredIdentity(actor);
  if (!actorLabel) {
    throw new Error('ACTOR_REQUIRED:Explicit non-empty actor is required.');
  }

  let providedWorkspaceId: string | null = null;
  if (workspaceId !== null && workspaceId !== undefined) {
    const normalizedWs = normalizeRequiredWorkspaceId(workspaceId);
    if (!normalizedWs) {
      throw new Error('WORKSPACE_FORBIDDEN:provided workspaceId must not be empty.');
    }
    providedWorkspaceId = normalizedWs;
  }

  const remRow = db
    .prepare(
      `SELECT r.id, ${VERIFIED_FINDING_WORKSPACE_SQL} AS finding_workspace_id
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
  const findingWorkspaceId = normalizeRequiredWorkspaceId(remRow.finding_workspace_id);
  const jobWorkspaceId = normalizeRequiredWorkspaceId(jobRow.workspace_id);
  if (!findingWorkspaceId || !jobWorkspaceId || jobWorkspaceId !== findingWorkspaceId) {
    throw new Error(`WORKSPACE_FORBIDDEN:retest job "${jobId}" does not match remediation finding workspace.`);
  }
  if (providedWorkspaceId !== null && providedWorkspaceId !== findingWorkspaceId) {
    throw new Error(`WORKSPACE_FORBIDDEN:provided workspaceId "${providedWorkspaceId}" does not match finding workspace.`);
  }

  const now = new Date().toISOString();
  db.prepare('UPDATE remediation_items SET retest_job_id = ?, updated_at = ? WHERE id = ?').run(
    jobId,
    now,
    remediationId,
  );
  appendServerAuditLog(db, {
    workspaceId: findingWorkspaceId,
    actor: actorLabel,
    action: 'remediation_retest_requested',
    resourceType: 'remediation_item',
    resourceId: remediationId,
    details: `jobId=${jobId}; ${summaryNote}`,
  });
}
