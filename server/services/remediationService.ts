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
import { parseNativeFingerprint } from '../native/evaluator';
import { isCanonicalUtcMsTimestamp } from './timestamp';

function normalizeRequiredEntityId(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed.length === 0 || value !== trimmed) return null;
  if (/[\s\x00-\x1f\x7f]/.test(trimmed)) return null;
  return trimmed;
}

function normalizeRequiredFingerprint(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed.length === 0 || value !== trimmed) return null;
  if (/[\s\x00-\x1f\x7f]/.test(trimmed)) return null;
  return trimmed;
}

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

const FINDING_ENRICH_BATCH_SIZE = 400;

/**
 * Executes a read-only callback inside a SQLite DEFERRED transaction so multiple
 * SELECT statements observe one consistent snapshot in WAL mode without taking
 * a write lock. Always releases the transaction on success and error.
 */
export function withReadSnapshot<T>(db: DatabaseSync, fn: () => T): T {
  const alreadyInTransaction =
    typeof (db as { isTransaction?: boolean }).isTransaction === 'boolean'
      ? Boolean((db as { isTransaction?: boolean }).isTransaction)
      : false;
  if (alreadyInTransaction) {
    return fn();
  }
  db.exec('BEGIN DEFERRED');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Ignore rollback errors if the transaction was already closed by SQLite.
    }
    throw err;
  }
}

export function enrichFindingRowsBatch(
  db: DatabaseSync,
  rows: Array<Record<string, unknown>>,
  options?: { includeNotes?: boolean; includeRemediations?: boolean },
): NormalizedFinding[] {
  if (rows.length === 0) return [];

  const correlationsByFinding = new Map<string, Set<string>>();
  const evidenceByFinding = new Map<string, NonNullable<NormalizedFinding['evidence']>>();
  const remCountByFinding = new Map<string, number>();

  for (let start = 0; start < rows.length; start += FINDING_ENRICH_BATCH_SIZE) {
    const chunk = rows.slice(start, start + FINDING_ENRICH_BATCH_SIZE);
    const ids = chunk.map((r) => String(r.id));
    const chunkIdSet = new Set(ids);
    const placeholders = ids.map(() => '?').join(', ');

    // Use UNION instead of OR so SQLite can resolve both branches efficiently.
    // Total bound parameters = 2 * ids.length <= 800 (below SQLite's 999 legacy limit).
    const corrRows = db
      .prepare(
        `SELECT primary_finding_id, related_finding_id
         FROM finding_correlations
         WHERE primary_finding_id IN (${placeholders})
         UNION
         SELECT primary_finding_id, related_finding_id
         FROM finding_correlations
         WHERE related_finding_id IN (${placeholders})`,
      )
      .all(...ids, ...ids) as Array<{
      primary_finding_id: string;
      related_finding_id: string;
    }>;

    for (const c of corrRows) {
      const pId = String(c.primary_finding_id);
      const rId = String(c.related_finding_id);
      if (chunkIdSet.has(pId)) {
        let set = correlationsByFinding.get(pId);
        if (!set) {
          set = new Set<string>();
          correlationsByFinding.set(pId, set);
        }
        set.add(rId);
      }
      if (chunkIdSet.has(rId)) {
        let set = correlationsByFinding.get(rId);
        if (!set) {
          set = new Set<string>();
          correlationsByFinding.set(rId, set);
        }
        set.add(pId);
      }
    }

    const evidenceRows = db
      .prepare(
        `SELECT id, finding_id, evidence_type, content, redacted, artifact_ref, created_at
         FROM finding_evidence
         WHERE finding_id IN (${placeholders})
         ORDER BY created_at ASC, id ASC`,
      )
      .all(...ids) as Array<Record<string, unknown>>;

    for (const ev of evidenceRows) {
      const fid = String(ev.finding_id);
      let list = evidenceByFinding.get(fid);
      if (!list) {
        list = [];
        evidenceByFinding.set(fid, list);
      }
      list.push({
        id: String(ev.id),
        findingId: fid,
        evidenceType: String(ev.evidence_type) as NonNullable<NormalizedFinding['evidence']>[number]['evidenceType'],
        content: String(ev.content),
        redacted: Boolean(ev.redacted),
        artifactRef: ev.artifact_ref ? String(ev.artifact_ref) : null,
        createdAt: String(ev.created_at),
      });
    }

    const remCountRows = db
      .prepare(
        `SELECT finding_id, COUNT(*) AS count
         FROM remediation_items
         WHERE finding_id IN (${placeholders})
         GROUP BY finding_id`,
      )
      .all(...ids) as Array<{ finding_id: string; count: number }>;

    for (const rc of remCountRows) {
      remCountByFinding.set(String(rc.finding_id), Number(rc.count));
    }
  }

  return rows.map((row) => {
    const id = String(row.id);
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
      correlatedFindingIds: Array.from(correlationsByFinding.get(id) ?? []),
      evidence: evidenceByFinding.get(id) ?? [],
      remediationCount: remCountByFinding.get(id) ?? 0,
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
  });
}

export function mapEnrichedFindingRow(
  db: DatabaseSync,
  row: Record<string, unknown>,
  options?: { includeNotes?: boolean; includeRemediations?: boolean },
): NormalizedFinding {
  return enrichFindingRowsBatch(db, [row], options)[0];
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
  nextCursor?: string | null;
}

const DEFAULT_LIST_LIMIT = 200;
const MAX_LIST_LIMIT = 500;

export interface KeysetCursor {
  u: string; // updated_at
  c: string; // created_at
  i: string; // id
}

export function encodeKeysetCursor(cursor: KeysetCursor): string {
  return Buffer.from(JSON.stringify(cursor), 'utf8').toString('base64url');
}

const CANONICAL_BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

function isValidCanonicalCursorTimestamp(raw: string): boolean {
  return isCanonicalUtcMsTimestamp(raw);
}

export function decodeKeysetCursor(raw: string): KeysetCursor | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 512) return null;
  if (!CANONICAL_BASE64URL_RE.test(raw)) return null;
  try {
    const decodedBuf = Buffer.from(raw, 'base64url');
    // Reject non-canonical base64url representations (e.g. non-zero trailing padding bits).
    if (decodedBuf.toString('base64url') !== raw) return null;
    const parsed = JSON.parse(decodedBuf.toString('utf8')) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const keys = Object.keys(parsed);
    if (keys.length !== 3 || !keys.includes('u') || !keys.includes('c') || !keys.includes('i')) {
      return null;
    }
    if (
      typeof parsed.u !== 'string' ||
      typeof parsed.c !== 'string' ||
      typeof parsed.i !== 'string' ||
      !isValidCanonicalCursorTimestamp(parsed.u) ||
      !isValidCanonicalCursorTimestamp(parsed.c) ||
      parsed.i.length === 0 ||
      parsed.i.length > 160 ||
      /[\s\x00-\x1f\x7f]/.test(parsed.i)
    ) {
      return null;
    }
    return { u: parsed.u, c: parsed.c, i: parsed.i };
  } catch {
    return null;
  }
}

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
  cursor?: string;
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

  const decodedCursor = filters?.cursor !== undefined ? decodeKeysetCursor(filters.cursor) : null;
  if (filters?.cursor !== undefined && !decodedCursor) {
    throw new Error('INVALID_CURSOR:Malformed pagination cursor.');
  }

  return withReadSnapshot(db, () => {
    const whereCountSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const countRow = db
      .prepare(
        `SELECT COUNT(*) AS count
         FROM findings f
         LEFT JOIN assessment_jobs j ON j.id = f.job_id
         LEFT JOIN targets t ON t.id = f.target_id
         ${whereCountSql}`,
      )
      .get(...params) as { count: number } | undefined;
    const totalCount = Number(countRow?.count ?? 0);

    const pageClauses = [...clauses];
    const pageParams = [...params];
    if (decodedCursor) {
      pageClauses.push(
        '(f.updated_at < ? OR (f.updated_at = ? AND f.created_at < ?) OR (f.updated_at = ? AND f.created_at = ? AND f.id > ?))',
      );
      pageParams.push(
        decodedCursor.u,
        decodedCursor.u,
        decodedCursor.c,
        decodedCursor.u,
        decodedCursor.c,
        decodedCursor.i,
      );
    }
    const wherePageSql = pageClauses.length > 0 ? `WHERE ${pageClauses.join(' AND ')}` : '';
    const rows = db
      .prepare(
        decodedCursor
          ? `${FINDING_BASE_SELECT} ${wherePageSql} ORDER BY f.updated_at DESC, f.created_at DESC, f.id ASC LIMIT ?`
          : `${FINDING_BASE_SELECT} ${wherePageSql} ORDER BY f.updated_at DESC, f.created_at DESC, f.id ASC LIMIT ? OFFSET ?`,
      )
      .all(...(decodedCursor ? [...pageParams, limit + 1] : [...pageParams, limit + 1, offset])) as Array<Record<string, unknown>>;

    const hasMore = rows.length > limit;
    const sliceRows = hasMore ? rows.slice(0, limit) : rows;
    const items = enrichFindingRowsBatch(db, sliceRows);
    const lastRow = sliceRows[sliceRows.length - 1];
    const nextCursor =
      hasMore && lastRow
        ? encodeKeysetCursor({
            u: String(lastRow.updated_at ?? lastRow.created_at),
            c: String(lastRow.created_at),
            i: String(lastRow.id),
          })
        : null;
    const truncated = hasMore || items.length < totalCount;

    return {
      items,
      totalCount,
      limit,
      offset: decodedCursor ? 0 : offset,
      hasMore,
      truncated,
      nextCursor,
    };
  });
}

/**
 * Fetches up to `maxFindings` findings for a single job/workspace inside a
 * consistent SQLite read snapshot using one COUNT(*), one ordered scan (O(N)
 * rather than O(N^2) offset scans), and bounded batched enrichment.
 */
export function listJobFindingsForReport(
  db: DatabaseSync,
  params: { jobId: string; workspaceId: string; maxFindings?: number },
): { items: NormalizedFinding[]; totalCount: number; truncated: boolean } {
  const normalizedWs = normalizeRequiredWorkspaceId(params.workspaceId);
  const maxFindings =
    typeof params.maxFindings === 'number' && Number.isFinite(params.maxFindings)
      ? Math.max(1, Math.floor(params.maxFindings))
      : 50000;
  if (!normalizedWs) {
    return { items: [], totalCount: 0, truncated: false };
  }

  return withReadSnapshot(db, () => {
    const whereSql = `WHERE f.job_id = ? AND ${VERIFIED_FINDING_WORKSPACE_SQL} = ?`;
    const countRow = db
      .prepare(
        `SELECT COUNT(*) AS count
         FROM findings f
         LEFT JOIN assessment_jobs j ON j.id = f.job_id
         LEFT JOIN targets t ON t.id = f.target_id
         ${whereSql}`,
      )
      .get(params.jobId, normalizedWs) as { count: number } | undefined;
    const totalCount = Number(countRow?.count ?? 0);

    if (totalCount === 0) {
      return { items: [], totalCount: 0, truncated: false };
    }

    const rawRows = db
      .prepare(
        `${FINDING_BASE_SELECT} ${whereSql} ORDER BY f.updated_at DESC, f.created_at DESC, f.id ASC LIMIT ?`,
      )
      .all(params.jobId, normalizedWs, maxFindings) as Array<Record<string, unknown>>;

    const items: NormalizedFinding[] = [];
    for (let start = 0; start < rawRows.length; start += FINDING_ENRICH_BATCH_SIZE) {
      const chunk = rawRows.slice(start, start + FINDING_ENRICH_BATCH_SIZE);
      const enriched = enrichFindingRowsBatch(db, chunk);
      for (const item of enriched) {
        items.push(item);
      }
      // Allow GC to reclaim processed raw row objects as enriched findings accumulate.
      for (let i = start; i < start + chunk.length; i += 1) {
        (rawRows as Array<Record<string, unknown> | undefined>)[i] = undefined;
      }
    }

    const truncated = totalCount > items.length;
    return { items, totalCount, truncated };
  });
}

export function listFindings(
  db: DatabaseSync,
  filters?: ListFindingsFilters,
): NormalizedFinding[] {
  return listFindingsPage(db, filters).items;
}

/**
 * Inspects persisted assessment_jobs linked to a remediation via
 * remediation_items.retest_job_id or audit_logs.
 * Only a completed, non-demo, engine_live job matching BOTH exact workspace AND
 * exact target_id, whose engine run covered the finding's category with outcome='ran',
 * did not reproduce the vulnerability (including safe native v1/v2 fingerprint
 * equivalence backed by authoritative test_case_id matching), and for native findings
 * recorded an unambiguous clean 'pass' result counts as a verified live retest pass.
 */
export function getRemediationRetestHistory(
  db: DatabaseSync,
  remediationId: string,
  finding: {
    engineId: string;
    category: string;
    fingerprint: string;
    workspaceId?: string | null;
    targetId?: string | null;
  },
): RemediationRetestLink[] {
  // Fail closed whenever workspace context is missing, null, empty, or whitespace-only.
  const normalizedFindingWs = normalizeRequiredWorkspaceId(finding.workspaceId);
  if (!normalizedFindingWs) {
    return [];
  }

  // Scope the remediation lookup itself to the finding's workspace and fetch authoritative
  // finding/parent-job/target identity fields for exact target and fingerprint checks.
  const remRow = db
    .prepare(
      `SELECT r.retest_job_id,
              r.updated_at,
              f.id AS finding_id,
              f.job_id AS finding_job_id,
              f.target_id AS finding_target_id,
              f.engine_id AS finding_engine_id,
              f.category AS finding_category,
              f.fingerprint AS finding_fingerprint,
              j.target_id AS parent_job_target_id,
              t.id AS target_row_id,
              ${VERIFIED_FINDING_WORKSPACE_SQL} AS finding_workspace_id
       FROM remediation_items r
       JOIN findings f ON f.id = r.finding_id
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE r.id = ?`,
    )
    .get(remediationId) as
    | {
        retest_job_id: string | null;
        updated_at: string;
        finding_id: string;
        finding_job_id: string | null;
        finding_target_id: string | null;
        finding_engine_id: string;
        finding_category: string;
        finding_fingerprint: string | null;
        parent_job_target_id: string | null;
        target_row_id: string | null;
        finding_workspace_id: string | null;
      }
    | undefined;
  const persistedRemWs = remRow ? normalizeRequiredWorkspaceId(remRow.finding_workspace_id) : null;
  if (!remRow || !persistedRemWs || persistedRemWs !== normalizedFindingWs) {
    return [];
  }

  // Authoritative finding identity checks (fail closed on missing, null, malformed, or inconsistent IDs).
  const findingTargetId = normalizeRequiredEntityId(remRow.finding_target_id);
  const parentJobTargetId = normalizeRequiredEntityId(remRow.parent_job_target_id);
  const targetRowId = normalizeRequiredEntityId(remRow.target_row_id);
  const callerTargetOk =
    finding.targetId === undefined
      ? true
      : (() => {
          const callerTid = normalizeRequiredEntityId(finding.targetId);
          return Boolean(callerTid && findingTargetId && callerTid === findingTargetId);
        })();
  const authoritativeTargetValid = Boolean(
    findingTargetId &&
      parentJobTargetId &&
      targetRowId &&
      findingTargetId === parentJobTargetId &&
      findingTargetId === targetRowId &&
      callerTargetOk,
  );

  const authoritativeFingerprint = normalizeRequiredFingerprint(remRow.finding_fingerprint);
  const callerFingerprint = normalizeRequiredFingerprint(finding.fingerprint);
  const fingerprintConsistent = Boolean(
    authoritativeFingerprint &&
      callerFingerprint &&
      authoritativeFingerprint === callerFingerprint,
  );
  const engineConsistent = remRow.finding_engine_id === finding.engineId;
  const categoryConsistent =
    remRow.finding_category.trim().length > 0 &&
    remRow.finding_category.trim().toLowerCase() === finding.category.trim().toLowerCase();

  // For native findings, resolve authoritative test_case_id from BOTH the parsed v1/v2
  // fingerprint and the original finding's persisted native_test_results row.
  let authoritativeNativeTestCaseId: string | null = null;
  if (remRow.finding_engine_id === 'native' && authoritativeTargetValid && fingerprintConsistent && authoritativeFingerprint) {
    const parsedFp = parseNativeFingerprint(authoritativeFingerprint);
    const findingJobId = normalizeRequiredEntityId(remRow.finding_job_id);
    if (parsedFp && findingJobId) {
      const originRows = db
        .prepare(
          `SELECT test_case_id
           FROM native_test_results
           WHERE finding_id = ?
             AND job_id = ?
             AND workspace_id = ?
             AND target_id = ?`,
        )
        .all(remRow.finding_id, findingJobId, normalizedFindingWs, findingTargetId!) as Array<{
        test_case_id: string;
      }>;
      if (originRows.length === 1) {
        const originTestCaseId = normalizeRequiredEntityId(originRows[0].test_case_id);
        if (originTestCaseId && originTestCaseId === parsedFp.testCaseId) {
          authoritativeNativeTestCaseId = originTestCaseId;
        }
      }
    }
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
          .prepare(
            'SELECT id, workspace_id, target_id, state, is_demo_execution, execution_mode, summary FROM assessment_jobs WHERE id = ?',
          )
          .get(jobId) as
          | {
              id: string;
              workspace_id: string;
              target_id: string | null;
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

    const jobTargetId = normalizeRequiredEntityId(jobRow.target_id);
    const exactTargetMatches = Boolean(
      authoritativeTargetValid && jobTargetId && findingTargetId && jobTargetId === findingTargetId,
    );

    const runRow = db
      .prepare(
        `SELECT outcome, categories_covered_json
         FROM job_engine_runs
         WHERE job_id = ? AND engine_id = ?`,
      )
      .get(jobRow.id, remRow.finding_engine_id) as
      | { outcome: EngineRunOutcome; categories_covered_json: string }
      | undefined;

    let covered = false;
    if (runRow) {
      try {
        const parsedCats = JSON.parse(runRow.categories_covered_json);
        if (Array.isArray(parsedCats)) {
          covered = parsedCats.some(
            (cat) => typeof cat === 'string' && cat.toLowerCase() === remRow.finding_category.toLowerCase(),
          );
        }
      } catch {
        covered = false;
      }
    }

    let cleanNoReproduction = false;
    if (
      exactTargetMatches &&
      fingerprintConsistent &&
      authoritativeFingerprint &&
      engineConsistent &&
      categoryConsistent &&
      findingTargetId
    ) {
      const retestFindings = db
        .prepare(
          `SELECT fingerprint, engine_id, target_id
           FROM findings
           WHERE job_id = ?`,
        )
        .all(jobRow.id) as Array<{
        fingerprint: string | null;
        engine_id: string;
        target_id: string | null;
      }>;

      if (remRow.finding_engine_id === 'native') {
        if (authoritativeNativeTestCaseId) {
          let reproducedOrAmbiguous = false;
          for (const rf of retestFindings) {
            const rfFp = normalizeRequiredFingerprint(rf.fingerprint);
            const rfTargetId = normalizeRequiredEntityId(rf.target_id);
            if (rf.engine_id === 'native' && rfTargetId === findingTargetId) {
              const parsedRetestFp = rfFp ? parseNativeFingerprint(rfFp) : null;
              if (!parsedRetestFp) {
                reproducedOrAmbiguous = true;
                break;
              }
              if (
                rfFp === authoritativeFingerprint ||
                parsedRetestFp.testCaseId === authoritativeNativeTestCaseId
              ) {
                reproducedOrAmbiguous = true;
                break;
              }
            } else if (rfFp && rfFp === authoritativeFingerprint) {
              reproducedOrAmbiguous = true;
              break;
            }
          }

          if (!reproducedOrAmbiguous) {
            const retestResultRows = db
              .prepare(
                `SELECT status
                 FROM native_test_results
                 WHERE job_id = ?
                   AND workspace_id = ?
                   AND target_id = ?
                   AND test_case_id = ?`,
              )
              .all(
                jobRow.id,
                normalizedFindingWs,
                findingTargetId,
                authoritativeNativeTestCaseId,
              ) as Array<{ status: string }>;

            // Require an unambiguous clean pass result for the exact test case, target, and workspace.
            cleanNoReproduction =
              retestResultRows.length === 1 && retestResultRows[0].status === 'pass';
          }
        }
      } else {
        // Non-native engines: require exact fingerprint match and fail closed on malformed fingerprints.
        let reproducedOrMalformed = false;
        for (const rf of retestFindings) {
          const rfFp = normalizeRequiredFingerprint(rf.fingerprint);
          const rfTargetId = normalizeRequiredEntityId(rf.target_id);
          if (rf.engine_id === remRow.finding_engine_id && rfTargetId === findingTargetId && !rfFp) {
            reproducedOrMalformed = true;
            break;
          }
          if (rfFp && rfFp === authoritativeFingerprint) {
            reproducedOrMalformed = true;
            break;
          }
        }
        cleanNoReproduction = !reproducedOrMalformed;
      }
    }

    const verifiedLivePass =
      exactTargetMatches &&
      jobRow.state === 'completed' &&
      jobRow.is_demo_execution === 0 &&
      jobRow.execution_mode === 'engine_live' &&
      runRow?.outcome === 'ran' &&
      covered &&
      cleanNoReproduction;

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
      `SELECT f.engine_id,
              f.category,
              f.fingerprint,
              f.target_id,
              ${VERIFIED_FINDING_WORKSPACE_SQL} AS workspace_id
       FROM findings f
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE f.id = ?`,
    )
    .get(findingId) as
    | {
        engine_id: string;
        category: string;
        fingerprint: string;
        target_id: string | null;
        workspace_id: string | null;
      }
    | undefined;
  if (!finding || !finding.workspace_id || !finding.target_id) return false;

  const remRows = db
    .prepare('SELECT id FROM remediation_items WHERE finding_id = ?')
    .all(findingId) as Array<{ id: string }>;

  for (const rem of remRows) {
    const history = getRemediationRetestHistory(db, rem.id, {
      engineId: finding.engine_id,
      category: finding.category,
      fingerprint: finding.fingerprint,
      workspaceId: finding.workspace_id,
      targetId: finding.target_id,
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
      `SELECT r.id,
              f.engine_id,
              f.category,
              f.fingerprint,
              f.target_id,
              ${VERIFIED_FINDING_WORKSPACE_SQL} AS workspace_id
       FROM remediation_items r
       JOIN findings f ON f.id = r.finding_id
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE r.id = ?`,
    )
    .get(remediationId) as
    | {
        id: string;
        engine_id: string;
        category: string;
        fingerprint: string;
        target_id: string | null;
        workspace_id: string | null;
      }
    | undefined;
  if (!row || !row.workspace_id || !row.target_id) return false;

  const history = getRemediationRetestHistory(db, row.id, {
    engineId: row.engine_id,
    category: row.category,
    fingerprint: row.fingerprint,
    workspaceId: row.workspace_id,
    targetId: row.target_id,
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
    targetId: row.target_id ? String(row.target_id) : null,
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
  cursor?: string;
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

  const decodedCursor = filters?.cursor !== undefined ? decodeKeysetCursor(filters.cursor) : null;
  if (filters?.cursor !== undefined && !decodedCursor) {
    throw new Error('INVALID_CURSOR:Malformed pagination cursor.');
  }

  return withReadSnapshot(db, () => {
    const whereCountSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const countRow = db
      .prepare(
        `SELECT COUNT(*) AS count
         FROM remediation_items r
         JOIN findings f ON f.id = r.finding_id
         LEFT JOIN assessment_jobs j ON j.id = f.job_id
         LEFT JOIN targets t ON t.id = f.target_id
         ${whereCountSql}`,
      )
      .get(...params) as { count: number } | undefined;
    const totalCount = Number(countRow?.count ?? 0);

    const pageClauses = [...clauses];
    const pageParams = [...params];
    if (decodedCursor) {
      pageClauses.push(
        '(r.updated_at < ? OR (r.updated_at = ? AND r.created_at < ?) OR (r.updated_at = ? AND r.created_at = ? AND r.id > ?))',
      );
      pageParams.push(
        decodedCursor.u,
        decodedCursor.u,
        decodedCursor.c,
        decodedCursor.u,
        decodedCursor.c,
        decodedCursor.i,
      );
    }
    const wherePageSql = pageClauses.length > 0 ? `WHERE ${pageClauses.join(' AND ')}` : '';
    const rows = db
      .prepare(
        decodedCursor
          ? `${REMEDIATION_BASE_SELECT} ${wherePageSql} ORDER BY r.updated_at DESC, r.created_at DESC, r.id ASC LIMIT ?`
          : `${REMEDIATION_BASE_SELECT} ${wherePageSql} ORDER BY r.updated_at DESC, r.created_at DESC, r.id ASC LIMIT ? OFFSET ?`,
      )
      .all(...(decodedCursor ? [...pageParams, limit + 1] : [...pageParams, limit + 1, offset])) as Array<Record<string, unknown>>;

    const hasMore = rows.length > limit;
    const sliceRows = hasMore ? rows.slice(0, limit) : rows;
    const items = sliceRows.map((row) => mapRemediationRow(db, row));
    const lastRow = sliceRows[sliceRows.length - 1];
    const nextCursor =
      hasMore && lastRow
        ? encodeKeysetCursor({
            u: String(lastRow.updated_at ?? lastRow.created_at),
            c: String(lastRow.created_at),
            i: String(lastRow.id),
          })
        : null;
    const truncated = hasMore || items.length < totalCount;

    return {
      items,
      totalCount,
      limit,
      offset: decodedCursor ? 0 : offset,
      hasMore,
      truncated,
      nextCursor,
    };
  });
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
      `SELECT r.id,
              f.target_id AS finding_target_id,
              j.target_id AS parent_job_target_id,
              t.id AS target_row_id,
              ${VERIFIED_FINDING_WORKSPACE_SQL} AS finding_workspace_id
       FROM remediation_items r
       JOIN findings f ON f.id = r.finding_id
       LEFT JOIN assessment_jobs j ON j.id = f.job_id
       LEFT JOIN targets t ON t.id = f.target_id
       WHERE r.id = ?`,
    )
    .get(remediationId) as
    | {
        id: string;
        finding_target_id: string | null;
        parent_job_target_id: string | null;
        target_row_id: string | null;
        finding_workspace_id: string | null;
      }
    | undefined;
  if (!remRow) {
    throw new Error(`REMEDIATION_NOT_FOUND:${remediationId}`);
  }
  const jobRow = db
    .prepare('SELECT id, workspace_id, target_id FROM assessment_jobs WHERE id = ?')
    .get(jobId) as { id: string; workspace_id: string; target_id: string | null } | undefined;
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
  const findingTargetId = normalizeRequiredEntityId(remRow.finding_target_id);
  const parentJobTargetId = normalizeRequiredEntityId(remRow.parent_job_target_id);
  const targetRowId = normalizeRequiredEntityId(remRow.target_row_id);
  const jobTargetId = normalizeRequiredEntityId(jobRow.target_id);
  if (
    !findingTargetId ||
    !parentJobTargetId ||
    !targetRowId ||
    !jobTargetId ||
    findingTargetId !== parentJobTargetId ||
    findingTargetId !== targetRowId ||
    jobTargetId !== findingTargetId
  ) {
    throw new Error(
      `CROSS_TARGET_RETEST_REJECTED:retest job "${jobId}" target does not match remediation finding target.`,
    );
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
