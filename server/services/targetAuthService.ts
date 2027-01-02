import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AuthUser,
  EngineId,
  TargetAuthorizationRecord,
  TargetAuthorizationStatus,
  TargetKind,
} from '../../src/types/domain';
import type { ServerConfig } from '../config';
import { canAccessWorkspace, hasWorkspacePermission, type UserRole } from '../../src/utils/authPolicy';
import { withWriteTransaction } from '../db/tx';
import { appendServerAuditLog } from './jobManager';
import { normalizeIsoToUtc, parseStrictIsoTimestampMs } from './timestamp';

export type TargetAuthRevocationListener = (event: {
  db: DatabaseSync;
  authId: string;
  targetId: string;
  workspaceId: string;
  actorLabel: string;
  reason: string;
}) => void;

const REVOCATION_LISTENERS = new Set<TargetAuthRevocationListener>();

export function registerTargetAuthRevocationListener(
  listener: TargetAuthRevocationListener,
): () => void {
  REVOCATION_LISTENERS.add(listener);
  return () => {
    REVOCATION_LISTENERS.delete(listener);
  };
}

export class TargetAuthError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export interface TargetExecutionDecision {
  allowed: boolean;
  authorizationRecordId: string | null;
  classification: TargetKind;
  status: number;
  code: string;
  message: string;
}

function parseStrictJsonStringArray(
  raw: unknown,
): { ok: true; values: string[] } | { ok: false } {
  if (typeof raw !== 'string') return { ok: false };
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return { ok: false };
    const values: string[] = [];
    for (const item of parsed) {
      if (typeof item !== 'string') return { ok: false };
      const trimmed = item.trim();
      if (!trimmed) return { ok: false };
      values.push(trimmed);
    }
    return { ok: true, values };
  } catch {
    return { ok: false };
  }
}

function parseJsonArray(raw: unknown): string[] {
  const result = parseStrictJsonStringArray(raw);
  return result.ok ? result.values : [];
}

function parseStrictJsonObject(
  raw: unknown,
): { ok: true; value: Record<string, unknown> } | { ok: false } {
  if (typeof raw !== 'string') return { ok: false };
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false };
    }
    return { ok: true, value: parsed as Record<string, unknown> };
  } catch {
    return { ok: false };
  }
}

function parseJsonObject(raw: unknown): Record<string, unknown> {
  const result = parseStrictJsonObject(raw);
  return result.ok ? result.value : {};
}

function loadFreshAuthActor(db: DatabaseSync, userId: string | null | undefined): AuthUser | null {
  if (typeof userId !== 'string' || !userId.trim()) return null;
  const row = db
    .prepare(
      'SELECT id, subject, issuer, email, display_name, global_role, disabled, created_at, updated_at FROM auth_users WHERE id = ?',
    )
    .get(userId.trim()) as Record<string, unknown> | undefined;
  if (!row) return null;
  const memberships = db
    .prepare('SELECT workspace_id, role FROM workspace_memberships WHERE user_id = ?')
    .all(String(row.id)) as Array<{ workspace_id: string; role: string }>;
  const workspaceIds: string[] = [];
  const workspaceRoles: Record<string, UserRole> = {};
  for (const m of memberships) {
    const wsId = String(m.workspace_id);
    workspaceIds.push(wsId);
    workspaceRoles[wsId] = String(m.role) as UserRole;
  }
  return {
    id: String(row.id),
    subject: String(row.subject),
    issuer: String(row.issuer),
    email: String(row.email),
    displayName: String(row.display_name),
    globalRole: String(row.global_role) as UserRole,
    disabled: Boolean(row.disabled),
    workspaceIds,
    workspaceRoles,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function extractRequesterUserIds(
  recordedBy: string,
  provenance: Record<string, unknown>,
): { ids: Set<string>; hasIdentifiableRequester: boolean } {
  const ids = new Set<string>();
  const addLabeledOrRaw = (val: unknown): void => {
    if (typeof val !== 'string') return;
    const trimmed = val.trim();
    if (!trimmed) return;
    ids.add(trimmed);
    const colonIdx = trimmed.lastIndexOf(':');
    if (colonIdx > 0 && colonIdx < trimmed.length - 1) {
      const prefix = trimmed.slice(0, colonIdx).trim();
      const suffix = trimmed.slice(colonIdx + 1).trim();
      // Only treat role:id or user:id formatted labels with a non-empty suffix as identifiable.
      if (prefix && suffix && !/\s/.test(suffix) && prefix !== 'system' && prefix !== 'legacy') {
        ids.add(suffix);
      }
    }
  };

  let hasIdentifiableRequester = false;
  if (typeof provenance.createdByUserId === 'string' && provenance.createdByUserId.trim()) {
    ids.add(provenance.createdByUserId.trim());
    hasIdentifiableRequester = true;
  }
  if (typeof provenance.createdBy === 'string' && provenance.createdBy.trim()) {
    const prevSize = ids.size;
    addLabeledOrRaw(provenance.createdBy);
    const trimmed = provenance.createdBy.trim();
    const colonIdx = trimmed.lastIndexOf(':');
    if (
      colonIdx > 0 &&
      colonIdx < trimmed.length - 1 &&
      trimmed.slice(0, colonIdx).trim() !== 'system' &&
      trimmed.slice(0, colonIdx).trim() !== 'legacy' &&
      !/\s/.test(trimmed.slice(colonIdx + 1).trim())
    ) {
      hasIdentifiableRequester = true;
    } else if (ids.size === prevSize) {
      // No identifiable requester extracted.
    }
  }
  if (typeof recordedBy === 'string' && recordedBy.trim()) {
    addLabeledOrRaw(recordedBy);
    const trimmed = recordedBy.trim();
    const colonIdx = trimmed.lastIndexOf(':');
    if (
      colonIdx > 0 &&
      colonIdx < trimmed.length - 1 &&
      trimmed.slice(0, colonIdx).trim() !== 'system' &&
      trimmed.slice(0, colonIdx).trim() !== 'legacy' &&
      !/\s/.test(trimmed.slice(colonIdx + 1).trim())
    ) {
      hasIdentifiableRequester = true;
    }
  }

  return { ids, hasIdentifiableRequester };
}

function mapTargetAuthRow(row: Record<string, unknown>): TargetAuthorizationRecord {
  const validUntil = row.valid_until ? String(row.valid_until) : null;
  const revokedAt = row.revoked_at ? String(row.revoked_at) : null;
  const nowMs = Date.now();
  const storedStatus = String(row.authorization_status) as TargetAuthorizationStatus;
  let effectiveStatus: TargetAuthorizationStatus = storedStatus;
  if (revokedAt) {
    effectiveStatus = 'revoked';
  } else if (storedStatus === 'approved' && validUntil !== null) {
    const validUntilMs = parseStrictIsoTimestampMs(validUntil);
    if (validUntilMs === null || validUntilMs <= nowMs) {
      effectiveStatus = 'expired';
    }
  }

  return {
    id: String(row.id),
    targetId: String(row.target_id),
    workspaceId: String(row.workspace_id),
    recordedBy: String(row.recorded_by),
    authorizingUserId: row.authorizing_user_id ? String(row.authorizing_user_id) : null,
    targetClassification: String(row.target_classification) as TargetKind,
    authorizationStatus: storedStatus,
    effectiveStatus,
    scopeSummary: String(row.scope_summary),
    authorizationBasis: String(row.authorization_basis ?? ''),
    evidenceReference: String(row.evidence_reference ?? ''),
    permittedEngines: parseJsonArray(row.permitted_engines_json) as EngineId[],
    permittedCategories: parseJsonArray(row.permitted_categories_json),
    identityVerified: Boolean(row.identity_verified),
    validFrom: String(row.valid_from),
    validUntil,
    approvedAt: row.approved_at ? String(row.approved_at) : null,
    revokedAt,
    revokedBy: row.revoked_by ? String(row.revoked_by) : null,
    revocationReason: row.revocation_reason ? String(row.revocation_reason) : null,
    auditProvenance: parseJsonObject(row.audit_provenance_json),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at ?? row.created_at),
  };
}

export function listTargetAuthorizations(
  db: DatabaseSync,
  filters?: { targetId?: string; workspaceIds?: string[] | null },
): TargetAuthorizationRecord[] {
  const clauses: string[] = [];
  const params: string[] = [];

  if (Array.isArray(filters?.workspaceIds)) {
    if (filters.workspaceIds.length === 0) return [];
    const placeholders = filters.workspaceIds.map(() => '?').join(', ');
    clauses.push(`workspace_id IN (${placeholders})`);
    params.push(...filters.workspaceIds);
  }
  if (filters?.targetId) {
    clauses.push('target_id = ?');
    params.push(filters.targetId);
  }
  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = db
    .prepare(`SELECT * FROM target_authorizations ${whereSql} ORDER BY created_at DESC, id DESC`)
    .all(...params) as Array<Record<string, unknown>>;
  return rows.map(mapTargetAuthRow);
}

export function getTargetAuthorizationById(
  db: DatabaseSync,
  authId: string,
): TargetAuthorizationRecord | null {
  const row = db
    .prepare('SELECT * FROM target_authorizations WHERE id = ?')
    .get(authId) as Record<string, unknown> | undefined;
  return row ? mapTargetAuthRow(row) : null;
}

export function getLatestTargetAuthorization(
  db: DatabaseSync,
  targetId: string,
  workspaceId: string,
): TargetAuthorizationRecord | null {
  const row = db
    .prepare(
      `SELECT * FROM target_authorizations
       WHERE target_id = ? AND workspace_id = ?
       ORDER BY created_at DESC, id DESC
       LIMIT 1`,
    )
    .get(targetId, workspaceId) as Record<string, unknown> | undefined;
  return row ? mapTargetAuthRow(row) : null;
}

export function createTargetAuthorizationRecord(
  db: DatabaseSync,
  input: {
    targetId: string;
    workspaceId: string;
    actorLabel: string;
    actorUserId: string | null;
    scopeSummary: string;
    authorizationBasis?: string;
    evidenceReference?: string;
    permittedEngines?: EngineId[];
    permittedCategories?: string[];
    validFrom?: string;
    validUntil?: string | null;
  },
): TargetAuthorizationRecord {
  const target = db
    .prepare('SELECT id, workspace_id, target_kind, name FROM targets WHERE id = ?')
    .get(input.targetId) as
    | { id: string; workspace_id: string; target_kind: TargetKind; name: string }
    | undefined;
  if (!target) {
    throw new TargetAuthError(404, 'TARGET_NOT_FOUND', 'Target not found.');
  }
  if (target.workspace_id !== input.workspaceId) {
    throw new TargetAuthError(
      403,
      'WORKSPACE_FORBIDDEN',
      'Target does not belong to the active workspace.',
    );
  }

  const now = new Date().toISOString();
  const rawValidFrom = input.validFrom ?? now;
  const rawValidUntil = input.validUntil ?? null;

  const validFromMs = parseStrictIsoTimestampMs(rawValidFrom);
  if (validFromMs === null) {
    throw new TargetAuthError(400, 'INVALID_DATE', 'validFrom must be a valid ISO-8601 timestamp with timezone.');
  }
  const validFrom = normalizeIsoToUtc(rawValidFrom)!;

  let validUntil: string | null = null;
  if (rawValidUntil !== null) {
    const validUntilMs = parseStrictIsoTimestampMs(rawValidUntil);
    if (validUntilMs === null) {
      throw new TargetAuthError(400, 'INVALID_DATE', 'validUntil must be a valid ISO-8601 timestamp with timezone.');
    }
    if (validUntilMs <= validFromMs) {
      throw new TargetAuthError(
        400,
        'INVALID_VALIDITY_WINDOW',
        'validUntil must be strictly later than validFrom.',
      );
    }
    validUntil = normalizeIsoToUtc(rawValidUntil)!;
  }

  // External targets strictly require explicit basis, evidence reference, and bounded expiry window.
  if (target.target_kind === 'authorised_external') {
    if (!input.authorizationBasis?.trim()) {
      throw new TargetAuthError(
        400,
        'AUTH_BASIS_REQUIRED',
        'External targets require an explicit authorizationBasis describing permission to assess.',
      );
    }
    if (!input.evidenceReference?.trim()) {
      throw new TargetAuthError(
        400,
        'AUTH_EVIDENCE_REQUIRED',
        'External targets require an evidenceReference (ticket, signed SoW, or approval ID).',
      );
    }
    if (!validUntil) {
      throw new TargetAuthError(
        400,
        'AUTH_EXPIRY_REQUIRED',
        'External target authorizations require an explicit validUntil expiry timestamp.',
      );
    }
  }

  if (input.permittedEngines !== undefined && input.permittedEngines.length === 0) {
    throw new TargetAuthError(
      400,
      'INVALID_SCOPE',
      'permittedEngines must include at least one engine.',
    );
  }
  const permittedEngines = Array.from(
    new Set(input.permittedEngines ?? ['native']),
  );
  const permittedCategories = Array.from(
    new Set((input.permittedCategories ?? []).map((c) => c.trim()).filter(Boolean)),
  );

  // Never trust client flags to auto-approve external targets or mark identity_verified=1.
  const initialStatus: TargetAuthorizationStatus =
    target.target_kind === 'blocked'
      ? 'blocked'
      : target.target_kind === 'local_demo'
        ? 'approved'
        : 'pending';

  // Pending and blocked records MUST keep authorizing_user_id = NULL until valid approval.
  const authorizingUserId = initialStatus === 'approved' ? input.actorUserId : null;

  const id = `auth-${randomUUID().slice(0, 12)}`;
  const provenance = {
    createdBy: input.actorLabel,
    createdByUserId: input.actorUserId,
    targetClassification: target.target_kind,
    stage: '4b.1.1',
  };

  return withWriteTransaction(db, () => {
    db.prepare(
      `INSERT INTO target_authorizations (
         id, target_id, workspace_id, recorded_by, authorizing_user_id, target_classification,
         authorization_status, scope_summary, authorization_basis, evidence_reference,
         permitted_engines_json, permitted_categories_json, identity_verified,
         valid_from, valid_until, approved_at, revoked_at, revoked_by, revocation_reason,
         audit_provenance_json, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, NULL, NULL, NULL, NULL, ?, ?, ?)`,
    ).run(
      id,
      target.id,
      target.workspace_id,
      input.actorLabel,
      authorizingUserId,
      target.target_kind,
      initialStatus,
      input.scopeSummary.trim(),
      (input.authorizationBasis ?? '').trim(),
      (input.evidenceReference ?? '').trim(),
      JSON.stringify(permittedEngines),
      JSON.stringify(permittedCategories),
      validFrom,
      validUntil,
      JSON.stringify(provenance),
      now,
      now,
    );

    appendServerAuditLog(db, {
      workspaceId: target.workspace_id,
      actor: input.actorLabel,
      action: 'target_authorization_recorded',
      resourceType: 'target_authorization',
      resourceId: id,
      details: `Recorded ${initialStatus} authorization for ${target.target_kind} target ${target.id} (validUntil=${validUntil ?? 'none'}).`,
    });

    return getTargetAuthorizationById(db, id)!;
  });
}

export function approveTargetAuthorization(
  db: DatabaseSync,
  config: ServerConfig,
  input: {
    authId: string;
    actorUser: AuthUser;
    authProvider: 'oidc' | 'dev_local';
    workspaceId: string;
  },
): TargetAuthorizationRecord {
  return withWriteTransaction(db, () => {
    const rawRow = db
      .prepare('SELECT rowid AS _rowid, * FROM target_authorizations WHERE id = ?')
      .get(input.authId) as (Record<string, unknown> & { _rowid: number }) | undefined;
    if (!rawRow) {
      throw new TargetAuthError(404, 'TARGET_AUTH_NOT_FOUND', 'Target authorization record not found.');
    }
    const existing = mapTargetAuthRow(rawRow);
    const existingRowId = Number(rawRow._rowid);
    if (existing.workspaceId !== input.workspaceId) {
      throw new TargetAuthError(
        403,
        'WORKSPACE_FORBIDDEN',
        'Target authorization does not belong to the active workspace.',
      );
    }

    // C3: Always re-read actor role and workspace memberships inside the write transaction.
    const dbActor = loadFreshAuthActor(db, input.actorUser.id);
    if (!dbActor || dbActor.disabled) {
      throw new TargetAuthError(403, 'USER_DISABLED', 'Approving user account is disabled or missing.');
    }
    if (!canAccessWorkspace(dbActor, existing.workspaceId)) {
      throw new TargetAuthError(
        403,
        'WORKSPACE_FORBIDDEN',
        'Approving user does not hold active membership in this workspace.',
      );
    }

    const targetRow = db
      .prepare('SELECT id, workspace_id, target_kind, authorization_state FROM targets WHERE id = ?')
      .get(existing.targetId) as
      | { id: string; workspace_id: string; target_kind: TargetKind; authorization_state: string }
      | undefined;
    if (!targetRow) {
      throw new TargetAuthError(404, 'TARGET_NOT_FOUND', 'Parent target record not found.');
    }
    if (targetRow.workspace_id !== existing.workspaceId) {
      throw new TargetAuthError(
        409,
        'WORKSPACE_MISMATCH',
        'Target workspace no longer matches authorization record workspace.',
      );
    }
    if (targetRow.target_kind !== existing.targetClassification) {
      throw new TargetAuthError(
        409,
        'TARGET_CLASSIFICATION_MISMATCH',
        'Target classification no longer matches the authorization record classification.',
      );
    }
    if (
      existing.targetClassification === 'blocked' ||
      targetRow.target_kind === 'blocked' ||
      targetRow.authorization_state === 'blocked'
    ) {
      throw new TargetAuthError(403, 'TARGET_BLOCKED', 'Blocked targets cannot be approved for assessment.');
    }
    if (existing.revokedAt || existing.authorizationStatus === 'revoked') {
      throw new TargetAuthError(
        409,
        'TARGET_AUTH_REVOKED',
        'Revoked authorizations cannot be re-approved; record a new authorization.',
      );
    }
    if (existing.authorizationStatus !== 'pending') {
      throw new TargetAuthError(
        409,
        'TARGET_AUTH_INVALID_STATE',
        `Only pending authorization records can be approved (current status is "${existing.authorizationStatus}").`,
      );
    }

    const nowMs = Date.now();
    const now = new Date(nowMs).toISOString();
    const existingCreatedMs = parseStrictIsoTimestampMs(existing.createdAt);
    if (existingCreatedMs === null) {
      throw new TargetAuthError(
        409,
        'TARGET_AUTH_INVALID_TIMESTAMP',
        'Authorization record has an invalid created_at timestamp (fail-closed).',
      );
    }
    const existingValidFromMs = parseStrictIsoTimestampMs(existing.validFrom);
    if (existingValidFromMs === null) {
      throw new TargetAuthError(
        409,
        'TARGET_AUTH_INVALID_TIMESTAMP',
        'Authorization record has an invalid valid_from timestamp (fail-closed).',
      );
    }
    if (existing.validUntil !== null) {
      const existingValidUntilMs = parseStrictIsoTimestampMs(existing.validUntil);
      if (existingValidUntilMs === null) {
        throw new TargetAuthError(
          409,
          'TARGET_AUTH_INVALID_TIMESTAMP',
          'Authorization record has an invalid valid_until timestamp (fail-closed).',
        );
      }
      if (existingValidUntilMs <= nowMs) {
        throw new TargetAuthError(409, 'TARGET_AUTH_EXPIRED', 'Expired authorizations cannot be approved.');
      }
    }

    // B1: Reject stale pending authorization records created before/at the latest revocation
    // so an older pending record cannot silently reactivate a revoked target.
    const revokedRows = db
      .prepare(
        `SELECT rowid AS _rowid, id, revoked_at, updated_at, created_at
         FROM target_authorizations
         WHERE target_id = ? AND workspace_id = ?
           AND (authorization_status = 'revoked' OR revoked_at IS NOT NULL)`,
      )
      .all(existing.targetId, existing.workspaceId) as Array<{
      _rowid: number;
      id: string;
      revoked_at: string | null;
      updated_at: string | null;
      created_at: string;
    }>;

    let latestRevokedMs: number | null = null;
    let latestRevokedRowId = -1;
    for (const r of revokedRows) {
      const tsRaw = r.revoked_at ?? r.updated_at ?? r.created_at;
      const tsMs = parseStrictIsoTimestampMs(tsRaw);
      if (tsMs === null) {
        throw new TargetAuthError(
          409,
          'TARGET_AUTH_SUPERSEDED',
          'Cannot approve pending authorization while a prior revocation has an invalid timestamp.',
        );
      }
      const rid = Number(r._rowid);
      if (
        latestRevokedMs === null ||
        tsMs > latestRevokedMs ||
        (tsMs === latestRevokedMs && rid > latestRevokedRowId)
      ) {
        latestRevokedMs = tsMs;
        latestRevokedRowId = rid;
      }
    }
    if (
      latestRevokedMs !== null &&
      (existingCreatedMs < latestRevokedMs ||
        (existingCreatedMs === latestRevokedMs && existingRowId < latestRevokedRowId))
    ) {
      throw new TargetAuthError(
        409,
        'TARGET_AUTH_SUPERSEDED',
        'A stale pending authorization created before a revocation cannot reactivate this target; record a new authorization.',
      );
    }
    if (targetRow.authorization_state === 'revoked' && revokedRows.length === 0) {
      throw new TargetAuthError(
        409,
        'TARGET_AUTH_SUPERSEDED',
        'Target is currently revoked without a newer replacement authorization context; record a new authorization after clearing revocation.',
      );
    }

    const strictProvenance = parseStrictJsonObject(rawRow.audit_provenance_json);
    const actorLabel = `${dbActor.globalRole}:${dbActor.id}`;
    let identityVerified = 0;
    let nextTargetState = 'local_owned_verified';

    if (existing.targetClassification === 'authorised_external') {
      if (dbActor.globalRole !== 'platform_admin') {
        throw new TargetAuthError(
          403,
          'FORBIDDEN',
          'Only platform administrators can approve external target authorizations.',
        );
      }
      // C2: Fail closed on malformed, ambiguous, or self-authored provenance (including legacy formats).
      if (!strictProvenance.ok) {
        throw new TargetAuthError(
          403,
          'PROVENANCE_INVALID',
          'External authorization provenance metadata is malformed and cannot be verified for independent approval.',
        );
      }
      const { ids: requesterIds, hasIdentifiableRequester } = extractRequesterUserIds(
        existing.recordedBy,
        strictProvenance.value,
      );
      if (requesterIds.has(dbActor.id) || requesterIds.has(actorLabel)) {
        throw new TargetAuthError(
          403,
          'SELF_APPROVAL_FORBIDDEN',
          'External target authorizations require independent approval by a different administrator than the requester.',
        );
      }
      if (!hasIdentifiableRequester) {
        throw new TargetAuthError(
          403,
          'SELF_APPROVAL_UNVERIFIABLE',
          'External target authorization requester identity is missing or ambiguous; independent approval cannot be verified.',
        );
      }
      if (!existing.authorizationBasis || !existing.evidenceReference || !existing.validUntil) {
        throw new TargetAuthError(
          400,
          'AUTH_EVIDENCE_INCOMPLETE',
          'External authorization requires basis, evidence reference, and expiry before approval.',
        );
      }
      // Never mark an external target identity-verified using dev-local auth or unverified OIDC config.
      if (input.authProvider !== 'oidc' || !config.authConfigured) {
        throw new TargetAuthError(
          403,
          'VERIFIED_OIDC_REQUIRED',
          'Approving external target authorization requires a verified OIDC session and live-verified OIDC configuration.',
        );
      }
      identityVerified = 1;
      nextTargetState = 'verified_external';
    } else {
      if (!hasWorkspacePermission(dbActor, existing.workspaceId, 'targets:manage')) {
        throw new TargetAuthError(
          403,
          'FORBIDDEN',
          'Approver lacks targets:manage permission in this workspace.',
        );
      }
      if (existing.targetClassification === 'local_demo') {
        nextTargetState = 'local_demo_permitted';
      }
    }

    const baseProvenance = strictProvenance.ok ? strictProvenance.value : {};
    const provenance = {
      ...baseProvenance,
      approvedBy: actorLabel,
      approvedByUserId: dbActor.id,
      approvedAuthProvider: input.authProvider,
      approvedAt: now,
    };

    const updateResult = db
      .prepare(
        `UPDATE target_authorizations
         SET authorization_status = 'approved',
             authorizing_user_id = ?,
             identity_verified = ?,
             approved_at = ?,
             audit_provenance_json = ?,
             updated_at = ?
         WHERE id = ? AND authorization_status = 'pending' AND revoked_at IS NULL`,
      )
      .run(dbActor.id, identityVerified, now, JSON.stringify(provenance), now, existing.id);

    if (Number(updateResult.changes ?? 0) !== 1) {
      throw new TargetAuthError(
        409,
        'TARGET_AUTH_INVALID_STATE',
        'Authorization record state changed concurrently and could not be approved.',
      );
    }

    db.prepare('UPDATE targets SET authorization_state = ?, updated_at = ? WHERE id = ?').run(
      nextTargetState,
      now,
      existing.targetId,
    );

    appendServerAuditLog(db, {
      workspaceId: existing.workspaceId,
      actor: actorLabel,
      action: 'target_authorization_approved',
      resourceType: 'target_authorization',
      resourceId: existing.id,
      details: `Approved authorization ${existing.id} for target ${existing.targetId} (identityVerified=${identityVerified}).`,
    });

    return getTargetAuthorizationById(db, existing.id)!;
  });
}

export function revokeTargetAuthorization(
  db: DatabaseSync,
  input: {
    authId: string;
    actorLabel: string;
    actorUserId: string | null;
    workspaceId: string;
    reason: string;
  },
): TargetAuthorizationRecord {
  let didRevoke = false;
  let targetId = '';
  let workspaceId = '';
  let canonicalActorLabel = '';

  const resultRecord = withWriteTransaction(db, () => {
    const existing = getTargetAuthorizationById(db, input.authId);
    if (!existing) {
      throw new TargetAuthError(404, 'TARGET_AUTH_NOT_FOUND', 'Target authorization record not found.');
    }
    if (existing.workspaceId !== input.workspaceId) {
      throw new TargetAuthError(
        403,
        'WORKSPACE_FORBIDDEN',
        'Target authorization does not belong to the active workspace.',
      );
    }

    // C4: Enforce actor authorization inside the service transaction (never trust caller-supplied actorLabel).
    if (typeof input.actorUserId !== 'string' || !input.actorUserId.trim()) {
      throw new TargetAuthError(
        403,
        'USER_INVALID',
        'A valid authenticated actorUserId is required to revoke target authorization.',
      );
    }
    const dbActor = loadFreshAuthActor(db, input.actorUserId);
    if (!dbActor) {
      throw new TargetAuthError(403, 'USER_INVALID', 'Revoking user account does not exist.');
    }
    if (dbActor.disabled) {
      throw new TargetAuthError(403, 'USER_DISABLED', 'Revoking user account is disabled.');
    }
    if (!canAccessWorkspace(dbActor, existing.workspaceId)) {
      throw new TargetAuthError(
        403,
        'WORKSPACE_FORBIDDEN',
        'Revoking user does not hold active membership in this workspace.',
      );
    }
    if (!hasWorkspacePermission(dbActor, existing.workspaceId, 'targets:manage')) {
      throw new TargetAuthError(
        403,
        'FORBIDDEN',
        'Revoking user lacks targets:manage permission in this workspace.',
      );
    }

    canonicalActorLabel = `${dbActor.globalRole}:${dbActor.id}`;
    targetId = existing.targetId;
    workspaceId = existing.workspaceId;

    // Idempotent revocation: never overwrite original revoked_at, revoked_by, or revocation_reason.
    if (existing.revokedAt || existing.authorizationStatus === 'revoked') {
      return existing;
    }

    const nowMs = Date.now();
    const now = new Date(nowMs).toISOString();
    const provenance = {
      ...existing.auditProvenance,
      revokedBy: canonicalActorLabel,
      revokedByUserId: dbActor.id,
      revocationReason: input.reason.trim(),
      revokedAt: now,
    };

    const updateRes = db
      .prepare(
        `UPDATE target_authorizations
         SET authorization_status = 'revoked',
             revoked_at = ?,
             revoked_by = ?,
             revocation_reason = ?,
             audit_provenance_json = ?,
             updated_at = ?
         WHERE id = ? AND revoked_at IS NULL`,
      )
      .run(now, canonicalActorLabel, input.reason.trim(), JSON.stringify(provenance), now, existing.id);

    if (Number(updateRes.changes ?? 0) !== 1) {
      return getTargetAuthorizationById(db, existing.id)!;
    }

    didRevoke = true;

    // C1: Evaluate remaining approved records using strict numeric UTC epoch comparisons in JS.
    const candidateRows = db
      .prepare(
        `SELECT id, valid_from, valid_until
         FROM target_authorizations
         WHERE target_id = ?
           AND workspace_id = ?
           AND id <> ?
           AND authorization_status = 'approved'
           AND revoked_at IS NULL`,
      )
      .all(existing.targetId, existing.workspaceId, existing.id) as Array<{
      id: string;
      valid_from: string;
      valid_until: string | null;
    }>;

    const hasOtherActive = candidateRows.some((row) => {
      const fromMs = parseStrictIsoTimestampMs(row.valid_from);
      if (fromMs === null || fromMs > nowMs) return false;
      if (row.valid_until !== null) {
        const untilMs = parseStrictIsoTimestampMs(row.valid_until);
        if (untilMs === null || untilMs <= nowMs) return false;
      }
      return true;
    });

    if (!hasOtherActive) {
      db.prepare("UPDATE targets SET authorization_state = 'revoked', updated_at = ? WHERE id = ?").run(
        now,
        existing.targetId,
      );
    }

    appendServerAuditLog(db, {
      workspaceId: existing.workspaceId,
      actor: canonicalActorLabel,
      action: 'target_authorization_revoked',
      resourceType: 'target_authorization',
      resourceId: existing.id,
      details: `Revoked authorization ${existing.id} for target ${existing.targetId}.`,
    });

    return getTargetAuthorizationById(db, existing.id)!;
  });

  if (didRevoke) {
    for (const listener of REVOCATION_LISTENERS) {
      try {
        listener({
          db,
          authId: resultRecord.id,
          targetId,
          workspaceId,
          actorLabel: canonicalActorLabel,
          reason: input.reason.trim(),
        });
      } catch {
        // Never hide a committed revocation behind a secondary listener error.
      }
    }
  }

  return resultRecord;
}

/**
 * Authoritative pre-execution target authorisation gate.
 * Must pass BEFORE creating any assessment job, engine run, finding, or evidence row.
 */
function evaluateAuthorizationRecordRow(
  rawRow: Record<string, unknown>,
  target: { id: string; workspace_id: string; target_kind: TargetKind; authorization_state: string },
  input: { selectedEngines: string[]; requestedCategories?: string[] },
  nowMs: number,
): TargetExecutionDecision | null {
  const authId = String(rawRow.id);
  const authStatus = String(rawRow.authorization_status) as TargetAuthorizationStatus;
  const authClassification = String(rawRow.target_classification) as TargetKind;
  const revokedAt = rawRow.revoked_at ? String(rawRow.revoked_at) : null;
  const validFrom = String(rawRow.valid_from);
  const validUntil = rawRow.valid_until ? String(rawRow.valid_until) : null;
  const identityVerified = Boolean(rawRow.identity_verified);

  if (String(rawRow.workspace_id) !== target.workspace_id) {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'WORKSPACE_FORBIDDEN',
      message: 'Target authorization record workspace does not match target workspace.',
    };
  }
  if (authClassification !== target.target_kind) {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_CLASSIFICATION_MISMATCH',
      message: 'Target classification no longer matches the recorded authorization classification.',
    };
  }
  if (revokedAt || authStatus === 'revoked') {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_REVOKED',
      message: 'Target authorization record has been revoked.',
    };
  }
  if (authStatus === 'blocked') {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_BLOCKED',
      message: 'Target authorization record is blocked.',
    };
  }
  if (authStatus === 'expired') {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_EXPIRED',
      message: 'Target authorization record has expired.',
    };
  }
  if (authStatus !== 'approved') {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_PENDING',
      message: 'Target authorization has not been approved yet.',
    };
  }
  const validFromMs = parseStrictIsoTimestampMs(validFrom);
  if (validFromMs === null) {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_INVALID_TIMESTAMP',
      message: 'Target authorization valid_from timestamp is malformed (fail-closed).',
    };
  }
  if (validFromMs > nowMs) {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_NOT_YET_VALID',
      message: 'Target authorization validity window has not started yet.',
    };
  }
  if (validUntil !== null) {
    const validUntilMs = parseStrictIsoTimestampMs(validUntil);
    if (validUntilMs === null) {
      return {
        allowed: false,
        authorizationRecordId: authId,
        classification: target.target_kind,
        status: 403,
        code: 'TARGET_AUTH_INVALID_TIMESTAMP',
        message: 'Target authorization valid_until timestamp is malformed (fail-closed).',
      };
    }
    if (validUntilMs <= nowMs) {
      return {
        allowed: false,
        authorizationRecordId: authId,
        classification: target.target_kind,
        status: 403,
        code: 'TARGET_AUTH_EXPIRED',
        message: 'Target authorization validity window has expired.',
      };
    }
  }
  if (target.target_kind === 'authorised_external' && !identityVerified) {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_UNVERIFIED',
      message: 'External target authorization requires verified approving identity.',
    };
  }

  // Strict scope parsing: corrupted JSON or empty permittedEngines FAILS CLOSED.
  const parsedEngines = parseStrictJsonStringArray(rawRow.permitted_engines_json);
  if (!parsedEngines.ok || parsedEngines.values.length === 0) {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_SCOPE_VIOLATION',
      message: 'Target authorization permittedEngines scope is empty or invalid (fail-closed).',
    };
  }
  const allowedEngines = new Set(parsedEngines.values);
  if (input.selectedEngines.length === 0) {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_SCOPE_VIOLATION',
      message: 'At least one engine must be specified for scope validation.',
    };
  }
  const disallowedEngine = input.selectedEngines.find((eng) => !allowedEngines.has(eng));
  if (disallowedEngine) {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_SCOPE_VIOLATION',
      message: `Engine "${disallowedEngine}" is not permitted by this target's authorization scope.`,
    };
  }

  const parsedCategories = parseStrictJsonStringArray(rawRow.permitted_categories_json);
  if (!parsedCategories.ok) {
    return {
      allowed: false,
      authorizationRecordId: authId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_SCOPE_VIOLATION',
      message: 'Target authorization permittedCategories scope is corrupted (fail-closed).',
    };
  }
  if (parsedCategories.values.length > 0) {
    const requested = (input.requestedCategories ?? [])
      .map((c) => (typeof c === 'string' ? c.trim() : ''))
      .filter(Boolean);
    if (requested.length === 0) {
      return {
        allowed: false,
        authorizationRecordId: authId,
        classification: target.target_kind,
        status: 403,
        code: 'TARGET_SCOPE_VIOLATION',
        message: 'Target authorization restricts permitted categories, so requestedCategories cannot be empty.',
      };
    }
    const allowedCats = new Set(parsedCategories.values.map((c) => c.toLowerCase()));
    const disallowedCat = requested.find((c) => !allowedCats.has(c.toLowerCase()));
    if (disallowedCat) {
      return {
        allowed: false,
        authorizationRecordId: authId,
        classification: target.target_kind,
        status: 403,
        code: 'TARGET_SCOPE_VIOLATION',
        message: `Assessment category "${disallowedCat}" is not permitted by this target's authorization scope.`,
      };
    }
  }

  return null;
}

export function evaluateTargetExecutionAuthorization(
  db: DatabaseSync,
  config: ServerConfig,
  input: {
    targetId: string;
    workspaceId: string;
    selectedEngines: string[];
    requestedCategories?: string[];
    authorizationRecordId?: string | null;
    nowIso?: string;
  },
): TargetExecutionDecision {
  const target = db
    .prepare('SELECT id, workspace_id, target_kind, authorization_state FROM targets WHERE id = ?')
    .get(input.targetId) as
    | { id: string; workspace_id: string; target_kind: TargetKind; authorization_state: string }
    | undefined;

  if (!target) {
    return {
      allowed: false,
      authorizationRecordId: null,
      classification: 'blocked',
      status: 404,
      code: 'TARGET_NOT_FOUND',
      message: 'Target record not found.',
    };
  }

  if (target.workspace_id !== input.workspaceId) {
    return {
      allowed: false,
      authorizationRecordId: null,
      classification: target.target_kind,
      status: 403,
      code: 'WORKSPACE_FORBIDDEN',
      message: 'Target does not belong to the active workspace.',
    };
  }

  if (target.target_kind === 'blocked' || target.authorization_state === 'blocked') {
    return {
      allowed: false,
      authorizationRecordId: null,
      classification: 'blocked',
      status: 403,
      code: 'TARGET_BLOCKED',
      message: 'This target is classified as blocked and cannot be assessed.',
    };
  }

  if (target.authorization_state === 'revoked') {
    return {
      allowed: false,
      authorizationRecordId: null,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_REVOKED',
      message: 'Target authorization has been revoked.',
    };
  }

  if (target.authorization_state === 'expired') {
    return {
      allowed: false,
      authorizationRecordId: null,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_EXPIRED',
      message: 'Target authorization has expired.',
    };
  }

  const nowMs =
    input.nowIso !== undefined ? parseStrictIsoTimestampMs(input.nowIso) : Date.now();
  if (nowMs === null) {
    return {
      allowed: false,
      authorizationRecordId: null,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_INVALID_TIMESTAMP',
      message: 'Evaluation timestamp is malformed (fail-closed).',
    };
  }

  // If the caller pinned a specific authorization record (e.g. mid-job revalidation),
  // strictly verify that exact record still exists and remains valid.
  const authRow = input.authorizationRecordId
    ? (db
        .prepare('SELECT * FROM target_authorizations WHERE id = ? AND target_id = ?')
        .get(input.authorizationRecordId, target.id) as Record<string, unknown> | undefined)
    : (db
        .prepare(
          `SELECT * FROM target_authorizations
           WHERE target_id = ? AND workspace_id = ?
           ORDER BY created_at DESC, id DESC
           LIMIT 1`,
        )
        .get(target.id, target.workspace_id) as Record<string, unknown> | undefined);

  if (input.authorizationRecordId && !authRow) {
    return {
      allowed: false,
      authorizationRecordId: input.authorizationRecordId,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_MISSING',
      message: 'Bound target authorization record is no longer present.',
    };
  }

  // Bundled synthetic local_demo targets remain executable locally without external network calls,
  // unless an explicit authorization record exists (in which case status, expiry, and scope apply).
  if (target.target_kind === 'local_demo') {
    if (authRow) {
      const denial = evaluateAuthorizationRecordRow(authRow, target, input, nowMs);
      if (denial) return denial;
      return {
        allowed: true,
        authorizationRecordId: String(authRow.id),
        classification: 'local_demo',
        status: 200,
        code: 'ALLOWED_LOCAL_DEMO',
        message: 'Synthetic local demo target is permitted under its active authorization record.',
      };
    }
    return {
      allowed: true,
      authorizationRecordId: null,
      classification: 'local_demo',
      status: 200,
      code: 'ALLOWED_LOCAL_DEMO',
      message: 'Synthetic local demo target is permitted for local assessment.',
    };
  }

  // External targets remain strictly blocked whenever auth or external execution is disabled.
  if (target.target_kind === 'authorised_external') {
    if (!config.authConfigured || !config.externalAssessmentsPermitted) {
      return {
        allowed: false,
        authorizationRecordId: null,
        classification: 'authorised_external',
        status: 403,
        code: 'EXTERNAL_EXECUTION_BLOCKED',
        message:
          'External assessments are disabled until real user authentication and permission verification are configured. Recorded target authorization metadata alone does not grant execution permission.',
      };
    }
  }

  // Both local_owned and authorised_external require an active, approved, unexpired, unrevoked record.
  if (!authRow) {
    return {
      allowed: false,
      authorizationRecordId: null,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_MISSING',
      message: `No authorization record exists for ${target.target_kind} target "${target.id}".`,
    };
  }

  const denial = evaluateAuthorizationRecordRow(authRow, target, input, nowMs);
  if (denial) return denial;

  return {
    allowed: true,
    authorizationRecordId: String(authRow.id),
    classification: target.target_kind,
    status: 200,
    code: target.target_kind === 'local_owned' ? 'ALLOWED_LOCAL_OWNED' : 'ALLOWED_EXTERNAL_VERIFIED',
    message: 'Target authorization verified.',
  };
}
