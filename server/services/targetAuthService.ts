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
import { appendServerAuditLog } from './jobManager';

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

function parseJsonArray(raw: unknown): string[] {
  if (typeof raw !== 'string') return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.map((v) => String(v)) : [];
  } catch {
    return [];
  }
}

function parseJsonObject(raw: unknown): Record<string, unknown> {
  if (typeof raw !== 'string') return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function mapTargetAuthRow(row: Record<string, unknown>): TargetAuthorizationRecord {
  const validUntil = row.valid_until ? String(row.valid_until) : null;
  const revokedAt = row.revoked_at ? String(row.revoked_at) : null;
  const nowIso = new Date().toISOString();
  const storedStatus = String(row.authorization_status) as TargetAuthorizationStatus;
  let effectiveStatus: TargetAuthorizationStatus = storedStatus;
  if (revokedAt) {
    effectiveStatus = 'revoked';
  } else if (storedStatus === 'approved' && validUntil && validUntil <= nowIso) {
    effectiveStatus = 'expired';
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
  const validFrom = input.validFrom ?? now;
  const validUntil = input.validUntil ?? null;

  if (Number.isNaN(Date.parse(validFrom))) {
    throw new TargetAuthError(400, 'INVALID_DATE', 'validFrom must be a valid ISO timestamp.');
  }
  if (validUntil !== null) {
    if (Number.isNaN(Date.parse(validUntil))) {
      throw new TargetAuthError(400, 'INVALID_DATE', 'validUntil must be a valid ISO timestamp.');
    }
    if (Date.parse(validUntil) <= Date.parse(validFrom)) {
      throw new TargetAuthError(
        400,
        'INVALID_VALIDITY_WINDOW',
        'validUntil must be strictly later than validFrom.',
      );
    }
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

  const permittedEngines = Array.from(
    new Set(input.permittedEngines && input.permittedEngines.length > 0 ? input.permittedEngines : ['native']),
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

  const id = `auth-${randomUUID().slice(0, 12)}`;
  const provenance = {
    createdBy: input.actorLabel,
    createdByUserId: input.actorUserId,
    targetClassification: target.target_kind,
    stage: '4b.1',
  };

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
    input.actorUserId,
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
  if (existing.targetClassification === 'blocked') {
    throw new TargetAuthError(403, 'TARGET_BLOCKED', 'Blocked targets cannot be approved for assessment.');
  }
  if (existing.revokedAt) {
    throw new TargetAuthError(409, 'TARGET_AUTH_REVOKED', 'Revoked authorizations cannot be re-approved; record a new authorization.');
  }
  const now = new Date().toISOString();
  if (existing.validUntil && existing.validUntil <= now) {
    throw new TargetAuthError(409, 'TARGET_AUTH_EXPIRED', 'Expired authorizations cannot be approved.');
  }

  let identityVerified = 0;
  let nextTargetState = 'local_owned_verified';

  if (existing.targetClassification === 'authorised_external') {
    if (input.actorUser.globalRole !== 'platform_admin') {
      throw new TargetAuthError(
        403,
        'FORBIDDEN',
        'Only platform administrators can approve external target authorizations.',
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
  } else if (existing.targetClassification === 'local_demo') {
    nextTargetState = 'local_demo_permitted';
  }

  const provenance = {
    ...existing.auditProvenance,
    approvedBy: `${input.actorUser.globalRole}:${input.actorUser.id}`,
    approvedByUserId: input.actorUser.id,
    approvedAuthProvider: input.authProvider,
    approvedAt: now,
  };

  db.prepare(
    `UPDATE target_authorizations
     SET authorization_status = 'approved',
         authorizing_user_id = ?,
         identity_verified = ?,
         approved_at = ?,
         audit_provenance_json = ?,
         updated_at = ?
     WHERE id = ?`,
  ).run(input.actorUser.id, identityVerified, now, JSON.stringify(provenance), now, existing.id);

  db.prepare('UPDATE targets SET authorization_state = ?, updated_at = ? WHERE id = ?').run(
    nextTargetState,
    now,
    existing.targetId,
  );

  appendServerAuditLog(db, {
    workspaceId: existing.workspaceId,
    actor: `${input.actorUser.globalRole}:${input.actorUser.id}`,
    action: 'target_authorization_approved',
    resourceType: 'target_authorization',
    resourceId: existing.id,
    details: `Approved authorization ${existing.id} for target ${existing.targetId} (identityVerified=${identityVerified}).`,
  });

  return getTargetAuthorizationById(db, existing.id)!;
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
  const now = new Date().toISOString();
  const provenance = {
    ...existing.auditProvenance,
    revokedBy: input.actorLabel,
    revokedByUserId: input.actorUserId,
    revocationReason: input.reason.trim(),
    revokedAt: now,
  };

  db.prepare(
    `UPDATE target_authorizations
     SET authorization_status = 'revoked',
         revoked_at = ?,
         revoked_by = ?,
         revocation_reason = ?,
         audit_provenance_json = ?,
         updated_at = ?
     WHERE id = ?`,
  ).run(now, input.actorLabel, input.reason.trim(), JSON.stringify(provenance), now, existing.id);

  db.prepare("UPDATE targets SET authorization_state = 'revoked', updated_at = ? WHERE id = ?").run(
    now,
    existing.targetId,
  );

  appendServerAuditLog(db, {
    workspaceId: existing.workspaceId,
    actor: input.actorLabel,
    action: 'target_authorization_revoked',
    resourceType: 'target_authorization',
    resourceId: existing.id,
    details: `Revoked authorization ${existing.id} for target ${existing.targetId}.`,
  });

  return getTargetAuthorizationById(db, existing.id)!;
}

/**
 * Authoritative pre-execution target authorisation gate.
 * Must pass BEFORE creating any assessment job, engine run, finding, or evidence row.
 */
export function evaluateTargetExecutionAuthorization(
  db: DatabaseSync,
  config: ServerConfig,
  input: {
    targetId: string;
    workspaceId: string;
    selectedEngines: string[];
    requestedCategories?: string[];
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

  const now = input.nowIso ?? new Date().toISOString();

  // Bundled synthetic local_demo targets remain executable locally without external network calls.
  if (target.target_kind === 'local_demo') {
    const authRecord = getLatestTargetAuthorization(db, target.id, target.workspace_id);
    if (authRecord && authRecord.revokedAt) {
      return {
        allowed: false,
        authorizationRecordId: authRecord.id,
        classification: 'local_demo',
        status: 403,
        code: 'TARGET_AUTH_REVOKED',
        message: 'Target authorization has been revoked.',
      };
    }
    return {
      allowed: true,
      authorizationRecordId: authRecord?.id ?? null,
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
  const latestAuth = getLatestTargetAuthorization(db, target.id, target.workspace_id);
  if (!latestAuth) {
    return {
      allowed: false,
      authorizationRecordId: null,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_MISSING',
      message: `No authorization record exists for ${target.target_kind} target "${target.id}".`,
    };
  }
  if (latestAuth.revokedAt || latestAuth.authorizationStatus === 'revoked') {
    return {
      allowed: false,
      authorizationRecordId: latestAuth.id,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_REVOKED',
      message: 'Target authorization record has been revoked.',
    };
  }
  if (latestAuth.authorizationStatus === 'blocked') {
    return {
      allowed: false,
      authorizationRecordId: latestAuth.id,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_BLOCKED',
      message: 'Target authorization record is blocked.',
    };
  }
  if (latestAuth.authorizationStatus !== 'approved') {
    return {
      allowed: false,
      authorizationRecordId: latestAuth.id,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_PENDING',
      message: 'Target authorization has not been approved yet.',
    };
  }
  if (latestAuth.validFrom > now) {
    return {
      allowed: false,
      authorizationRecordId: latestAuth.id,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_NOT_YET_VALID',
      message: 'Target authorization validity window has not started yet.',
    };
  }
  if (latestAuth.validUntil && latestAuth.validUntil <= now) {
    return {
      allowed: false,
      authorizationRecordId: latestAuth.id,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_EXPIRED',
      message: 'Target authorization validity window has expired.',
    };
  }
  if (target.target_kind === 'authorised_external' && !latestAuth.identityVerified) {
    return {
      allowed: false,
      authorizationRecordId: latestAuth.id,
      classification: target.target_kind,
      status: 403,
      code: 'TARGET_AUTH_UNVERIFIED',
      message: 'External target authorization requires verified approving identity.',
    };
  }

  // Scope enforcement: requested engines must be in permittedEngines.
  if (latestAuth.permittedEngines.length > 0) {
    const disallowedEngine = input.selectedEngines.find(
      (eng) => !latestAuth.permittedEngines.includes(eng as EngineId),
    );
    if (disallowedEngine) {
      return {
        allowed: false,
        authorizationRecordId: latestAuth.id,
        classification: target.target_kind,
        status: 403,
        code: 'TARGET_SCOPE_VIOLATION',
        message: `Engine "${disallowedEngine}" is not permitted by this target's authorization scope.`,
      };
    }
  }

  // Scope enforcement: if permittedCategories is restricted (non-empty), requested categories must match.
  if (latestAuth.permittedCategories.length > 0 && input.requestedCategories && input.requestedCategories.length > 0) {
    const allowedCats = new Set(latestAuth.permittedCategories.map((c) => c.toLowerCase()));
    const disallowedCat = input.requestedCategories.find((c) => !allowedCats.has(c.trim().toLowerCase()));
    if (disallowedCat) {
      return {
        allowed: false,
        authorizationRecordId: latestAuth.id,
        classification: target.target_kind,
        status: 403,
        code: 'TARGET_SCOPE_VIOLATION',
        message: `Assessment category "${disallowedCat}" is not permitted by this target's authorization scope.`,
      };
    }
  }

  return {
    allowed: true,
    authorizationRecordId: latestAuth.id,
    classification: target.target_kind,
    status: 200,
    code: target.target_kind === 'local_owned' ? 'ALLOWED_LOCAL_OWNED' : 'ALLOWED_EXTERNAL_VERIFIED',
    message: 'Target authorization verified.',
  };
}
