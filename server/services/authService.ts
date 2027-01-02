import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AuthMode, AuthStatusResponse, AuthUser } from '../../src/types/domain';
import {
  canAccessWorkspace,
  DEV_ALLOWED_ROLES,
  getEffectiveWorkspacePermissions,
  isValidUserRole,
  type UserRole,
} from '../../src/utils/authPolicy';
import { getAuthPostureLabel, type ServerConfig } from '../config';
import { withWriteTransaction } from '../db/tx';
import { appendServerAuditLog } from './jobManager';
import { normalizeIsoToUtc, parseStrictIsoTimestampMs } from './timestamp';

export const SESSION_COOKIE_NAME = 'aegislab_session';
export const CSRF_HEADER_NAME = 'x-csrf-token';

export interface AuthSessionRecord {
  id: string;
  userId: string;
  activeWorkspaceId: string;
  csrfToken: string;
  csrfTokenHash?: string;
  authProvider: 'oidc' | 'dev_local';
  expiresAt: string;
  idleExpiresAt: string | null;
  rotatedFromSessionId: string | null;
  revokedAt: string | null;
  revocationReason: string | null;
  createdAt: string;
  lastSeenAt: string;
}

export function hashClientMetadata(raw: string | null | undefined): string | null {
  if (!raw || !raw.trim()) return null;
  return createHash('sha256').update(raw.trim(), 'utf8').digest('hex').slice(0, 32);
}

export class AuthServiceError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function hashSessionToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

/**
 * Derives the per-session CSRF token from the opaque session token via HMAC-SHA256.
 * Never persisted in plaintext in SQLite; only its SHA-256 digest is stored at rest.
 */
export function deriveCsrfToken(rawSessionToken: string): string {
  return createHmac('sha256', rawSessionToken).update('aegislab-csrf-v1', 'utf8').digest('hex');
}

export function hashCsrfToken(csrfToken: string): string {
  return createHash('sha256').update(csrfToken, 'utf8').digest('hex');
}

export function safeTimingEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function getWorkspaceMembershipsForUser(
  db: DatabaseSync,
  userId: string,
): { workspaceIds: string[]; workspaceRoles: Record<string, UserRole> } {
  const rows = db
    .prepare(
      'SELECT workspace_id, role FROM workspace_memberships WHERE user_id = ? ORDER BY workspace_id ASC',
    )
    .all(userId) as Array<{ workspace_id: string; role: string }>;
  const workspaceIds: string[] = [];
  const workspaceRoles: Record<string, UserRole> = {};
  for (const row of rows) {
    const wsId = String(row.workspace_id);
    workspaceIds.push(wsId);
    workspaceRoles[wsId] = String(row.role) as UserRole;
  }
  return { workspaceIds, workspaceRoles };
}

function mapUserRow(db: DatabaseSync, row: Record<string, unknown>): AuthUser {
  const id = String(row.id);
  const { workspaceIds, workspaceRoles } = getWorkspaceMembershipsForUser(db, id);
  return {
    id,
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

export function getUserById(db: DatabaseSync, userId: string): AuthUser | null {
  const row = db
    .prepare('SELECT * FROM auth_users WHERE id = ?')
    .get(userId) as Record<string, unknown> | undefined;
  return row ? mapUserRow(db, row) : null;
}

export function listUsers(db: DatabaseSync): AuthUser[] {
  const rows = db
    .prepare('SELECT * FROM auth_users ORDER BY created_at DESC, email ASC')
    .all() as Array<Record<string, unknown>>;
  return rows.map((row) => mapUserRow(db, row));
}

export function ensureWorkspaceMembership(
  db: DatabaseSync,
  input: { userId: string; workspaceId: string; role: UserRole },
): void {
  const ws = db
    .prepare('SELECT id FROM workspaces WHERE id = ?')
    .get(input.workspaceId) as { id: string } | undefined;
  if (!ws) {
    throw new AuthServiceError(404, 'WORKSPACE_NOT_FOUND', `Workspace "${input.workspaceId}" does not exist.`);
  }
  const existing = db
    .prepare('SELECT id FROM workspace_memberships WHERE user_id = ? AND workspace_id = ?')
    .get(input.userId, input.workspaceId) as { id: string } | undefined;
  if (existing) {
    db.prepare('UPDATE workspace_memberships SET role = ? WHERE id = ?').run(input.role, existing.id);
    return;
  }
  db.prepare(
    `INSERT INTO workspace_memberships (id, user_id, workspace_id, role, created_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(`wm-${randomUUID().slice(0, 8)}`, input.userId, input.workspaceId, input.role, new Date().toISOString());
}

export function getUserByIssuerSubject(
  db: DatabaseSync,
  issuer: string,
  subject: string,
): AuthUser | null {
  const row = db
    .prepare('SELECT * FROM auth_users WHERE issuer = ? AND subject = ?')
    .get(issuer, subject) as Record<string, unknown> | undefined;
  return row ? mapUserRow(db, row) : null;
}

export function upsertUser(
  db: DatabaseSync,
  input: {
    subject: string;
    issuer: string;
    email: string;
    displayName: string;
    globalRole: UserRole;
    workspaceId?: string;
    disabled?: boolean;
    emailVerified?: boolean;
    lastLoginAt?: string | null;
  },
): AuthUser {
  if (!isValidUserRole(input.globalRole)) {
    throw new AuthServiceError(400, 'INVALID_ROLE', 'Unsupported user role.');
  }
  const normalizedIssuer = input.issuer.trim().replace(/\/+$/, '');
  const normalizedSubject = input.subject.trim();
  const normalizedEmail = input.email.trim().toLowerCase();
  const now = new Date().toISOString();
  const existing = db
    .prepare('SELECT id FROM auth_users WHERE issuer = ? AND subject = ?')
    .get(normalizedIssuer, normalizedSubject) as { id: string } | undefined;

  let userId: string;
  if (existing) {
    userId = existing.id;
    db.prepare(
      `UPDATE auth_users
       SET email = ?, display_name = ?, global_role = ?, disabled = ?, email_verified = ?,
           last_login_at = COALESCE(?, last_login_at), updated_at = ?
       WHERE id = ?`,
    ).run(
      normalizedEmail,
      input.displayName,
      input.globalRole,
      input.disabled ? 1 : 0,
      input.emailVerified ? 1 : 0,
      input.lastLoginAt ?? null,
      now,
      userId,
    );
  } else {
    userId = `usr-${randomUUID().slice(0, 8)}`;
    db.prepare(
      `INSERT INTO auth_users (
         id, subject, issuer, email, email_verified, display_name, global_role, disabled,
         last_login_at, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      userId,
      normalizedSubject,
      normalizedIssuer,
      normalizedEmail,
      input.emailVerified ? 1 : 0,
      input.displayName,
      input.globalRole,
      input.disabled ? 1 : 0,
      input.lastLoginAt ?? null,
      now,
      now,
    );
  }

  if (input.workspaceId) {
    ensureWorkspaceMembership(db, {
      userId,
      workspaceId: input.workspaceId,
      role: input.globalRole,
    });
  }

  return getUserById(db, userId)!;
}

/**
 * Resolves a verified OIDC identity strictly by (issuer, subject).
 * Never links accounts automatically by email. If a different (issuer, subject)
 * already owns the same email address, fails closed with 409 OIDC_ACCOUNT_COLLISION.
 */
export function resolveOidcUser(
  db: DatabaseSync,
  identity: {
    issuer: string;
    subject: string;
    email: string;
    emailVerified: true;
    displayName: string;
  },
): AuthUser {
  if (identity.emailVerified !== true) {
    throw new AuthServiceError(
      403,
      'OIDC_EMAIL_UNVERIFIED',
      'Email must be verified by the identity provider.',
    );
  }
  const normalizedIssuer = identity.issuer.trim().replace(/\/+$/, '');
  const normalizedSubject = identity.subject.trim();
  const normalizedEmail = identity.email.trim().toLowerCase();
  const now = new Date().toISOString();

  // F1: Execute lookup, email-collision guard, and insert atomically to eliminate TOCTOU races.
  return withWriteTransaction(db, () => {
    const existing = db
      .prepare('SELECT * FROM auth_users WHERE issuer = ? AND subject = ?')
      .get(normalizedIssuer, normalizedSubject) as Record<string, unknown> | undefined;

    if (existing) {
      if (Boolean(existing.disabled)) {
        throw new AuthServiceError(403, 'USER_DISABLED', 'User account is disabled.');
      }
      db.prepare(
        `UPDATE auth_users
         SET email = ?, email_verified = 1, display_name = ?, last_login_at = ?, updated_at = ?
         WHERE id = ?`,
      ).run(normalizedEmail, identity.displayName, now, now, String(existing.id));
      return getUserById(db, String(existing.id))!;
    }

    const emailCollision = db
      .prepare('SELECT id, issuer FROM auth_users WHERE LOWER(email) = ? LIMIT 1')
      .get(normalizedEmail) as { id: string; issuer: string } | undefined;
    if (emailCollision) {
      appendServerAuditLog(db, {
        workspaceId: null,
        actor: 'system:oidc-flow',
        action: 'oidc_account_collision_blocked',
        resourceType: 'auth_user',
        resourceId: emailCollision.id,
        details: 'Blocked unsafe automatic account linking for a different issuer/subject sharing an existing email.',
      });
      throw new AuthServiceError(
        409,
        'OIDC_ACCOUNT_COLLISION',
        'An account with this email already exists under a different identity provider subject. Automatic linking is disabled; contact a platform administrator.',
      );
    }

    const created = upsertUser(db, {
      issuer: normalizedIssuer,
      subject: normalizedSubject,
      email: normalizedEmail,
      displayName: identity.displayName,
      globalRole: 'readonly_auditor',
      emailVerified: true,
      lastLoginAt: now,
    });

    appendServerAuditLog(db, {
      workspaceId: null,
      actor: `oidc:${created.id}`,
      action: 'oidc_user_provisioned',
      resourceType: 'auth_user',
      resourceId: created.id,
      details: 'Provisioned new least-privilege readonly_auditor account from verified OIDC identity (awaiting explicit workspace membership).',
    });

    return created;
  });
}

export function createSession(
  db: DatabaseSync,
  config: ServerConfig,
  input: {
    userId: string;
    activeWorkspaceId: string;
    authProvider: 'oidc' | 'dev_local';
    ttlMinutesOverride?: number;
    idleTimeoutMinutesOverride?: number;
    expiresAtOverride?: string;
    idleExpiresAtOverride?: string;
    rotatedFromSessionId?: string | null;
    ipAddress?: string | null;
    userAgent?: string | null;
    nowIso?: string;
  },
): { session: AuthSessionRecord; rawToken: string; csrfToken: string; user: AuthUser } {
  const user = getUserById(db, input.userId);
  if (!user || user.disabled) {
    throw new AuthServiceError(403, 'USER_DISABLED', 'User account is disabled or unavailable.');
  }

  const ws = db
    .prepare('SELECT id FROM workspaces WHERE id = ?')
    .get(input.activeWorkspaceId) as { id: string } | undefined;
  if (!ws) {
    throw new AuthServiceError(404, 'WORKSPACE_NOT_FOUND', 'Requested workspace does not exist.');
  }

  if (!canAccessWorkspace(user, input.activeWorkspaceId)) {
    throw new AuthServiceError(
      403,
      'WORKSPACE_FORBIDDEN',
      'User does not hold membership in the requested active workspace.',
    );
  }

  const rawToken = randomBytes(32).toString('hex');
  const tokenHash = hashSessionToken(rawToken);
  const csrfToken = deriveCsrfToken(rawToken);
  const csrfTokenHash = hashCsrfToken(csrfToken);
  const id = `ses-${randomUUID().slice(0, 12)}`;
  const nowMs = input.nowIso !== undefined ? parseStrictIsoTimestampMs(input.nowIso) : Date.now();
  if (nowMs === null) {
    throw new AuthServiceError(400, 'INVALID_DATE', 'nowIso must be a valid ISO-8601 timestamp with timezone.');
  }
  const ttlMinutes = input.ttlMinutesOverride ?? config.sessionTtlMinutes;
  const idleMinutes = Math.min(
    ttlMinutes,
    input.idleTimeoutMinutesOverride ?? config.sessionIdleTimeoutMinutes ?? 30,
  );
  const expiresAt =
    input.expiresAtOverride !== undefined
      ? normalizeIsoToUtc(input.expiresAtOverride)
      : new Date(nowMs + ttlMinutes * 60 * 1000).toISOString();
  if (!expiresAt) {
    throw new AuthServiceError(400, 'INVALID_DATE', 'expiresAtOverride must be a valid ISO-8601 timestamp with timezone.');
  }
  const idleExpiresAt =
    input.idleExpiresAtOverride !== undefined
      ? normalizeIsoToUtc(input.idleExpiresAtOverride)
      : new Date(nowMs + idleMinutes * 60 * 1000).toISOString();
  if (!idleExpiresAt) {
    throw new AuthServiceError(400, 'INVALID_DATE', 'idleExpiresAtOverride must be a valid ISO-8601 timestamp with timezone.');
  }
  const createdAt = new Date(nowMs).toISOString();
  const ipHash = hashClientMetadata(input.ipAddress);
  const userAgentHash = hashClientMetadata(input.userAgent);
  const rotatedFromSessionId = input.rotatedFromSessionId ?? null;

  db.prepare(
    `INSERT INTO auth_sessions (
       id, user_id, active_workspace_id, token_hash, csrf_token, auth_provider,
       expires_at, idle_expires_at, rotated_from_session_id, revoked_at, revocation_reason,
       ip_hash, user_agent_hash, created_at, last_seen_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?)`,
  ).run(
    id,
    user.id,
    input.activeWorkspaceId,
    tokenHash,
    csrfTokenHash,
    input.authProvider,
    expiresAt,
    idleExpiresAt,
    rotatedFromSessionId,
    ipHash,
    userAgentHash,
    createdAt,
    createdAt,
  );

  appendServerAuditLog(db, {
    workspaceId: input.activeWorkspaceId,
    actor: `${user.globalRole}:${user.id}`,
    action: rotatedFromSessionId ? 'auth_session_rotated' : 'auth_session_created',
    resourceType: 'auth_session',
    resourceId: id,
    details: rotatedFromSessionId
      ? `Rotated ${input.authProvider} session from ${rotatedFromSessionId} for user ${user.id} in workspace ${input.activeWorkspaceId}.`
      : `Created ${input.authProvider} session for user ${user.id} in workspace ${input.activeWorkspaceId}.`,
  });

  return {
    session: {
      id,
      userId: user.id,
      activeWorkspaceId: input.activeWorkspaceId,
      csrfToken,
      csrfTokenHash,
      authProvider: input.authProvider,
      expiresAt,
      idleExpiresAt,
      rotatedFromSessionId,
      revokedAt: null,
      revocationReason: null,
      createdAt,
      lastSeenAt: createdAt,
    },
    rawToken,
    csrfToken,
    user,
  };
}

export type SessionLookupResult =
  | { status: 'ok'; session: AuthSessionRecord; user: AuthUser }
  | { status: 'invalid' | 'revoked' | 'expired' | 'idle_expired' | 'user_disabled' | 'membership_revoked' };

export function getSessionByRawToken(
  db: DatabaseSync,
  rawToken: string,
  nowIso?: string,
  idleTimeoutMinutes = 30,
  options?: { touch?: boolean },
): SessionLookupResult {
  if (!rawToken || rawToken.length < 16) {
    return { status: 'invalid' };
  }
  const tokenHash = hashSessionToken(rawToken);
  const row = db
    .prepare('SELECT * FROM auth_sessions WHERE token_hash = ?')
    .get(tokenHash) as Record<string, unknown> | undefined;
  if (!row) {
    return { status: 'invalid' };
  }
  if (row.revoked_at) {
    return { status: 'revoked' };
  }
  const nowMs = nowIso !== undefined ? parseStrictIsoTimestampMs(nowIso) : Date.now();
  if (nowMs === null) {
    return { status: 'invalid' };
  }
  const now = new Date(nowMs).toISOString();
  const expiresAt = String(row.expires_at);
  const absMs = parseStrictIsoTimestampMs(expiresAt);
  if (absMs === null || absMs <= nowMs) {
    return { status: 'expired' };
  }
  const storedIdleExpiresAt = row.idle_expires_at ? String(row.idle_expires_at) : null;
  if (storedIdleExpiresAt !== null) {
    const idleMs = parseStrictIsoTimestampMs(storedIdleExpiresAt);
    if (idleMs === null || idleMs <= nowMs) {
      return { status: 'idle_expired' };
    }
  }

  const user = getUserById(db, String(row.user_id));
  if (!user || user.disabled) {
    return { status: 'user_disabled' };
  }

  const activeWorkspaceId = String(row.active_workspace_id);
  if (!canAccessWorkspace(user, activeWorkspaceId)) {
    return { status: 'membership_revoked' };
  }

  const shouldTouch = options?.touch !== false;
  let nextIdleExpiresAt: string | null = storedIdleExpiresAt;
  let lastSeenAt = String(row.last_seen_at);

  if (shouldTouch) {
    const nextIdleMs = Math.min(absMs, nowMs + Math.max(1, idleTimeoutMinutes) * 60 * 1000);
    nextIdleExpiresAt = new Date(nextIdleMs).toISOString();
    const updateRes = db
      .prepare(
        'UPDATE auth_sessions SET last_seen_at = ?, idle_expires_at = ? WHERE id = ? AND revoked_at IS NULL',
      )
      .run(now, nextIdleExpiresAt, String(row.id));
    if (Number(updateRes.changes ?? 0) !== 1) {
      return { status: 'revoked' };
    }
    lastSeenAt = now;
  }

  return {
    status: 'ok',
    session: {
      id: String(row.id),
      userId: String(row.user_id),
      activeWorkspaceId,
      csrfToken: deriveCsrfToken(rawToken),
      csrfTokenHash: String(row.csrf_token),
      authProvider: String(row.auth_provider) as 'oidc' | 'dev_local',
      expiresAt,
      idleExpiresAt: nextIdleExpiresAt,
      rotatedFromSessionId: row.rotated_from_session_id ? String(row.rotated_from_session_id) : null,
      revokedAt: null,
      revocationReason: null,
      createdAt: String(row.created_at),
      lastSeenAt,
    },
    user,
  };
}

export function touchSessionActivity(
  db: DatabaseSync,
  sessionId: string,
  idleTimeoutMinutes = 30,
  nowIso?: string,
):
  | { ok: true; lastSeenAt: string; idleExpiresAt: string }
  | { ok: false; status: 'invalid' | 'revoked' | 'expired' | 'idle_expired' } {
  const row = db
    .prepare('SELECT id, expires_at, idle_expires_at, revoked_at FROM auth_sessions WHERE id = ?')
    .get(sessionId) as
    | { id: string; expires_at: string; idle_expires_at: string | null; revoked_at: string | null }
    | undefined;
  if (!row) return { ok: false, status: 'invalid' };
  if (row.revoked_at) return { ok: false, status: 'revoked' };

  const nowMs = nowIso !== undefined ? parseStrictIsoTimestampMs(nowIso) : Date.now();
  if (nowMs === null) return { ok: false, status: 'invalid' };

  const absMs = parseStrictIsoTimestampMs(row.expires_at);
  if (absMs === null || absMs <= nowMs) return { ok: false, status: 'expired' };

  if (row.idle_expires_at) {
    const idleMs = parseStrictIsoTimestampMs(row.idle_expires_at);
    if (idleMs === null || idleMs <= nowMs) return { ok: false, status: 'idle_expired' };
  }

  const lastSeenAt = new Date(nowMs).toISOString();
  const nextIdleMs = Math.min(absMs, nowMs + Math.max(1, idleTimeoutMinutes) * 60 * 1000);
  const idleExpiresAt = new Date(nextIdleMs).toISOString();

  const updateRes = db
    .prepare(
      'UPDATE auth_sessions SET last_seen_at = ?, idle_expires_at = ? WHERE id = ? AND revoked_at IS NULL',
    )
    .run(lastSeenAt, idleExpiresAt, sessionId);
  if (Number(updateRes.changes ?? 0) !== 1) {
    return { ok: false, status: 'revoked' };
  }
  return { ok: true, lastSeenAt, idleExpiresAt };
}

export function revokeSession(
  db: DatabaseSync,
  sessionId: string,
  actorLabel: string,
  reason = 'logout',
): boolean {
  const existing = db
    .prepare('SELECT id, active_workspace_id, revoked_at FROM auth_sessions WHERE id = ?')
    .get(sessionId) as { id: string; active_workspace_id: string; revoked_at: string | null } | undefined;
  if (!existing) return false;
  const now = new Date().toISOString();
  const updateRes = db
    .prepare(
      'UPDATE auth_sessions SET revoked_at = ?, revocation_reason = ? WHERE id = ? AND revoked_at IS NULL',
    )
    .run(now, reason, sessionId);
  if (Number(updateRes.changes ?? 0) === 1) {
    appendServerAuditLog(db, {
      workspaceId: existing.active_workspace_id,
      actor: actorLabel,
      action: reason === 'logout' ? 'auth_logout' : 'auth_session_revoked',
      resourceType: 'auth_session',
      resourceId: sessionId,
      details: `Revoked session (${reason}) in workspace ${existing.active_workspace_id}.`,
    });
  }
  return true;
}

export function revokeAllSessionsForUser(
  db: DatabaseSync,
  userId: string,
  actorLabel: string,
  reason: string,
): number {
  const now = new Date().toISOString();
  const result = db
    .prepare(
      'UPDATE auth_sessions SET revoked_at = ?, revocation_reason = ? WHERE user_id = ? AND revoked_at IS NULL',
    )
    .run(now, reason, userId);
  const count = Number(result.changes ?? 0);
  if (count > 0) {
    appendServerAuditLog(db, {
      workspaceId: null,
      actor: actorLabel,
      action: 'auth_sessions_mass_revoked',
      resourceType: 'auth_user',
      resourceId: userId,
      details: `Revoked ${count} active session(s) for user ${userId} (reason=${reason}).`,
    });
  }
  return count;
}

export function rotateSession(
  db: DatabaseSync,
  config: ServerConfig,
  input: {
    previousSession: AuthSessionRecord;
    nextWorkspaceId?: string;
    ipAddress?: string | null;
    userAgent?: string | null;
    actorLabel?: string;
    nowIso?: string;
  },
): { session: AuthSessionRecord; rawToken: string; csrfToken: string; user: AuthUser } {
  const targetWorkspaceId = (input.nextWorkspaceId ?? input.previousSession.activeWorkspaceId).trim();
  const actor = input.actorLabel ?? `user:${input.previousSession.userId}`;

  return withWriteTransaction(db, () => {
    const nowMs = input.nowIso !== undefined ? parseStrictIsoTimestampMs(input.nowIso) : Date.now();
    if (nowMs === null) {
      throw new AuthServiceError(400, 'INVALID_DATE', 'nowIso must be a valid ISO-8601 timestamp with timezone.');
    }
    const nowIso = new Date(nowMs).toISOString();

    const prevRow = db
      .prepare('SELECT * FROM auth_sessions WHERE id = ?')
      .get(input.previousSession.id) as Record<string, unknown> | undefined;
    if (!prevRow || String(prevRow.user_id) !== input.previousSession.userId) {
      throw new AuthServiceError(401, 'INVALID_SESSION', 'Session is no longer valid.');
    }
    if (prevRow.revoked_at) {
      throw new AuthServiceError(401, 'SESSION_ALREADY_ROTATED', 'Session has already been rotated or revoked.');
    }
    const prevExpiresAt = String(prevRow.expires_at);
    const prevAbsMs = parseStrictIsoTimestampMs(prevExpiresAt);
    if (prevAbsMs === null || prevAbsMs <= nowMs) {
      throw new AuthServiceError(401, 'SESSION_EXPIRED', 'Session has expired.');
    }
    const prevIdleExpiresAt = prevRow.idle_expires_at ? String(prevRow.idle_expires_at) : null;
    const prevIdleMs = prevIdleExpiresAt !== null ? parseStrictIsoTimestampMs(prevIdleExpiresAt) : null;
    if (prevIdleExpiresAt !== null && (prevIdleMs === null || prevIdleMs <= nowMs)) {
      throw new AuthServiceError(401, 'SESSION_EXPIRED', 'Session timed out due to inactivity.');
    }

    const revokeRes = db
      .prepare(
        `UPDATE auth_sessions
         SET revoked_at = ?, revocation_reason = 'rotated'
         WHERE id = ? AND revoked_at IS NULL`,
      )
      .run(nowIso, input.previousSession.id);
    if (Number(revokeRes.changes ?? 0) !== 1) {
      throw new AuthServiceError(401, 'SESSION_ALREADY_ROTATED', 'Session has already been rotated or revoked.');
    }

    appendServerAuditLog(db, {
      workspaceId: String(prevRow.active_workspace_id),
      actor,
      action: 'auth_session_revoked',
      resourceType: 'auth_session',
      resourceId: input.previousSession.id,
      details: `Revoked session (rotated) in workspace ${String(prevRow.active_workspace_id)}.`,
    });

    const configuredAbsMs = nowMs + config.sessionTtlMinutes * 60 * 1000;
    const clampedAbsMs = Math.min(prevAbsMs, configuredAbsMs);
    const configuredIdleMs = nowMs + Math.max(1, config.sessionIdleTimeoutMinutes ?? 30) * 60 * 1000;
    const effectivePrevIdleMs = prevIdleMs ?? configuredIdleMs;
    const clampedIdleMs = Math.min(clampedAbsMs, effectivePrevIdleMs, configuredIdleMs);

    return createSession(db, config, {
      userId: String(prevRow.user_id),
      activeWorkspaceId: targetWorkspaceId,
      authProvider: String(prevRow.auth_provider) as 'oidc' | 'dev_local',
      rotatedFromSessionId: input.previousSession.id,
      expiresAtOverride: new Date(clampedAbsMs).toISOString(),
      idleExpiresAtOverride: new Date(clampedIdleMs).toISOString(),
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      nowIso,
    });
  });
}

export function switchSessionWorkspace(
  db: DatabaseSync,
  config: ServerConfig,
  input: {
    session: AuthSessionRecord;
    user: AuthUser;
    workspaceId: string;
    ipAddress?: string | null;
    userAgent?: string | null;
  },
) {
  const wsId = input.workspaceId.trim();
  if (!wsId) {
    throw new AuthServiceError(400, 'WORKSPACE_REQUIRED', 'workspaceId is required.');
  }
  return withWriteTransaction(db, () => {
    const freshUser = getUserById(db, input.user.id);
    if (!freshUser || freshUser.disabled) {
      throw new AuthServiceError(403, 'USER_DISABLED', 'User account is disabled or unavailable.');
    }
    if (!canAccessWorkspace(freshUser, wsId)) {
      throw new AuthServiceError(
        403,
        'WORKSPACE_FORBIDDEN',
        'User does not hold verified membership in the requested workspace.',
      );
    }
    return rotateSession(db, config, {
      previousSession: input.session,
      nextWorkspaceId: wsId,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      actorLabel: `${freshUser.globalRole}:${freshUser.id}`,
    });
  });
}

export function updateUserRole(
  db: DatabaseSync,
  input: {
    actorUser: AuthUser;
    targetUserId: string;
    nextRole: UserRole;
  },
): AuthUser {
  if (!isValidUserRole(input.nextRole)) {
    throw new AuthServiceError(400, 'INVALID_ROLE', 'Unsupported user role.');
  }
  if (input.actorUser.globalRole !== 'platform_admin') {
    throw new AuthServiceError(403, 'FORBIDDEN', 'Only platform administrators can change user roles.');
  }
  if (input.actorUser.id === input.targetUserId) {
    throw new AuthServiceError(
      403,
      'SELF_ROLE_CHANGE_FORBIDDEN',
      'Users cannot modify their own role. Ask another platform administrator.',
    );
  }
  return withWriteTransaction(db, () => {
    const target = getUserById(db, input.targetUserId);
    if (!target) {
      throw new AuthServiceError(404, 'USER_NOT_FOUND', 'Target user not found.');
    }
    const now = new Date().toISOString();
    // Change ONLY the user's global role; never silently overwrite workspace-specific membership roles.
    db.prepare('UPDATE auth_users SET global_role = ?, updated_at = ? WHERE id = ?').run(
      input.nextRole,
      now,
      target.id,
    );
    // Revoke existing sessions on privilege change so the next request re-authenticates cleanly.
    revokeAllSessionsForUser(
      db,
      target.id,
      `${input.actorUser.globalRole}:${input.actorUser.id}`,
      'global_role_changed',
    );
    appendServerAuditLog(db, {
      workspaceId: null,
      actor: `${input.actorUser.globalRole}:${input.actorUser.id}`,
      action: 'auth_user_role_updated',
      resourceType: 'auth_user',
      resourceId: target.id,
      details: `Changed global role of ${target.id} from ${target.globalRole} to ${input.nextRole} without altering workspace memberships.`,
    });
    return getUserById(db, target.id)!;
  });
}

export function setUserDisabled(
  db: DatabaseSync,
  input: {
    actorUser: AuthUser;
    targetUserId: string;
    disabled: boolean;
  },
): AuthUser {
  if (input.actorUser.globalRole !== 'platform_admin') {
    throw new AuthServiceError(403, 'FORBIDDEN', 'Only platform administrators can enable or disable users.');
  }
  if (input.actorUser.id === input.targetUserId && input.disabled) {
    throw new AuthServiceError(
      403,
      'SELF_DISABLE_FORBIDDEN',
      'Users cannot disable their own account.',
    );
  }
  return withWriteTransaction(db, () => {
    const target = getUserById(db, input.targetUserId);
    if (!target) {
      throw new AuthServiceError(404, 'USER_NOT_FOUND', 'Target user not found.');
    }
    const now = new Date().toISOString();
    db.prepare('UPDATE auth_users SET disabled = ?, updated_at = ? WHERE id = ?').run(
      input.disabled ? 1 : 0,
      now,
      target.id,
    );
    if (input.disabled) {
      revokeAllSessionsForUser(
        db,
        target.id,
        `${input.actorUser.globalRole}:${input.actorUser.id}`,
        'user_disabled',
      );
    }
    appendServerAuditLog(db, {
      workspaceId: null,
      actor: `${input.actorUser.globalRole}:${input.actorUser.id}`,
      action: input.disabled ? 'auth_user_disabled' : 'auth_user_enabled',
      resourceType: 'auth_user',
      resourceId: target.id,
      details: `${input.disabled ? 'Disabled' : 'Enabled'} user account ${target.id}.`,
    });
    return getUserById(db, target.id)!;
  });
}

export function setWorkspaceMembershipRole(
  db: DatabaseSync,
  input: {
    actorUser: AuthUser;
    workspaceId: string;
    targetUserId: string;
    role: UserRole;
  },
): AuthUser {
  if (!isValidUserRole(input.role)) {
    throw new AuthServiceError(400, 'INVALID_ROLE', 'Unsupported workspace role.');
  }
  if (input.actorUser.globalRole !== 'platform_admin') {
    throw new AuthServiceError(
      403,
      'FORBIDDEN',
      'Only platform administrators can manage workspace memberships.',
    );
  }
  if (input.actorUser.id === input.targetUserId) {
    throw new AuthServiceError(
      403,
      'SELF_ROLE_CHANGE_FORBIDDEN',
      'Users cannot modify their own workspace membership role.',
    );
  }
  return withWriteTransaction(db, () => {
    const target = getUserById(db, input.targetUserId);
    if (!target) {
      throw new AuthServiceError(404, 'USER_NOT_FOUND', 'Target user not found.');
    }
    ensureWorkspaceMembership(db, {
      userId: target.id,
      workspaceId: input.workspaceId,
      role: input.role,
    });
    revokeAllSessionsForUser(
      db,
      target.id,
      `${input.actorUser.globalRole}:${input.actorUser.id}`,
      'workspace_role_changed',
    );
    appendServerAuditLog(db, {
      workspaceId: input.workspaceId,
      actor: `${input.actorUser.globalRole}:${input.actorUser.id}`,
      action: 'workspace_membership_updated',
      resourceType: 'workspace_membership',
      resourceId: `${input.workspaceId}:${target.id}`,
      details: `Set workspace role of ${target.id} in ${input.workspaceId} to ${input.role}.`,
    });
    return getUserById(db, target.id)!;
  });
}

export function removeWorkspaceMembership(
  db: DatabaseSync,
  input: {
    actorUser: AuthUser;
    workspaceId: string;
    targetUserId: string;
  },
): AuthUser {
  if (input.actorUser.globalRole !== 'platform_admin') {
    throw new AuthServiceError(
      403,
      'FORBIDDEN',
      'Only platform administrators can remove workspace memberships.',
    );
  }
  return withWriteTransaction(db, () => {
    const target = getUserById(db, input.targetUserId);
    if (!target) {
      throw new AuthServiceError(404, 'USER_NOT_FOUND', 'Target user not found.');
    }
    db.prepare('DELETE FROM workspace_memberships WHERE user_id = ? AND workspace_id = ?').run(
      target.id,
      input.workspaceId,
    );
    revokeAllSessionsForUser(
      db,
      target.id,
      `${input.actorUser.globalRole}:${input.actorUser.id}`,
      'workspace_membership_revoked',
    );
    appendServerAuditLog(db, {
      workspaceId: input.workspaceId,
      actor: `${input.actorUser.globalRole}:${input.actorUser.id}`,
      action: 'workspace_membership_removed',
      resourceType: 'workspace_membership',
      resourceId: `${input.workspaceId}:${target.id}`,
      details: `Removed membership of ${target.id} from workspace ${input.workspaceId}.`,
    });
    return getUserById(db, target.id)!;
  });
}

/**
 * Strictly development-only local session creator.
 * Hard-fails in production or whenever ENABLE_DEV_AUTH !== 'true'.
 * Never grants platform_admin and never silently escalates an existing user's role.
 * Never marks auth.configured = true or permits external execution.
 */
export function createDevLocalSession(
  db: DatabaseSync,
  config: ServerConfig,
  input: {
    email: string;
    displayName: string;
    role: UserRole;
    workspaceId?: string;
  },
) {
  if (config.isProduction || process.env.NODE_ENV === 'production' || !config.devAuthEnabled) {
    throw new AuthServiceError(
      403,
      'DEV_AUTH_DISABLED',
      'Development-only local sessions are disabled. Configure a real OIDC identity provider.',
    );
  }
  if (!DEV_ALLOWED_ROLES.includes(input.role)) {
    throw new AuthServiceError(
      403,
      'DEV_ROLE_FORBIDDEN',
      'Development sessions cannot grant platform_admin privileges.',
    );
  }
  const workspaceId = (input.workspaceId ?? 'ws-default').trim();
  if (!workspaceId || !config.devAuthAllowedWorkspaceIds.includes(workspaceId)) {
    throw new AuthServiceError(
      403,
      'DEV_WORKSPACE_FORBIDDEN',
      'Development users cannot access workspaces outside DEV_AUTH_ALLOWED_WORKSPACES.',
    );
  }
  const normalizedEmail = input.email.trim().toLowerCase();
  const subject = `dev-local:${normalizedEmail}`;

  return withWriteTransaction(db, () => {
    const existing = db
      .prepare('SELECT * FROM auth_users WHERE issuer = ? AND subject = ?')
      .get('urn:aegislab:dev-local', subject) as Record<string, unknown> | undefined;

    let user: AuthUser;
    if (existing) {
      const existingRole = String(existing.global_role) as UserRole;
      if (Boolean(existing.disabled)) {
        throw new AuthServiceError(403, 'USER_DISABLED', 'User account is disabled.');
      }
      if (existingRole !== input.role) {
        throw new AuthServiceError(
          403,
          'DEV_ROLE_ESCALATION_FORBIDDEN',
          'Existing user roles cannot be changed via development sign-in.',
        );
      }
      const existingUser = mapUserRow(db, existing);
      if (!existingUser.workspaceIds.includes(workspaceId)) {
        throw new AuthServiceError(
          403,
          'WORKSPACE_FORBIDDEN',
          'Existing user does not hold membership in the requested workspace.',
        );
      }
      const existingWorkspaceRole = existingUser.workspaceRoles?.[workspaceId];
      if (!existingWorkspaceRole || existingWorkspaceRole !== input.role) {
        throw new AuthServiceError(
          403,
          'DEV_ROLE_ESCALATION_FORBIDDEN',
          'Requested role does not match the existing user\'s membership role in this workspace.',
        );
      }
      user = existingUser;
    } else {
      const emailCollision = db
        .prepare('SELECT id, issuer FROM auth_users WHERE LOWER(email) = ? LIMIT 1')
        .get(normalizedEmail) as { id: string; issuer: string } | undefined;
      if (emailCollision) {
        appendServerAuditLog(db, {
          workspaceId,
          actor: 'system:dev-auth',
          action: 'dev_account_collision_blocked',
          resourceType: 'auth_user',
          resourceId: emailCollision.id,
          details: 'Blocked development sign-in because an account with this email already exists under another issuer/subject.',
        });
        throw new AuthServiceError(
          409,
          'ACCOUNT_COLLISION',
          'An account with this email already exists under a different identity provider subject.',
        );
      }
      const ws = db
        .prepare('SELECT id FROM workspaces WHERE id = ?')
        .get(workspaceId) as { id: string } | undefined;
      if (!ws) {
        throw new AuthServiceError(404, 'WORKSPACE_NOT_FOUND', 'Requested workspace does not exist.');
      }
      user = upsertUser(db, {
        subject,
        issuer: 'urn:aegislab:dev-local',
        email: normalizedEmail,
        displayName: input.displayName.trim(),
        globalRole: input.role,
        workspaceId,
      });
    }

    return createSession(db, config, {
      userId: user.id,
      activeWorkspaceId: workspaceId,
      authProvider: 'dev_local',
    });
  });
}

export function getAuthStatusSnapshot(
  config: ServerConfig,
  context: {
    authenticated: boolean;
    user: AuthUser | null;
    session: AuthSessionRecord | null;
    activeWorkspaceId: string | null;
  },
): AuthStatusResponse {
  let mode: AuthMode = getAuthPostureLabel(config) as AuthMode;
  if (context.authenticated && context.session) {
    mode = context.session.authProvider === 'oidc' ? 'oidc_session' : 'dev_local_session';
  }

  return {
    configured: config.authConfigured,
    verified: false,
    enforced: config.authEnforced,
    oidcConfigured: config.oidc.configured,
    devAuthEnabled: config.devAuthEnabled,
    externalAssessmentsPermitted: config.externalAssessmentsPermitted,
    mode,
    authenticated: context.authenticated,
    activeWorkspaceId: context.activeWorkspaceId,
    permissions: context.user
      ? getEffectiveWorkspacePermissions(context.user, context.activeWorkspaceId)
      : [],
    user: context.user,
    csrfToken: context.authenticated && context.session ? context.session.csrfToken : null,
    webhook: {
      enabled: config.webhook.enabled,
      configured: config.webhook.configured,
      maxSkewSeconds: config.webhook.maxSkewSeconds,
      maxPayloadBytes: config.webhook.maxPayloadBytes,
    },
  };
}

