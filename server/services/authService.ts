import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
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
import { appendServerAuditLog } from './jobManager';

export const SESSION_COOKIE_NAME = 'aegislab_session';
export const CSRF_HEADER_NAME = 'x-csrf-token';

export interface AuthSessionRecord {
  id: string;
  userId: string;
  activeWorkspaceId: string;
  csrfToken: string;
  authProvider: 'oidc' | 'dev_local';
  expiresAt: string;
  revokedAt: string | null;
  createdAt: string;
  lastSeenAt: string;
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
  },
): AuthUser {
  if (!isValidUserRole(input.globalRole)) {
    throw new AuthServiceError(400, 'INVALID_ROLE', 'Unsupported user role.');
  }
  const now = new Date().toISOString();
  const existing = db
    .prepare('SELECT id FROM auth_users WHERE subject = ?')
    .get(input.subject) as { id: string } | undefined;

  let userId: string;
  if (existing) {
    userId = existing.id;
    db.prepare(
      `UPDATE auth_users
       SET issuer = ?, email = ?, display_name = ?, global_role = ?, disabled = ?, updated_at = ?
       WHERE id = ?`,
    ).run(
      input.issuer,
      input.email.toLowerCase(),
      input.displayName,
      input.globalRole,
      input.disabled ? 1 : 0,
      now,
      userId,
    );
  } else {
    userId = `usr-${randomUUID().slice(0, 8)}`;
    db.prepare(
      `INSERT INTO auth_users (
         id, subject, issuer, email, display_name, global_role, disabled, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      userId,
      input.subject,
      input.issuer,
      input.email.toLowerCase(),
      input.displayName,
      input.globalRole,
      input.disabled ? 1 : 0,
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

export function createSession(
  db: DatabaseSync,
  config: ServerConfig,
  input: {
    userId: string;
    activeWorkspaceId: string;
    authProvider: 'oidc' | 'dev_local';
    ttlMinutesOverride?: number;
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
  const csrfToken = randomBytes(32).toString('hex');
  const id = `ses-${randomUUID().slice(0, 12)}`;
  const nowDate = new Date();
  const ttlMinutes = input.ttlMinutesOverride ?? config.sessionTtlMinutes;
  const expiresAt = new Date(nowDate.getTime() + ttlMinutes * 60 * 1000).toISOString();
  const createdAt = nowDate.toISOString();

  db.prepare(
    `INSERT INTO auth_sessions (
       id, user_id, active_workspace_id, token_hash, csrf_token, auth_provider,
       expires_at, revoked_at, created_at, last_seen_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
  ).run(
    id,
    user.id,
    input.activeWorkspaceId,
    tokenHash,
    csrfToken,
    input.authProvider,
    expiresAt,
    createdAt,
    createdAt,
  );

  appendServerAuditLog(db, {
    workspaceId: input.activeWorkspaceId,
    actor: `${user.globalRole}:${user.id}`,
    action: 'auth_session_created',
    resourceType: 'auth_session',
    resourceId: id,
    details: `Created ${input.authProvider} session for user ${user.id} in workspace ${input.activeWorkspaceId}.`,
  });

  return {
    session: {
      id,
      userId: user.id,
      activeWorkspaceId: input.activeWorkspaceId,
      csrfToken,
      authProvider: input.authProvider,
      expiresAt,
      revokedAt: null,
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
  | { status: 'invalid' | 'revoked' | 'expired' | 'user_disabled' };

export function getSessionByRawToken(
  db: DatabaseSync,
  rawToken: string,
  nowIso?: string,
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
  const now = nowIso ?? new Date().toISOString();
  if (String(row.expires_at) <= now) {
    return { status: 'expired' };
  }
  const user = getUserById(db, String(row.user_id));
  if (!user || user.disabled) {
    return { status: 'user_disabled' };
  }

  db.prepare('UPDATE auth_sessions SET last_seen_at = ? WHERE id = ?').run(now, String(row.id));

  return {
    status: 'ok',
    session: {
      id: String(row.id),
      userId: String(row.user_id),
      activeWorkspaceId: String(row.active_workspace_id),
      csrfToken: String(row.csrf_token),
      authProvider: String(row.auth_provider) as 'oidc' | 'dev_local',
      expiresAt: String(row.expires_at),
      revokedAt: null,
      createdAt: String(row.created_at),
      lastSeenAt: now,
    },
    user,
  };
}

export function revokeSession(
  db: DatabaseSync,
  sessionId: string,
  actorLabel: string,
): boolean {
  const existing = db
    .prepare('SELECT id, active_workspace_id, revoked_at FROM auth_sessions WHERE id = ?')
    .get(sessionId) as { id: string; active_workspace_id: string; revoked_at: string | null } | undefined;
  if (!existing) return false;
  if (!existing.revoked_at) {
    const now = new Date().toISOString();
    db.prepare('UPDATE auth_sessions SET revoked_at = ? WHERE id = ?').run(now, sessionId);
    appendServerAuditLog(db, {
      workspaceId: existing.active_workspace_id,
      actor: actorLabel,
      action: 'auth_logout',
      resourceType: 'auth_session',
      resourceId: sessionId,
      details: `Revoked active session on logout in workspace ${existing.active_workspace_id}.`,
    });
  }
  return true;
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
  appendServerAuditLog(db, {
    workspaceId: null,
    actor: `${input.actorUser.globalRole}:${input.actorUser.id}`,
    action: 'auth_user_role_updated',
    resourceType: 'auth_user',
    resourceId: target.id,
    details: `Changed global role of ${target.id} from ${target.globalRole} to ${input.nextRole} without altering workspace memberships.`,
  });
  return getUserById(db, target.id)!;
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
  const target = getUserById(db, input.targetUserId);
  if (!target) {
    throw new AuthServiceError(404, 'USER_NOT_FOUND', 'Target user not found.');
  }
  ensureWorkspaceMembership(db, {
    userId: target.id,
    workspaceId: input.workspaceId,
    role: input.role,
  });
  appendServerAuditLog(db, {
    workspaceId: input.workspaceId,
    actor: `${input.actorUser.globalRole}:${input.actorUser.id}`,
    action: 'workspace_membership_updated',
    resourceType: 'workspace_membership',
    resourceId: `${input.workspaceId}:${target.id}`,
    details: `Set workspace role of ${target.id} in ${input.workspaceId} to ${input.role}.`,
  });
  return getUserById(db, target.id)!;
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
  const workspaceId = input.workspaceId ?? 'ws-default';
  const normalizedEmail = input.email.trim().toLowerCase();
  const subject = `dev-local:${normalizedEmail}`;

  const existing = db
    .prepare('SELECT * FROM auth_users WHERE subject = ?')
    .get(subject) as Record<string, unknown> | undefined;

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
    if (!config.devAuthAllowedWorkspaceIds.includes(workspaceId)) {
      throw new AuthServiceError(
        403,
        'DEV_WORKSPACE_FORBIDDEN',
        'New development users cannot join arbitrary workspaces. Only allowlisted development workspaces are permitted.',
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
}

export interface OidcPkceRequest {
  authorizationEndpoint: string;
  state: string;
  nonce: string;
  codeVerifier: string;
  codeChallenge: string;
  redirectUri: string;
}

/**
 * Builds an OIDC Authorization Code + PKCE S256 initiation contract strictly when
 * OIDC environment configuration is complete. Returns null otherwise.
 * Never fabricates tokens or verifies external providers offline.
 */
export function buildOidcAuthorizationRequest(config: ServerConfig): OidcPkceRequest | null {
  if (!config.oidc.configured || !config.oidc.issuerUrl || !config.oidc.clientId || !config.oidc.redirectUri) {
    return null;
  }
  const state = randomBytes(24).toString('base64url');
  const nonce = randomBytes(24).toString('base64url');
  const codeVerifier = randomBytes(32).toString('base64url');
  const codeChallenge = createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');

  const url = new URL(`${config.oidc.issuerUrl.replace(/\/+$/, '')}/authorize`);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', config.oidc.clientId);
  url.searchParams.set('redirect_uri', config.oidc.redirectUri);
  url.searchParams.set('scope', 'openid profile email');
  url.searchParams.set('state', state);
  url.searchParams.set('nonce', nonce);
  url.searchParams.set('code_challenge', codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');

  return {
    authorizationEndpoint: url.toString(),
    state,
    nonce,
    codeVerifier,
    codeChallenge,
    redirectUri: config.oidc.redirectUri,
  };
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

