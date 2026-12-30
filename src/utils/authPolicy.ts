export type UserRole =
  | 'platform_admin'
  | 'security_analyst'
  | 'researcher'
  | 'developer'
  | 'readonly_auditor';

export type Permission =
  | 'users:admin'
  | 'workspaces:admin'
  | 'targets:read'
  | 'targets:manage'
  | 'assessments:read'
  | 'assessments:create'
  | 'assessments:cancel'
  | 'findings:read'
  | 'findings:triage'
  | 'remediations:read'
  | 'remediations:manage'
  | 'sentinel:read'
  | 'sentinel:manage'
  | 'research:read'
  | 'research:manage'
  | 'cicd:read'
  | 'cicd:manage'
  | 'governance:read'
  | 'governance:manage'
  | 'reports:read'
  | 'reports:export'
  | 'audit:read';

export const USER_ROLES: UserRole[] = [
  'platform_admin',
  'security_analyst',
  'researcher',
  'developer',
  'readonly_auditor',
];

export const ALL_PERMISSIONS: Permission[] = [
  'users:admin',
  'workspaces:admin',
  'targets:read',
  'targets:manage',
  'assessments:read',
  'assessments:create',
  'assessments:cancel',
  'findings:read',
  'findings:triage',
  'remediations:read',
  'remediations:manage',
  'sentinel:read',
  'sentinel:manage',
  'research:read',
  'research:manage',
  'cicd:read',
  'cicd:manage',
  'governance:read',
  'governance:manage',
  'reports:read',
  'reports:export',
  'audit:read',
];

export const ROLE_LABELS: Record<UserRole, string> = {
  platform_admin: 'Platform Admin',
  security_analyst: 'Security Analyst',
  researcher: 'Researcher',
  developer: 'Developer',
  readonly_auditor: 'Read-Only Auditor',
};

export const ROLE_DESCRIPTIONS: Record<UserRole, string> = {
  platform_admin: 'Full administrative control including user roles, workspaces, targets, and security workflows.',
  security_analyst: 'Triages findings, manages remediations, runs assessments, handles Sentinel cases, and reviews governance.',
  researcher: 'Creates research experiments, links assessment jobs, and reviews findings and reports.',
  developer: 'Manages CI/CD policies, views findings and remediations, updates assigned remediation notes, and exports reports.',
  readonly_auditor: 'Read-only access to findings, remediations, governance controls, reports, and append-only audit logs.',
};

export const ROLE_PERMISSIONS: Record<UserRole, readonly Permission[]> = {
  platform_admin: ALL_PERMISSIONS,
  security_analyst: [
    'targets:read',
    'targets:manage',
    'assessments:read',
    'assessments:create',
    'assessments:cancel',
    'findings:read',
    'findings:triage',
    'remediations:read',
    'remediations:manage',
    'sentinel:read',
    'sentinel:manage',
    'research:read',
    'cicd:read',
    'cicd:manage',
    'governance:read',
    'governance:manage',
    'reports:read',
    'reports:export',
    'audit:read',
  ],
  researcher: [
    'targets:read',
    'assessments:read',
    'assessments:create',
    'findings:read',
    'remediations:read',
    'sentinel:read',
    'research:read',
    'research:manage',
    'cicd:read',
    'governance:read',
    'reports:read',
    'reports:export',
  ],
  developer: [
    'targets:read',
    'assessments:read',
    'findings:read',
    'remediations:read',
    'remediations:manage',
    'sentinel:read',
    'research:read',
    'cicd:read',
    'cicd:manage',
    'governance:read',
    'reports:read',
    'reports:export',
  ],
  readonly_auditor: [
    'targets:read',
    'assessments:read',
    'findings:read',
    'remediations:read',
    'sentinel:read',
    'research:read',
    'cicd:read',
    'governance:read',
    'reports:read',
    'audit:read',
  ],
};

export function isValidUserRole(value: unknown): value is UserRole {
  return typeof value === 'string' && USER_ROLES.includes(value as UserRole);
}

export function getPermissionsForRole(role: UserRole | null | undefined): Permission[] {
  if (!role || !isValidUserRole(role)) return [];
  return [...ROLE_PERMISSIONS[role]];
}

/**
 * Fails closed whenever the role is missing, unrecognized, or lacks the permission.
 */
export function hasPermission(
  role: UserRole | null | undefined,
  permission: Permission,
): boolean {
  if (!role || !isValidUserRole(role)) return false;
  return ROLE_PERMISSIONS[role].includes(permission);
}

export const GLOBAL_ONLY_PERMISSIONS: readonly Permission[] = [
  'users:admin',
  'workspaces:admin',
];

export const DEV_ALLOWED_ROLES: readonly UserRole[] = [
  'security_analyst',
  'researcher',
  'developer',
  'readonly_auditor',
];

export interface WorkspaceAccessSubject {
  globalRole: UserRole;
  workspaceIds: string[];
  workspaceRoles?: Record<string, UserRole>;
}

/**
 * Checks whether an authenticated user may access a specific workspace.
 * Platform admins have access across workspaces; all other roles require explicit membership.
 * Fails closed if subject or workspaceId is missing.
 */
export function canAccessWorkspace(
  subject: WorkspaceAccessSubject | null | undefined,
  workspaceId: string | null | undefined,
): boolean {
  if (!subject || !workspaceId || !isValidUserRole(subject.globalRole)) return false;
  if (subject.globalRole === 'platform_admin') return true;
  if (subject.workspaceRoles && Object.prototype.hasOwnProperty.call(subject.workspaceRoles, workspaceId)) {
    return subject.workspaceIds.includes(workspaceId) && isValidUserRole(subject.workspaceRoles[workspaceId]);
  }
  return subject.workspaceIds.includes(workspaceId);
}

/**
 * Global governance control administration (creating/editing/reviewing shared controls)
 * is strictly restricted to global platform administrators.
 * Workspace-scoped governance:manage grants only workspace-scoped evidence linkage.
 */
export function canAdministerGlobalGovernance(
  subject: WorkspaceAccessSubject | null | undefined,
): boolean {
  if (!subject || !isValidUserRole(subject.globalRole)) return false;
  return subject.globalRole === 'platform_admin';
}

/**
 * Resolves the effective role for a user inside a specific workspace.
 * Global platform_admin retains platform_admin across all workspaces;
 * all other users must hold an explicit membership in the target workspace.
 */
export function getEffectiveWorkspaceRole(
  subject: WorkspaceAccessSubject | null | undefined,
  workspaceId: string | null | undefined,
): UserRole | null {
  if (!subject || !workspaceId || !isValidUserRole(subject.globalRole)) return null;
  if (subject.globalRole === 'platform_admin') return 'platform_admin';
  if (subject.workspaceRoles) {
    if (!subject.workspaceIds.includes(workspaceId)) return null;
    const wsRole = Object.prototype.hasOwnProperty.call(subject.workspaceRoles, workspaceId)
      ? subject.workspaceRoles[workspaceId]
      : undefined;
    return wsRole && isValidUserRole(wsRole) ? wsRole : null;
  }
  return subject.workspaceIds.includes(workspaceId) ? subject.globalRole : null;
}

/**
 * Resolves effective permissions for the user's active workspace.
 * Global-only permissions (users:admin, workspaces:admin) are granted strictly
 * to global platform_admin accounts and never derived from workspace memberships.
 */
export function getEffectiveWorkspacePermissions(
  subject: WorkspaceAccessSubject | null | undefined,
  activeWorkspaceId: string | null | undefined,
): Permission[] {
  if (!subject || !isValidUserRole(subject.globalRole)) return [];
  if (subject.globalRole === 'platform_admin') {
    return getPermissionsForRole('platform_admin');
  }
  const wsRole = getEffectiveWorkspaceRole(subject, activeWorkspaceId);
  if (!wsRole) return [];
  return getPermissionsForRole(wsRole).filter(
    (permission) => !GLOBAL_ONLY_PERMISSIONS.includes(permission),
  );
}

/**
 * Checks a permission scoped to a workspace:
 * - Global permissions (users:admin, workspaces:admin) NEVER come from workspace memberships.
 * - Workspace-scoped permissions require explicit membership and matching workspace role
 *   (except global platform_admin).
 */
export function hasWorkspacePermission(
  subject: WorkspaceAccessSubject | null | undefined,
  workspaceId: string | null | undefined,
  permission: Permission,
): boolean {
  if (!subject || !isValidUserRole(subject.globalRole)) return false;
  if (GLOBAL_ONLY_PERMISSIONS.includes(permission)) {
    return subject.globalRole === 'platform_admin';
  }
  const effectiveRole = getEffectiveWorkspaceRole(subject, workspaceId);
  if (!effectiveRole) return false;
  return hasPermission(effectiveRole, permission);
}

/**
 * Returns whether a subject may hold a permission globally or in at least one workspace.
 * Used for collection-level access checks before per-row workspace filtering.
 */
export function hasAnyWorkspacePermission(
  subject: WorkspaceAccessSubject | null | undefined,
  permission: Permission,
): boolean {
  if (!subject || !isValidUserRole(subject.globalRole)) return false;
  if (GLOBAL_ONLY_PERMISSIONS.includes(permission)) {
    return subject.globalRole === 'platform_admin';
  }
  if (subject.globalRole === 'platform_admin') return true;
  if (subject.workspaceRoles) {
    return Object.entries(subject.workspaceRoles).some(
      ([wsId, role]) => subject.workspaceIds.includes(wsId) && hasPermission(role, permission),
    );
  }
  return subject.workspaceIds.length > 0 && hasPermission(subject.globalRole, permission);
}

