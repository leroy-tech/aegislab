import assert from 'node:assert/strict';
import test from 'node:test';
import {
  ALL_PERMISSIONS,
  canAccessWorkspace,
  getPermissionsForRole,
  hasPermission,
  isValidUserRole,
  USER_ROLES,
} from './authPolicy';

test('authPolicy: defines exactly 5 enterprise roles and 22 permissions', () => {
  assert.equal(USER_ROLES.length, 5);
  assert.equal(ALL_PERMISSIONS.length, 22);
  assert.equal(isValidUserRole('platform_admin'), true);
  assert.equal(isValidUserRole('super_root'), false);
  assert.equal(isValidUserRole(null), false);
});

test('authPolicy: fails closed for missing or unknown roles', () => {
  assert.equal(hasPermission(null, 'findings:read'), false);
  assert.equal(hasPermission(undefined, 'findings:read'), false);
  assert.equal(hasPermission('unknown' as never, 'users:admin'), false);
  assert.deepEqual(getPermissionsForRole(null), []);
});

test('authPolicy: platform_admin holds every permission', () => {
  for (const perm of ALL_PERMISSIONS) {
    assert.equal(hasPermission('platform_admin', perm), true, `Missing ${perm}`);
  }
});

test('authPolicy: non-admin roles cannot administer users or workspaces', () => {
  for (const role of ['security_analyst', 'researcher', 'developer', 'readonly_auditor'] as const) {
    assert.equal(hasPermission(role, 'users:admin'), false);
    assert.equal(hasPermission(role, 'workspaces:admin'), false);
  }
});

test('authPolicy: enforces least-privilege separation across analyst, researcher, developer, and auditor', () => {
  assert.equal(hasPermission('security_analyst', 'findings:triage'), true);
  assert.equal(hasPermission('security_analyst', 'sentinel:manage'), true);
  assert.equal(hasPermission('security_analyst', 'governance:manage'), true);
  assert.equal(hasPermission('security_analyst', 'research:manage'), false);

  assert.equal(hasPermission('researcher', 'research:manage'), true);
  assert.equal(hasPermission('researcher', 'assessments:create'), true);
  assert.equal(hasPermission('researcher', 'findings:triage'), false);
  assert.equal(hasPermission('researcher', 'cicd:manage'), false);
  assert.equal(hasPermission('researcher', 'audit:read'), false);

  assert.equal(hasPermission('developer', 'cicd:manage'), true);
  assert.equal(hasPermission('developer', 'remediations:manage'), true);
  assert.equal(hasPermission('developer', 'targets:manage'), false);
  assert.equal(hasPermission('developer', 'findings:triage'), false);
  assert.equal(hasPermission('developer', 'sentinel:manage'), false);

  assert.equal(hasPermission('readonly_auditor', 'audit:read'), true);
  assert.equal(hasPermission('readonly_auditor', 'findings:read'), true);
  assert.equal(hasPermission('readonly_auditor', 'targets:manage'), false);
  assert.equal(hasPermission('readonly_auditor', 'remediations:manage'), false);
  assert.equal(hasPermission('readonly_auditor', 'cicd:manage'), false);
  assert.equal(hasPermission('readonly_auditor', 'governance:manage'), false);
  assert.equal(hasPermission('readonly_auditor', 'reports:export'), false);
});

test('authPolicy: enforces workspace isolation and fails closed', () => {
  assert.equal(canAccessWorkspace(null, 'ws-default'), false);
  assert.equal(canAccessWorkspace({ globalRole: 'developer', workspaceIds: ['ws-a'] }, null), false);
  assert.equal(canAccessWorkspace({ globalRole: 'developer', workspaceIds: ['ws-a'] }, 'ws-a'), true);
  assert.equal(canAccessWorkspace({ globalRole: 'developer', workspaceIds: ['ws-a'] }, 'ws-b'), false);
  assert.equal(canAccessWorkspace({ globalRole: 'platform_admin', workspaceIds: [] }, 'ws-b'), true);
});
