import { useEffect, useMemo, useState } from 'react';
import { Download, Lock, RefreshCw, Search, ShieldCheck, Trash2 } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { apiClient, type BackendHealthSnapshot } from '../../services/api/client';
import type {
  AuthUser,
  DataPreviewMode,
  SessionAuditEntry,
  UiPreferences,
  WorkspaceRecord,
} from '../../types/domain';
import { DEV_ALLOWED_ROLES, ROLE_LABELS, USER_ROLES, type UserRole } from '../../utils/authPolicy';
import {
  formatShortTime,
  serializeAuditLogCsv,
  triggerFileDownload,
} from '../../utils/formatters';
import { Button } from '../ui/Button';
import { DataTable, type DataTableColumn } from '../ui/DataTable';
import { EmptyState } from '../ui/EmptyState';
import { FilterTabs } from '../ui/FilterTabs';
import { SectionPanel } from '../ui/SectionPanel';

export interface SettingsAuditPageProps {
  preferences: UiPreferences;
  onUpdatePreferences: (patch: Partial<UiPreferences>) => void;
  auditEntries: SessionAuditEntry[];
  onClearAuditLog: () => void;
  onRecordExport: (format: 'CSV' | 'JSON', rowCount: number) => void;
}

interface ServerAuditRow {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  resourceType: string;
  resourceId: string;
  details: string;
}

export function SettingsAuditPage({
  preferences,
  onUpdatePreferences,
  auditEntries,
  onClearAuditLog,
  onRecordExport,
}: SettingsAuditPageProps) {
  const { authStatus, can, signInDevLocal, switchWorkspace, rotateSession, logout, refreshAuth } = useAuth();
  const [categoryFilter, setCategoryFilter] = useState<'all' | SessionAuditEntry['category']>('all');
  const [query, setQuery] = useState('');
  const [serverLogs, setServerLogs] = useState<ServerAuditRow[]>([]);
  const [serverLogState, setServerLogState] = useState<'loading' | 'ready' | 'offline'>('loading');
  const [health, setHealth] = useState<BackendHealthSnapshot | null>(null);
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [workspaces, setWorkspaces] = useState<WorkspaceRecord[]>([]);
  const [newWsName, setNewWsName] = useState('');
  const [newWsSlug, setNewWsSlug] = useState('');
  const [memberWsId, setMemberWsId] = useState('ws-default');
  const [memberRole, setMemberRole] = useState<UserRole>('readonly_auditor');
  const [securityMessage, setSecurityMessage] = useState<string | null>(null);
  const [devEmail, setDevEmail] = useState('analyst@local.invalid');
  const [devDisplayName, setDevDisplayName] = useState('Local Analyst');
  const [devRole, setDevRole] = useState<UserRole>('security_analyst');
  const [authBusy, setAuthBusy] = useState(false);

  const loadServerAudit = () => {
    setServerLogState('loading');
    apiClient
      .getAuditLogs()
      .then((res) => {
        setServerLogs(res.logs);
        setServerLogState('ready');
      })
      .catch(() => {
        setServerLogState('offline');
      });
  };

  const loadHealthAndUsers = () => {
    apiClient
      .getHealth()
      .then((res) => setHealth(res))
      .catch(() => setHealth(null));
    if (authStatus?.authenticated && can('targets:read')) {
      apiClient
        .getWorkspaces()
        .then((res) => {
          setWorkspaces(res.workspaces);
          if (res.workspaces.length > 0 && !res.workspaces.some((w) => w.id === memberWsId)) {
            setMemberWsId(res.workspaces[0].id);
          }
        })
        .catch(() => setWorkspaces([]));
    } else {
      setWorkspaces([]);
    }
    if (authStatus?.authenticated && can('users:admin')) {
      apiClient
        .listUsers()
        .then((res) => setUsers(res.users))
        .catch(() => setUsers([]));
    } else {
      setUsers([]);
    }
  };

  useEffect(() => {
    loadServerAudit();
    loadHealthAndUsers();
  }, [authStatus?.authenticated, authStatus?.user?.id]);

  const handleDevSignIn = async () => {
    setAuthBusy(true);
    setSecurityMessage(null);
    try {
      await signInDevLocal({
        email: devEmail.trim(),
        displayName: devDisplayName.trim(),
        role: devRole,
      });
      setSecurityMessage(
        `Started development-only local session as ${ROLE_LABELS[devRole]}. auth.configured remains false.`,
      );
      loadServerAudit();
    } catch (error) {
      setSecurityMessage(error instanceof Error ? error.message : 'Unable to start dev session.');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleChangeUserRole = async (userId: string, nextRole: UserRole) => {
    setSecurityMessage(null);
    try {
      await apiClient.updateUserRole(userId, nextRole);
      setSecurityMessage(`Updated user ${userId} to ${ROLE_LABELS[nextRole]}. Existing sessions revoked.`);
      loadHealthAndUsers();
      loadServerAudit();
    } catch (error) {
      setSecurityMessage(error instanceof Error ? error.message : 'Unable to update user role.');
    }
  };

  const handleToggleUserDisabled = async (user: AuthUser) => {
    setSecurityMessage(null);
    try {
      await apiClient.setUserDisabled(user.id, !user.disabled);
      setSecurityMessage(
        `${user.disabled ? 'Re-enabled' : 'Disabled'} ${user.email}.`,
      );
      loadHealthAndUsers();
      loadServerAudit();
    } catch (error) {
      setSecurityMessage(error instanceof Error ? error.message : 'Unable to update user status.');
    }
  };

  const handleAssignWorkspaceMember = async (userId: string) => {
    setSecurityMessage(null);
    try {
      await apiClient.setWorkspaceMemberRole(memberWsId, userId, memberRole);
      setSecurityMessage(`Assigned ${memberRole} in ${memberWsId}.`);
      loadHealthAndUsers();
      loadServerAudit();
    } catch (error) {
      setSecurityMessage(error instanceof Error ? error.message : 'Unable to update membership.');
    }
  };

  const handleRemoveWorkspaceMember = async (workspaceId: string, userId: string) => {
    setSecurityMessage(null);
    try {
      await apiClient.removeWorkspaceMember(workspaceId, userId);
      setSecurityMessage(`Removed membership from ${workspaceId}.`);
      loadHealthAndUsers();
      loadServerAudit();
    } catch (error) {
      setSecurityMessage(error instanceof Error ? error.message : 'Unable to remove membership.');
    }
  };

  const handleCreateWorkspace = async () => {
    setSecurityMessage(null);
    try {
      const { workspace } = await apiClient.createWorkspace({
        name: newWsName.trim(),
        slug: newWsSlug.trim().toLowerCase(),
        defaultOperatingMode: 'unified',
      });
      setNewWsName('');
      setNewWsSlug('');
      setSecurityMessage(`Created workspace "${workspace.name}" (${workspace.id}).`);
      loadHealthAndUsers();
      loadServerAudit();
    } catch (error) {
      setSecurityMessage(error instanceof Error ? error.message : 'Unable to create workspace.');
    }
  };

  const handleStartOidcSignIn = async () => {
    setAuthBusy(true);
    setSecurityMessage(null);
    try {
      const res = await apiClient.startOidcLogin('/');
      window.location.assign(res.authorizationEndpoint);
    } catch (error) {
      setSecurityMessage(
        error instanceof Error ? error.message : 'OIDC identity provider is not configured.',
      );
      setAuthBusy(false);
    }
  };

  const handleSwitchWorkspace = async (workspaceId: string) => {
    setAuthBusy(true);
    setSecurityMessage(null);
    try {
      await switchWorkspace(workspaceId);
      setSecurityMessage(`Switched active workspace to ${workspaceId} (session rotated).`);
      loadServerAudit();
    } catch (error) {
      setSecurityMessage(error instanceof Error ? error.message : 'Unable to switch workspace.');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleRotateSession = async () => {
    setAuthBusy(true);
    setSecurityMessage(null);
    try {
      await rotateSession();
      setSecurityMessage('Session token and CSRF token rotated.');
      loadServerAudit();
    } catch (error) {
      setSecurityMessage(error instanceof Error ? error.message : 'Unable to rotate session.');
    } finally {
      setAuthBusy(false);
    }
  };

  const filteredEntries = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return auditEntries.filter((entry) => {
      const matchesCategory = categoryFilter === 'all' || entry.category === categoryFilter;
      if (!matchesCategory) {
        return false;
      }
      if (!normalized) {
        return true;
      }
      return (
        entry.action.toLowerCase().includes(normalized) ||
        entry.details.toLowerCase().includes(normalized) ||
        entry.category.toLowerCase().includes(normalized)
      );
    });
  }, [auditEntries, categoryFilter, query]);

  const handleExportCsv = () => {
    const csv = serializeAuditLogCsv(filteredEntries);
    triggerFileDownload('aegislab-session-audit.csv', csv, 'text/csv;charset=utf-8;');
    onRecordExport('CSV', filteredEntries.length);
  };

  const handleExportJson = () => {
    const payload = JSON.stringify(
      {
        platform: 'AegisLab Unified',
        scope: 'Client-side session audit log (local browser only)',
        exportedAt: new Date().toISOString(),
        entries: filteredEntries,
      },
      null,
      2,
    );
    triggerFileDownload('aegislab-session-audit.json', payload, 'application/json');
    onRecordExport('JSON', filteredEntries.length);
  };

  const columns: DataTableColumn<SessionAuditEntry>[] = [
    {
      key: 'timestamp',
      header: 'Timestamp',
      render: (entry) => (
        <span className="font-mono text-xs text-[var(--ink-muted)] whitespace-nowrap">
          {formatShortTime(entry.timestamp)}
        </span>
      ),
    },
    {
      key: 'category',
      header: 'Category',
      render: (entry) => (
        <span className="text-xs text-[var(--ink-secondary)] whitespace-nowrap">
          {entry.category}
        </span>
      ),
    },
    {
      key: 'action',
      header: 'Event',
      render: (entry) => (
        <span className="text-sm font-medium text-[var(--ink)]">{entry.action}</span>
      ),
    },
    {
      key: 'details',
      header: 'Details',
      render: (entry) => (
        <span className="text-xs text-[var(--ink-muted)]">{entry.details}</span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div className="max-w-3xl">
        <p className="text-xs font-medium text-[var(--ink-muted)]">
          Governance &amp; Platform · Local Workspace Controls
        </p>
        <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
          Settings and Audit Logs
        </h1>
        <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
          Manage real client-side display preferences stored locally in your browser and inspect
          the live session audit log recording actions performed during this foundation preview.
        </p>
      </div>

      <SectionPanel
        title="Authentication, Access Control &amp; Webhook Security"
        subtitle="Live security boundary posture reported by the Express backend. Real OIDC authentication and external assessment execution remain disabled until verified."
        action={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              void refreshAuth();
              loadHealthAndUsers();
            }}
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </Button>
        }
        bodyClassName="space-y-4"
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="rounded-md border border-[var(--border)] p-3.5 space-y-1">
            <div className="text-[11px] font-medium text-[var(--ink-muted)] flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Identity Provider (OIDC)</span>
            </div>
            <div className="text-sm font-semibold text-[var(--ink)]">
              {authStatus?.configured
                ? 'Configured & Verified'
                : authStatus?.oidcConfigured
                  ? 'Pending Verification'
                  : 'Not Configured'}
            </div>
            <div className="text-[11px] text-[var(--ink-muted)]">
              auth.configured = {String(Boolean(authStatus?.configured))}
            </div>
          </div>

          <div className="rounded-md border border-[var(--border)] p-3.5 space-y-1">
            <div className="text-[11px] font-medium text-[var(--ink-muted)] flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Active Session / Role</span>
            </div>
            <div className="text-sm font-semibold text-[var(--ink)]">
              {authStatus?.authenticated && authStatus.user
                ? ROLE_LABELS[authStatus.user.globalRole]
                : 'Unauthenticated Preview'}
            </div>
            <div className="text-[11px] text-[var(--ink-muted)]">
              {authStatus?.authenticated && authStatus.user
                ? `${authStatus.user.email} (${authStatus.permissions.length} perms)`
                : authStatus?.enforced
                  ? 'Auth enforced on API routes'
                  : 'Local preview mode (non-admin)'}
            </div>
          </div>

          <div className="rounded-md border border-[var(--border)] p-3.5 space-y-1">
            <div className="text-[11px] font-medium text-[var(--ink-muted)]">Webhook Intake (HMAC)</div>
            <div className="text-sm font-semibold text-[var(--ink)]">
              {authStatus?.webhook.configured ? 'HMAC Verification Active' : 'Blocked (Unconfigured)'}
            </div>
            <div className="text-[11px] text-[var(--ink-muted)]">
              Max {Math.round((authStatus?.webhook.maxPayloadBytes ?? 262144) / 1024)} KB · ±
              {authStatus?.webhook.maxSkewSeconds ?? 300}s window
            </div>
          </div>

          <div className="rounded-md border border-[var(--border)] p-3.5 space-y-1">
            <div className="text-[11px] font-medium text-[var(--ink-muted)]">External Execution</div>
            <div className="text-sm font-semibold text-[var(--ink)]">Disabled</div>
            <div className="text-[11px] text-[var(--ink-muted)]">
              SQLite: {health ? `${health.database.tableCount} tables · ${health.database.migrationsApplied} migrations` : 'Checking...'}
              {health?.database.foreignKeysOk === false ? ' (FK issue)' : health ? ' · FK OK' : ''}
            </div>
          </div>
        </div>

        {securityMessage ? (
          <div className="rounded-md border border-[var(--border)] bg-[var(--surface-subtle)] px-3.5 py-2 text-xs text-[var(--ink-secondary)]">
            {securityMessage}
          </div>
        ) : null}

        {authStatus?.authenticated ? (
          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[var(--border-subtle)] text-xs">
            <div className="space-y-1">
              <span className="text-[var(--ink-secondary)]">
                Signed in as <strong className="text-[var(--ink)]">{authStatus.user?.displayName}</strong>{' '}
                ({authStatus.mode}) · Idle timeout {authStatus.sessionIdleTimeoutMinutes ?? 30}m. CSRF token is held strictly in memory.
              </span>
              {workspaces.length > 0 ? (
                <div className="flex items-center gap-2">
                  <label htmlFor="active-workspace-switcher" className="text-[11px] text-[var(--ink-muted)]">
                    Active Workspace:
                  </label>
                  <select
                    id="active-workspace-switcher"
                    value={authStatus.activeWorkspaceId ?? ''}
                    disabled={authBusy}
                    onChange={(e) => void handleSwitchWorkspace(e.target.value)}
                    className="h-7 px-2 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                  >
                    {workspaces.map((ws) => (
                      <option key={ws.id} value={ws.id}>
                        {ws.name} ({ws.id})
                      </option>
                    ))}
                  </select>
                </div>
              ) : null}
            </div>
            <div className="flex items-center gap-2">
              <Button variant="secondary" size="sm" onClick={() => void handleRotateSession()} disabled={authBusy}>
                Rotate Session
              </Button>
              <Button variant="secondary" size="sm" onClick={() => void logout()}>
                Sign out
              </Button>
            </div>
          </div>
        ) : authStatus?.oidcConfigured ? (
          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[var(--border-subtle)] text-xs">
            <span className="text-[var(--ink-secondary)]">
              OIDC provider environment variables detected. Sign in via Authorization Code + PKCE.
            </span>
            <Button size="sm" onClick={() => void handleStartOidcSignIn()} disabled={authBusy}>
              Sign in with OIDC
            </Button>
          </div>
        ) : null}

        {authStatus?.devAuthEnabled ? (
          <div className="rounded-md border border-dashed border-[var(--border)] bg-[var(--surface-subtle)] p-4 space-y-3">
            <div>
              <div className="text-xs font-semibold text-[var(--ink)]">
                Development-Only Local Session (ENABLE_DEV_AUTH=true)
              </div>
              <p className="text-[11px] text-[var(--ink-muted)] mt-0.5">
                Available strictly outside production for testing RBAC permissions. Never enables
                external execution or marks OIDC authentication configured.
              </p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
              <input
                type="email"
                value={devEmail}
                onChange={(e) => setDevEmail(e.target.value)}
                aria-label="Development session email"
                className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
              />
              <input
                type="text"
                value={devDisplayName}
                onChange={(e) => setDevDisplayName(e.target.value)}
                aria-label="Development session display name"
                className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
              />
              <select
                value={devRole}
                onChange={(e) => setDevRole(e.target.value as UserRole)}
                aria-label="Development session role"
                className="h-8 px-2 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
              >
                {DEV_ALLOWED_ROLES.map((r) => (
                  <option key={r} value={r}>
                    {ROLE_LABELS[r]}
                  </option>
                ))}
              </select>
              <Button size="sm" onClick={() => void handleDevSignIn()} disabled={authBusy}>
                Start Local Session
              </Button>
            </div>
          </div>
        ) : (
          <p className="text-xs text-[var(--ink-muted)]">
            Real OIDC sign-in requires configuring <code className="font-mono">OIDC_ISSUER_URL</code>,{' '}
            <code className="font-mono">OIDC_CLIENT_ID</code>,{' '}
            <code className="font-mono">OIDC_CLIENT_SECRET</code>, and{' '}
            <code className="font-mono">OIDC_REDIRECT_URI</code> on the server.
          </p>
        )}

        {authStatus?.authenticated && can('users:admin') && users.length > 0 ? (
          <div className="pt-3 border-t border-[var(--border-subtle)] space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-[var(--ink)]">
                User &amp; Workspace Administration (Platform Admin)
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Target workspace for membership assignment"
                  value={memberWsId}
                  onChange={(e) => setMemberWsId(e.target.value)}
                  className="h-7 px-2 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {workspaces.map((ws) => (
                    <option key={ws.id} value={ws.id}>
                      {ws.id}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Role for membership assignment"
                  value={memberRole}
                  onChange={(e) => setMemberRole(e.target.value as UserRole)}
                  className="h-7 px-2 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {USER_ROLES.map((r) => (
                    <option key={r} value={r}>
                      {ROLE_LABELS[r]}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <DataTable<AuthUser>
              ariaLabel="User role and membership management"
              rowKey={(u) => u.id}
              rows={users}
              columns={[
                {
                  key: 'user',
                  header: 'User',
                  render: (u) => (
                    <div>
                      <div className="text-xs font-medium text-[var(--ink)]">
                        {u.displayName}{' '}
                        {u.disabled ? (
                          <span className="text-[10px] text-[var(--status-critical)]">(Disabled)</span>
                        ) : null}
                      </div>
                      <div className="text-[11px] text-[var(--ink-muted)]">
                        {u.email} · {u.emailVerified ? 'verified' : 'unverified'}
                      </div>
                    </div>
                  ),
                },
                {
                  key: 'role',
                  header: 'Global Role',
                  render: (u) => (
                    <select
                      aria-label={`Role for ${u.email}`}
                      value={u.globalRole}
                      disabled={u.id === authStatus.user?.id}
                      onChange={(e) => void handleChangeUserRole(u.id, e.target.value as UserRole)}
                      className="h-7 px-2 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)] disabled:opacity-60"
                    >
                      {USER_ROLES.map((r) => (
                        <option key={r} value={r}>
                          {ROLE_LABELS[r]}
                        </option>
                      ))}
                    </select>
                  ),
                },
                {
                  key: 'workspaces',
                  header: 'Memberships',
                  render: (u) => (
                    <div className="flex flex-wrap items-center gap-1.5">
                      {u.workspaceIds.length > 0 ? (
                        u.workspaceIds.map((wsId) => (
                          <span
                            key={wsId}
                            className="inline-flex items-center gap-1 font-mono text-[11px] px-1.5 py-0.5 rounded border border-[var(--border)] text-[var(--ink-secondary)]"
                          >
                            {wsId}:{u.workspaceRoles?.[wsId] ?? u.globalRole}
                            {u.id !== authStatus.user?.id ? (
                              <button
                                type="button"
                                className="text-[var(--status-critical)] hover:underline ml-0.5"
                                onClick={() => void handleRemoveWorkspaceMember(wsId, u.id)}
                                aria-label={`Remove ${u.email} from ${wsId}`}
                              >
                                ×
                              </button>
                            ) : null}
                          </span>
                        ))
                      ) : (
                        <span className="text-[11px] text-[var(--ink-muted)]">none</span>
                      )}
                    </div>
                  ),
                },
                {
                  key: 'actions',
                  header: 'Actions',
                  render: (u) => (
                    <div className="flex items-center gap-1.5">
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={u.id === authStatus.user?.id}
                        onClick={() => void handleAssignWorkspaceMember(u.id)}
                      >
                        Add to {memberWsId}
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        disabled={u.id === authStatus.user?.id}
                        onClick={() => void handleToggleUserDisabled(u)}
                      >
                        {u.disabled ? 'Enable' : 'Disable'}
                      </Button>
                    </div>
                  ),
                },
              ]}
              emptyState={
                <EmptyState title="No users registered" description="Users appear here after sign-in." />
              }
            />
            {can('workspaces:admin') ? (
              <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[var(--border-subtle)]">
                <input
                  type="text"
                  value={newWsName}
                  onChange={(e) => setNewWsName(e.target.value)}
                  placeholder="New workspace name"
                  aria-label="New workspace name"
                  className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                />
                <input
                  type="text"
                  value={newWsSlug}
                  onChange={(e) => setNewWsSlug(e.target.value)}
                  placeholder="workspace-slug"
                  aria-label="New workspace slug"
                  className="h-8 px-2.5 text-xs font-mono rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                />
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={!newWsName.trim() || !newWsSlug.trim()}
                  onClick={() => void handleCreateWorkspace()}
                >
                  Create Workspace
                </Button>
              </div>
            ) : null}
          </div>
        ) : null}
      </SectionPanel>

      <SectionPanel
        title="Workspace Display Preferences"
        subtitle="Changes apply immediately and persist locally in your browser (localStorage)."
        bodyClassName="divide-y divide-[var(--border-subtle)] p-0"
      >
        <div className="px-5 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <div className="text-sm font-medium text-[var(--ink)]">Interface Theme</div>
            <div className="text-xs text-[var(--ink-muted)] mt-0.5">
              Switch between light lab surface and dark low-glare mode.
            </div>
          </div>
          <FilterTabs
            ariaLabel="Interface theme"
            value={preferences.theme}
            onChange={(theme) => onUpdatePreferences({ theme })}
            options={[
              { value: 'light', label: 'Light' },
              { value: 'dark', label: 'Dark' },
            ]}
          />
        </div>

        <div className="px-5 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <div className="text-sm font-medium text-[var(--ink)]">Default Data Preview Mode</div>
            <div className="text-xs text-[var(--ink-muted)] mt-0.5">
              Choose whether modules open with clearly labeled demonstration samples or empty states.
            </div>
          </div>
          <FilterTabs<DataPreviewMode>
            ariaLabel="Default data preview mode"
            value={preferences.defaultPreviewMode}
            onChange={(defaultPreviewMode) => onUpdatePreferences({ defaultPreviewMode })}
            options={[
              { value: 'demo', label: 'Demo Samples' },
              { value: 'empty', label: 'Empty State' },
            ]}
          />
        </div>

        <div className="px-5 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <div className="text-sm font-medium text-[var(--ink)]">Sidebar Navigation Density</div>
            <div className="text-xs text-[var(--ink-muted)] mt-0.5">
              Compact mode reduces row height across all 21 sidebar sections.
            </div>
          </div>
          <FilterTabs<'comfortable' | 'compact'>
            ariaLabel="Sidebar navigation density"
            value={preferences.compactSidebar ? 'compact' : 'comfortable'}
            onChange={(mode) => onUpdatePreferences({ compactSidebar: mode === 'compact' })}
            options={[
              { value: 'comfortable', label: 'Comfortable' },
              { value: 'compact', label: 'Compact' },
            ]}
          />
        </div>
      </SectionPanel>

      <SectionPanel
        title="Service Architecture Separation"
        subtitle="Strict separation between the React UI, local Express/SQLite API layer, and isolated external worker services."
        bodyClassName="p-0"
      >
        <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-[var(--border-subtle)]">
          <div className="p-5 space-y-1.5">
            <div className="text-xs font-medium text-[var(--accent)]">Frontend Layer (Active)</div>
            <div className="text-sm font-semibold text-[var(--ink)]">React + TypeScript SPA</div>
            <p className="text-xs text-[var(--ink-muted)] leading-relaxed">
              Handles navigation across 21 sections, URL routing, display preferences, and clearly
              labeled demonstration previews. Holds zero API keys.
            </p>
          </div>
          <div className="p-5 space-y-1.5">
            <div className="text-xs font-medium text-[var(--status-nominal)]">Backend API (Local Express + SQLite)</div>
            <div className="text-sm font-semibold text-[var(--ink)]">Orchestration &amp; Audit Ledger</div>
            <p className="text-xs text-[var(--ink-muted)] leading-relaxed">
              Runs locally with {health ? `${health.database.tableCount} SQLite tables and ${health.database.migrationsApplied} checksummed migrations` : 'checksummed SQLite migrations'}, SSRF checks, RBAC/CSRF middleware, HMAC webhook verification, and append-only audit triggers. External execution stays blocked until auth is verified.
            </p>
          </div>
          <div className="p-5 space-y-1.5">
            <div className="text-xs font-medium text-[var(--ink-muted)]">Worker Layer (Not Connected)</div>
            <div className="text-sm font-semibold text-[var(--ink)]">Python &amp; Node Engine Workers</div>
            <p className="text-xs text-[var(--ink-muted)] leading-relaxed">
              Isolated container blueprints for Promptfoo, garak, PyRIT, DeepEval, and Giskard
              require external deployment via python_gateway/docker-compose.yml.
            </p>
          </div>
        </div>
      </SectionPanel>

      <SectionPanel
        title="Server Audit Log (SQLite Append-Only)"
        subtitle={
          serverLogState === 'ready'
            ? `Persisted backend audit_logs table (${serverLogs.length} recent records). Protected from UPDATE/DELETE by SQLite triggers.`
            : serverLogState === 'offline'
              ? 'Backend /api/audit endpoint unreachable.'
              : 'Loading persisted server audit logs...'
        }
        bodyClassName="p-0"
        action={
          <Button variant="secondary" size="sm" onClick={loadServerAudit}>
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </Button>
        }
      >
        <DataTable<ServerAuditRow>
          ariaLabel="Server SQLite audit log"
          columns={[
            {
              key: 'timestamp',
              header: 'Timestamp',
              render: (entry) => (
                <span className="font-mono text-xs text-[var(--ink-muted)] whitespace-nowrap">
                  {formatShortTime(entry.timestamp)}
                </span>
              ),
            },
            {
              key: 'action',
              header: 'Action',
              render: (entry) => (
                <div>
                  <div className="text-xs font-mono font-medium text-[var(--ink)]">{entry.action}</div>
                  <div className="text-[11px] text-[var(--ink-muted)]">{entry.actor}</div>
                </div>
              ),
            },
            {
              key: 'resource',
              header: 'Resource',
              render: (entry) => (
                <span className="font-mono text-xs text-[var(--ink-secondary)] whitespace-nowrap">
                  {entry.resourceType}:{entry.resourceId}
                </span>
              ),
            },
            {
              key: 'details',
              header: 'Details',
              render: (entry) => (
                <span className="text-xs text-[var(--ink-muted)]">{entry.details}</span>
              ),
            },
          ]}
          rows={serverLogs}
          rowKey={(entry) => entry.id}
          emptyState={
            <EmptyState
              title="No server audit records loaded"
              description="Ensure the Express backend is running to inspect immutable SQLite audit_logs."
            />
          }
        />
      </SectionPanel>

      <SectionPanel
        title="Session Audit Log"
        subtitle="Genuine client-side log recording navigation, preference changes, and exports in this browser only. Production audit logs require a backend ledger."
        bodyClassName="p-0"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="secondary" size="sm" onClick={handleExportCsv} disabled={filteredEntries.length === 0}>
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export CSV</span>
            </Button>
            <Button variant="secondary" size="sm" onClick={handleExportJson} disabled={filteredEntries.length === 0}>
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export JSON</span>
            </Button>
            <Button variant="danger" size="sm" onClick={onClearAuditLog} disabled={auditEntries.length === 0}>
              <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Clear</span>
            </Button>
          </div>
        }
      >
        <div className="px-5 py-3 border-b border-[var(--border-subtle)] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <FilterTabs
            ariaLabel="Filter session audit log by category"
            value={categoryFilter}
            onChange={setCategoryFilter}
            options={[
              { value: 'all', label: 'All' },
              { value: 'Navigation', label: 'Navigation' },
              { value: 'Preferences', label: 'Preferences' },
              { value: 'View Mode', label: 'View Mode' },
              { value: 'Export', label: 'Export' },
            ]}
          />
          <div className="relative">
            <Search
              className="w-3.5 h-3.5 text-[var(--ink-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search session log"
              aria-label="Search session audit log"
              className="h-8 pl-8 pr-3 text-xs rounded-md bg-[var(--surface-hover)] border border-[var(--border)] text-[var(--ink)] placeholder:text-[var(--ink-muted)] w-full sm:w-52 focus:border-[var(--accent)]"
            />
          </div>
        </div>

        <DataTable
          ariaLabel="Client-side session audit log"
          columns={columns}
          rows={filteredEntries}
          rowKey={(entry) => entry.id}
          emptyState={
            <EmptyState
              title="No session events recorded"
              description="Navigate between modules or adjust preferences to populate the local session audit log."
            />
          }
        />
      </SectionPanel>
    </div>
  );
}
