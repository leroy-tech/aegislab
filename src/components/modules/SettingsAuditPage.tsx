import { useEffect, useMemo, useState } from 'react';
import { Download, RefreshCw, Search, Trash2 } from 'lucide-react';
import { apiClient } from '../../services/api/client';
import type { DataPreviewMode, SessionAuditEntry, UiPreferences } from '../../types/domain';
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
  const [categoryFilter, setCategoryFilter] = useState<'all' | SessionAuditEntry['category']>('all');
  const [query, setQuery] = useState('');
  const [serverLogs, setServerLogs] = useState<ServerAuditRow[]>([]);
  const [serverLogState, setServerLogState] = useState<'loading' | 'ready' | 'offline'>('loading');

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

  useEffect(() => {
    loadServerAudit();
  }, []);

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
              Runs locally with 19 SQLite tables, checksummed migrations, SSRF checks, async demo
              jobs, and append-only audit triggers. External execution stays blocked until auth is configured.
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
