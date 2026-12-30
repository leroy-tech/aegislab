import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import { apiClient, ApiError } from '../../services/api/client';
import type {
  NormalizedFinding,
  RemediationItemRecord,
  RemediationPriority,
  RemediationStatus,
} from '../../types/domain';
import { formatShortTime } from '../../utils/formatters';
import { REMEDIATION_STATUS_LABELS } from '../../utils/triageLifecycle';
import { Button } from '../ui/Button';
import { DataTable, type DataTableColumn } from '../ui/DataTable';
import { Drawer } from '../ui/Drawer';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';
import { SeverityText } from '../ui/StatusLabel';

export interface RemediationPageProps {
  onFindingsChanged?: () => void;
  onInspectFinding?: (finding: NormalizedFinding) => void;
}

export function RemediationPage({
  onFindingsChanged,
  onInspectFinding,
}: RemediationPageProps) {
  const [remediations, setRemediations] = useState<RemediationItemRecord[]>([]);
  const [findings, setFindings] = useState<NormalizedFinding[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [priorityFilter, setPriorityFilter] = useState<string>('');

  // Create form
  const [showCreate, setShowCreate] = useState(false);
  const [newFindingId, setNewFindingId] = useState('');
  const [newOwner, setNewOwner] = useState('AppSec Lead');
  const [newPriority, setNewPriority] = useState<RemediationPriority>('high');
  const [newDueDate, setNewDueDate] = useState('');
  const [newNotes, setNewNotes] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  // Detail drawer
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<RemediationItemRecord | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [editOwner, setEditOwner] = useState('');
  const [editPriority, setEditPriority] = useState<RemediationPriority>('high');
  const [editDueDate, setEditDueDate] = useState('');
  const [editNotes, setEditNotes] = useState('');
  const [reopenReason, setReopenReason] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [detailFeedback, setDetailFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(
    null,
  );

  const loadData = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [remRes, findRes] = await Promise.all([
        apiClient.getRemediations(),
        apiClient.getFindings(),
      ]);
      setRemediations(remRes.remediations);
      setFindings(findRes.findings);
      setNewFindingId((prev) =>
        prev && findRes.findings.some((f) => f.id === prev)
          ? prev
          : findRes.findings[0]?.id ?? '',
      );
    } catch (error) {
      setLoadError(
        error instanceof ApiError
          ? error.message
          : 'Unable to load remediation items from /api/remediations.',
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const loadDetail = useCallback(async (id: string) => {
    setLoadingDetail(true);
    setDetailFeedback(null);
    try {
      const { remediation } = await apiClient.getRemediation(id);
      setSelectedDetail(remediation);
      setEditOwner(remediation.owner);
      setEditPriority(remediation.priority);
      setEditDueDate(remediation.dueDate ?? '');
      setEditNotes(remediation.mitigationNotes);
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to load remediation details.',
      });
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    if (selectedId) {
      void loadDetail(selectedId);
    } else {
      setSelectedDetail(null);
    }
  }, [selectedId, loadDetail]);

  const counts = useMemo(() => {
    let open = 0;
    let inProgress = 0;
    let awaitingRetest = 0;
    let verifiedClosed = 0;
    for (const item of remediations) {
      if (item.status === 'open' || item.status === 'reopened') open += 1;
      else if (item.status === 'in_progress') inProgress += 1;
      else if (item.status === 'awaiting_retest') awaitingRetest += 1;
      else if (item.status === 'verified_closed') verifiedClosed += 1;
    }
    return { open, inProgress, awaitingRetest, verifiedClosed };
  }, [remediations]);

  const visibleRemediations = useMemo(() => {
    const q = search.trim().toLowerCase();
    return remediations.filter((item) => {
      if (statusFilter && item.status !== statusFilter) return false;
      if (priorityFilter && item.priority !== priorityFilter) return false;
      if (q) {
        const hay = [
          item.id,
          item.findingId,
          item.findingTitle ?? '',
          item.owner,
          item.mitigationNotes,
          item.targetName ?? '',
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [remediations, search, statusFilter, priorityFilter]);

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    setCreateError(null);
    if (!newFindingId) {
      setCreateError('Select a persisted finding to link this remediation item.');
      return;
    }
    if (newOwner.trim().length < 2) {
      setCreateError('Enter an owner name (at least 2 characters).');
      return;
    }
    setCreating(true);
    try {
      const { remediation } = await apiClient.createRemediation({
        findingId: newFindingId,
        owner: newOwner.trim(),
        priority: newPriority,
        dueDate: newDueDate ? newDueDate : null,
        mitigationNotes: newNotes.trim(),
      });
      setRemediations((prev) => [remediation, ...prev]);
      setShowCreate(false);
      setNewNotes('');
      setNewDueDate('');
      setSelectedId(remediation.id);
      onFindingsChanged?.();
    } catch (error) {
      setCreateError(
        error instanceof ApiError ? error.message : 'Unable to create remediation item.',
      );
    } finally {
      setCreating(false);
    }
  };

  const handleSaveFields = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedDetail) return;
    setBusyAction('save');
    setDetailFeedback(null);
    try {
      const { remediation } = await apiClient.updateRemediation(selectedDetail.id, {
        owner: editOwner.trim(),
        priority: editPriority,
        dueDate: editDueDate ? editDueDate : null,
        mitigationNotes: editNotes.trim(),
      });
      setSelectedDetail(remediation);
      setRemediations((prev) => prev.map((r) => (r.id === remediation.id ? remediation : r)));
      setDetailFeedback({ kind: 'ok', text: 'Remediation details saved to SQLite and audited.' });
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to save remediation updates.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleTransition = async (nextStatus: RemediationStatus) => {
    if (!selectedDetail) return;
    setBusyAction(nextStatus);
    setDetailFeedback(null);
    try {
      const { remediation } = await apiClient.updateRemediation(selectedDetail.id, {
        status: nextStatus,
      });
      setSelectedDetail(remediation);
      setRemediations((prev) => prev.map((r) => (r.id === remediation.id ? remediation : r)));
      setDetailFeedback({
        kind: 'ok',
        text:
          nextStatus === 'awaiting_retest'
            ? 'Marked Awaiting Retest. The finding remains unresolved until a verified live retest succeeds.'
            : `Updated status to ${REMEDIATION_STATUS_LABELS[nextStatus]}.`,
      });
      onFindingsChanged?.();
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Status transition rejected.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleRequestRetest = async () => {
    if (!selectedDetail) return;
    setBusyAction('retest');
    setDetailFeedback(null);
    try {
      const res = await apiClient.requestRemediationRetest(selectedDetail.id);
      setSelectedDetail(res.remediation);
      setRemediations((prev) =>
        prev.map((r) => (r.id === res.remediation.id ? res.remediation : r)),
      );
      setDetailFeedback({
        kind: 'ok',
        text: `Retest orchestration check ${res.job.id} queued. Local orchestration cannot verify external fixes until worker execution and user auth are enabled.`,
      });
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to request retest check.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleReopen = async () => {
    if (!selectedDetail) return;
    setBusyAction('reopen');
    setDetailFeedback(null);
    try {
      const { remediation } = await apiClient.reopenRemediation(
        selectedDetail.id,
        reopenReason.trim() || 'Reopened for further remediation work.',
      );
      setSelectedDetail(remediation);
      setRemediations((prev) => prev.map((r) => (r.id === remediation.id ? remediation : r)));
      setReopenReason('');
      setDetailFeedback({
        kind: 'ok',
        text: 'Remediation reopened to In Progress and audit record appended.',
      });
      onFindingsChanged?.();
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to reopen remediation.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const columns: DataTableColumn<RemediationItemRecord>[] = [
    {
      key: 'id',
      header: 'Remediation / Finding',
      render: (row) => (
        <div className="min-w-0">
          <div className="text-sm font-medium text-[var(--ink)]">
            {row.findingTitle ?? row.findingId}
          </div>
          <div className="text-xs font-mono text-[var(--ink-muted)] mt-0.5">
            {row.id} · {row.findingId}
            {row.targetName ? ` · ${row.targetName}` : ''}
          </div>
        </div>
      ),
    },
    {
      key: 'severity',
      header: 'Finding Severity',
      render: (row) =>
        row.findingSeverity ? <SeverityText severity={row.findingSeverity} /> : <span>—</span>,
    },
    {
      key: 'priority',
      header: 'Priority',
      render: (row) => (
        <span className="text-xs capitalize text-[var(--ink-secondary)]">{row.priority}</span>
      ),
    },
    {
      key: 'owner',
      header: 'Owner',
      render: (row) => <span className="text-xs text-[var(--ink-secondary)]">{row.owner}</span>,
    },
    {
      key: 'status',
      header: 'Lifecycle Status',
      render: (row) => (
        <div className="text-xs">
          <div className="font-medium text-[var(--ink)]">
            {REMEDIATION_STATUS_LABELS[row.status]}
          </div>
          {row.latestRetest ? (
            <div className="text-[11px] font-mono text-[var(--ink-muted)]">
              retest: {row.latestRetest.verifiedLivePass ? 'verified' : row.latestRetest.jobState}
            </div>
          ) : null}
        </div>
      ),
    },
    {
      key: 'due',
      header: 'Due / Updated',
      align: 'right',
      render: (row) => (
        <div className="text-xs font-mono text-[var(--ink-muted)] whitespace-nowrap">
          <div>{row.dueDate ?? 'No due date'}</div>
          <div className="text-[11px]">{formatShortTime(row.updatedAt)}</div>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
        <div className="max-w-3xl">
          <p className="text-xs font-medium text-[var(--ink-muted)]">
            Remediation &amp; Assurance · Persisted SQLite Lifecycle
          </p>
          <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
            Remediation &amp; Retest Queue
          </h1>
          <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
            Tracks remediation ownership, due dates, mitigation notes, and retest verification gates.
            Completing remediation moves items to Awaiting Retest — findings are never auto-resolved
            without a verified live retest assessment.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <Button variant="secondary" size="sm" onClick={() => void loadData()} disabled={loading}>
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh</span>
          </Button>
          <Button
            variant="primary"
            size="sm"
            onClick={() => {
              setCreateError(null);
              setShowCreate((prev) => !prev);
            }}
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>New Remediation Item</span>
          </Button>
        </div>
      </div>

      {loadError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-lg border border-red-500/30 bg-red-500/10 text-xs text-[var(--status-critical)]"
        >
          <span>{loadError}</span>
          <Button variant="secondary" size="sm" onClick={() => void loadData()}>
            Retry
          </Button>
        </div>
      ) : null}

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 bg-[var(--surface)] border border-[var(--border)] rounded-lg divide-x divide-[var(--border-subtle)]">
        {[
          { label: 'Open', value: counts.open, note: 'Assigned, work not started' },
          { label: 'In Progress', value: counts.inProgress, note: 'Active mitigation work' },
          { label: 'Awaiting Retest', value: counts.awaitingRetest, note: 'Fix ready; unverified' },
          { label: 'Verified Closed', value: counts.verifiedClosed, note: 'Backed by live retest' },
        ].map((stat) => (
          <div key={stat.label} className="p-4">
            <div className="text-xs font-medium text-[var(--ink-muted)]">{stat.label}</div>
            <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
              {stat.value}
            </div>
            <div className="mt-0.5 text-[11px] text-[var(--ink-muted)]">{stat.note}</div>
          </div>
        ))}
      </div>

      {showCreate ? (
        <SectionPanel
          title="Create Remediation Item"
          subtitle="Links directly to a persisted finding in SQLite remediation_items. Moves open/triaged findings to In Remediation."
        >
          {findings.length === 0 ? (
            <EmptyState
              title="No persisted findings available"
              description="Persisted findings are required to create SQLite-backed remediation records. Demonstration preview fixtures are intentionally excluded."
            />
          ) : (
            <form onSubmit={handleCreate} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label htmlFor="rem-finding" className="text-xs font-medium text-[var(--ink-secondary)] block">
                    Persisted Finding
                  </label>
                  <select
                    id="rem-finding"
                    value={newFindingId}
                    onChange={(e) => setNewFindingId(e.target.value)}
                    className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  >
                    {findings.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.id} — {f.title} ({f.severity})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="rem-owner" className="text-xs font-medium text-[var(--ink-secondary)] block">
                    Owner
                  </label>
                  <input
                    id="rem-owner"
                    type="text"
                    value={newOwner}
                    onChange={(e) => setNewOwner(e.target.value)}
                    required
                    className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="rem-priority" className="text-xs font-medium text-[var(--ink-secondary)] block">
                    Priority
                  </label>
                  <select
                    id="rem-priority"
                    value={newPriority}
                    onChange={(e) => setNewPriority(e.target.value as RemediationPriority)}
                    className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="rem-due" className="text-xs font-medium text-[var(--ink-secondary)] block">
                    Due Date (optional)
                  </label>
                  <input
                    id="rem-due"
                    type="date"
                    value={newDueDate}
                    onChange={(e) => setNewDueDate(e.target.value)}
                    className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  />
                </div>
              </div>
              <div className="space-y-1.5">
                <label htmlFor="rem-notes" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Recommendations &amp; Implementation Notes
                </label>
                <textarea
                  id="rem-notes"
                  rows={3}
                  value={newNotes}
                  onChange={(e) => setNewNotes(e.target.value)}
                  placeholder="Document remediation plan, owner actions, and validation criteria..."
                  className="w-full p-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              {createError ? (
                <div
                  role="alert"
                  className="px-3 py-2 rounded-md border border-red-500/30 bg-red-500/10 text-xs text-[var(--status-critical)]"
                >
                  {createError}
                </div>
              ) : null}
              <div className="flex justify-end gap-2">
                <Button variant="ghost" size="sm" onClick={() => setShowCreate(false)}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" size="sm" disabled={creating}>
                  {creating ? 'Saving...' : 'Create Remediation'}
                </Button>
              </div>
            </form>
          )}
        </SectionPanel>
      ) : null}

      <SectionPanel
        title="Remediation Items"
        subtitle="Filter by lifecycle status, priority, owner, or linked finding. Click any row to inspect original evidence, update notes, or manage retest checks."
        bodyClassName="p-0"
      >
        <div className="px-5 py-3.5 border-b border-[var(--border-subtle)] flex flex-wrap items-center gap-3">
          <input
            type="search"
            aria-label="Search remediation items"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search ID, finding, owner, or notes..."
            className="h-8 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] w-full sm:w-64"
          />
          <select
            aria-label="Filter remediations by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
          >
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="in_progress">In Progress</option>
            <option value="awaiting_retest">Awaiting Retest</option>
            <option value="reopened">Reopened</option>
            <option value="verified_closed">Verified Closed</option>
          </select>
          <select
            aria-label="Filter remediations by priority"
            value={priorityFilter}
            onChange={(e) => setPriorityFilter(e.target.value)}
            className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
          >
            <option value="">All priorities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          {search || statusFilter || priorityFilter ? (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setSearch('');
                setStatusFilter('');
                setPriorityFilter('');
              }}
            >
              Clear
            </Button>
          ) : null}
        </div>

        <DataTable
          ariaLabel="Remediation items table"
          columns={columns}
          rows={visibleRemediations}
          rowKey={(row) => row.id}
          onRowClick={(row) => setSelectedId(row.id)}
          emptyState={
            loading ? (
              <div className="text-xs text-[var(--ink-muted)]">Loading remediation records...</div>
            ) : (
              <EmptyState
                title="No remediation items found"
                description={
                  remediations.length === 0
                    ? 'Create a remediation item linked to a persisted finding above or from the finding Evidence Drawer.'
                    : 'Adjust or clear your active filters to see matching remediation items.'
                }
              />
            )
          }
        />
      </SectionPanel>

      <Drawer
        open={Boolean(selectedId)}
        onClose={() => setSelectedId(null)}
        title={selectedDetail ? `Remediation ${selectedDetail.id}` : 'Remediation Details'}
        subtitle={
          selectedDetail
            ? `Linked Finding: ${selectedDetail.findingId} · Status: ${REMEDIATION_STATUS_LABELS[selectedDetail.status]}`
            : undefined
        }
      >
        {loadingDetail || !selectedDetail ? (
          <p className="text-xs text-[var(--ink-muted)]">Loading remediation details...</p>
        ) : (
          <div className="space-y-6">
            {detailFeedback ? (
              <div
                role={detailFeedback.kind === 'error' ? 'alert' : 'status'}
                className={`px-3 py-2.5 rounded-md border text-xs flex items-start gap-2 ${
                  detailFeedback.kind === 'error'
                    ? 'border-red-500/30 bg-red-500/10 text-[var(--status-critical)]'
                    : 'border-[var(--border)] bg-[var(--surface-well)] text-[var(--ink-secondary)]'
                }`}
              >
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{detailFeedback.text}</span>
              </div>
            ) : null}

            <div className="p-4 rounded-lg border border-[var(--border)] bg-[var(--surface-well)] space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[var(--ink)]">Lifecycle Actions</span>
                <span className="text-xs font-mono text-[var(--ink-muted)]">
                  {REMEDIATION_STATUS_LABELS[selectedDetail.status]}
                </span>
              </div>
              <div className="flex flex-wrap gap-2">
                {selectedDetail.status === 'open' ? (
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={busyAction !== null}
                    onClick={() => void handleTransition('in_progress')}
                  >
                    <Wrench className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Start Work</span>
                  </Button>
                ) : null}
                {selectedDetail.status === 'open' ||
                selectedDetail.status === 'in_progress' ||
                selectedDetail.status === 'reopened' ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busyAction !== null}
                    onClick={() => void handleTransition('awaiting_retest')}
                  >
                    <span>Mark Ready for Retest</span>
                  </Button>
                ) : null}
                {selectedDetail.status === 'awaiting_retest' ? (
                  <>
                    <Button
                      variant="primary"
                      size="sm"
                      disabled={busyAction !== null}
                      onClick={() => void handleRequestRetest()}
                    >
                      <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>{busyAction === 'retest' ? 'Requesting...' : 'Request Retest Check'}</span>
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={busyAction !== null}
                      onClick={() => void handleTransition('verified_closed')}
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Verify Resolution</span>
                    </Button>
                  </>
                ) : null}
              </div>

              {(selectedDetail.status === 'awaiting_retest' ||
                selectedDetail.status === 'verified_closed') ? (
                <div className="pt-2 border-t border-[var(--border-subtle)] flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    aria-label="Reason for reopening remediation"
                    value={reopenReason}
                    onChange={(e) => setReopenReason(e.target.value)}
                    placeholder="Reason for reopening (optional)..."
                    className="flex-1 h-8 px-2.5 text-xs rounded-md bg-[var(--surface)] border border-[var(--border)] text-[var(--ink)]"
                  />
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={busyAction !== null}
                    onClick={() => void handleReopen()}
                  >
                    <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Reopen</span>
                  </Button>
                </div>
              ) : null}

              {selectedDetail.retestJobId ? (
                <div className="pt-2 border-t border-[var(--border-subtle)] text-[11px] text-[var(--ink-muted)] font-mono">
                  Linked Retest Job: {selectedDetail.retestJobId}
                </div>
              ) : null}

              <p className="text-[11px] text-[var(--ink-muted)] leading-relaxed">
                External execution remains disabled while auth is unconfigured. Verify Resolution
                stays blocked until a completed, verified live retest assessment backs the fix.
              </p>
            </div>

            <form onSubmit={handleSaveFields} className="space-y-3">
              <h3 className="text-xs font-semibold text-[var(--ink)]">Ownership &amp; Notes</h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label htmlFor="edit-rem-owner" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                    Owner
                  </label>
                  <input
                    id="edit-rem-owner"
                    type="text"
                    value={editOwner}
                    onChange={(e) => setEditOwner(e.target.value)}
                    required
                    className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="edit-rem-priority" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                    Priority
                  </label>
                  <select
                    id="edit-rem-priority"
                    value={editPriority}
                    onChange={(e) => setEditPriority(e.target.value as RemediationPriority)}
                    className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
              </div>
              <div className="space-y-1">
                <label htmlFor="edit-rem-due" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                  Due Date
                </label>
                <input
                  id="edit-rem-due"
                  type="date"
                  value={editDueDate}
                  onChange={(e) => setEditDueDate(e.target.value)}
                  className="w-full sm:w-48 h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="edit-rem-notes" className="text-[11px] font-medium text-[var(--ink-secondary)] block">
                  Recommendations &amp; Implementation Notes
                </label>
                <textarea
                  id="edit-rem-notes"
                  rows={3}
                  value={editNotes}
                  onChange={(e) => setEditNotes(e.target.value)}
                  className="w-full p-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="flex justify-end">
                <Button type="submit" variant="secondary" size="sm" disabled={busyAction !== null}>
                  {busyAction === 'save' ? 'Saving...' : 'Save Updates'}
                </Button>
              </div>
            </form>

            {selectedDetail.finding ? (
              <div className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-[var(--ink)]">
                    Original Finding &amp; Evidence
                  </h3>
                  {onInspectFinding ? (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => onInspectFinding(selectedDetail.finding!)}
                    >
                      Inspect Full Finding
                    </Button>
                  ) : null}
                </div>
                <div className="text-xs space-y-1">
                  <div className="font-medium text-[var(--ink)]">{selectedDetail.finding.title}</div>
                  <div className="flex flex-wrap items-center gap-2 text-[var(--ink-muted)]">
                    <SeverityText severity={selectedDetail.finding.severity} />
                    <span>·</span>
                    <span className="font-mono">{selectedDetail.finding.engineId}</span>
                    <span>·</span>
                    <span>{selectedDetail.finding.category}</span>
                  </div>
                  <p className="text-[var(--ink-secondary)] leading-relaxed pt-1">
                    {selectedDetail.finding.description}
                  </p>
                </div>
                {selectedDetail.finding.evidence && selectedDetail.finding.evidence.length > 0 ? (
                  <div className="space-y-2">
                    {selectedDetail.finding.evidence.map((ev) => (
                      <div
                        key={ev.id}
                        className="border border-[var(--border)] rounded-md bg-[var(--surface-well)] overflow-hidden"
                      >
                        <div className="px-3 py-1.5 border-b border-[var(--border-subtle)] text-[11px] font-mono text-[var(--ink-muted)] flex justify-between">
                          <span>{ev.evidenceType}</span>
                          <span>{ev.redacted ? 'Redacted' : 'Raw'}</span>
                        </div>
                        <pre className="p-2.5 text-[11px] font-mono text-[var(--ink-secondary)] overflow-x-auto whitespace-pre-wrap">
                          <code>{ev.content}</code>
                        </pre>
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : null}

            <div className="space-y-2 pt-4 border-t border-[var(--border-subtle)]">
              <h3 className="text-xs font-semibold text-[var(--ink)]">Retest History</h3>
              {selectedDetail.retestHistory && selectedDetail.retestHistory.length > 0 ? (
                <ul className="space-y-2">
                  {selectedDetail.retestHistory.map((rt) => (
                    <li
                      key={rt.auditId}
                      className="p-3 rounded-md border border-[var(--border-subtle)] bg-[var(--surface-well)] text-xs space-y-1"
                    >
                      <div className="flex items-center justify-between font-mono text-[var(--ink)]">
                        <span>{rt.jobId}</span>
                        <span className="text-[var(--ink-muted)]">
                          {rt.verifiedLivePass ? 'verified live pass' : rt.jobState}
                        </span>
                      </div>
                      <p className="text-[11px] text-[var(--ink-muted)]">{rt.summary}</p>
                      <div className="text-[11px] font-mono text-[var(--ink-muted)]">
                        mode={rt.executionMode ?? 'local_demo'} · engine={rt.engineOutcome ?? 'none'} ·{' '}
                        {formatShortTime(rt.requestedAt)}
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-[var(--ink-muted)]">No retest checks recorded yet.</p>
              )}
            </div>

            {selectedDetail.auditEvents && selectedDetail.auditEvents.length > 0 ? (
              <div className="space-y-2 pt-4 border-t border-[var(--border-subtle)]">
                <h3 className="text-xs font-semibold text-[var(--ink)]">Audit History</h3>
                <ul className="space-y-1.5">
                  {selectedDetail.auditEvents.map((ev) => (
                    <li key={ev.id} className="text-[11px] text-[var(--ink-muted)] leading-relaxed">
                      <span className="font-mono text-[var(--ink-secondary)]">{ev.action}</span> ·{' '}
                      {ev.details} ({formatShortTime(ev.timestamp)})
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        )}
      </Drawer>
    </div>
  );
}
