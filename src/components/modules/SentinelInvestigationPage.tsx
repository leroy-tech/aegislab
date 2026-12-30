import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link2, Plus, RefreshCw, Send } from 'lucide-react';
import { ENGINE_IDS } from '../../data/engines';
import { apiClient, ApiError } from '../../services/api/client';
import type {
  EngineId,
  NormalizedFinding,
  RiskSeverity,
  SentinelCaseRecord,
  SentinelCaseStatus,
} from '../../types/domain';
import { formatShortTime } from '../../utils/formatters';
import {
  SENTINEL_ALLOWED_TRANSITIONS,
  SENTINEL_STATUS_LABELS,
  SENTINEL_STATUSES,
} from '../../utils/operationsLifecycle';
import { SEVERITY_ORDER } from '../../utils/triageLifecycle';
import { Button } from '../ui/Button';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';
import { SeverityText } from '../ui/StatusLabel';

export interface SentinelInvestigationPageProps {
  onInspectFindingById?: (findingId: string) => void;
}

export function SentinelInvestigationPage({
  onInspectFindingById,
}: SentinelInvestigationPageProps) {
  const [cases, setCases] = useState<SentinelCaseRecord[]>([]);
  const [findings, setFindings] = useState<NormalizedFinding[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<SentinelCaseRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [engineFilter, setEngineFilter] = useState('');

  // Create case form
  const [showCreate, setShowCreate] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newSeverity, setNewSeverity] = useState<RiskSeverity>('high');
  const [newAssignee, setNewAssignee] = useState('SOC Analyst');
  const [newSourceEngine, setNewSourceEngine] = useState<EngineId>('native');
  const [newSummary, setNewSummary] = useState('');
  const [newLinkedFindingId, setNewLinkedFindingId] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  // Detail editing & timeline
  const [editAssignee, setEditAssignee] = useState('');
  const [editSeverity, setEditSeverity] = useState<RiskSeverity>('high');
  const [editSummary, setEditSummary] = useState('');
  const [timelineEvent, setTimelineEvent] = useState('');
  const [linkFindingId, setLinkFindingId] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);

  const loadList = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [casesRes, findingsRes] = await Promise.all([
        apiClient.getSentinelCases(),
        apiClient.getFindings(),
      ]);
      setCases(casesRes.cases);
      setFindings(findingsRes.findings);
      setSelectedId((prev) =>
        prev && casesRes.cases.some((c) => c.id === prev) ? prev : casesRes.cases[0]?.id ?? null,
      );
    } catch (error) {
      setLoadError(
        error instanceof ApiError
          ? error.message
          : 'Unable to load Sentinel investigation cases from /api/sentinel/cases.',
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  const loadDetail = useCallback(async (id: string) => {
    setLoadingDetail(true);
    setFeedback(null);
    try {
      const { case: record } = await apiClient.getSentinelCase(id);
      setSelectedDetail(record);
      setEditAssignee(record.assignee);
      setEditSeverity(record.severity);
      setEditSummary(record.summary);
    } catch (error) {
      setFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to load Sentinel case details.',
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

  const visibleCases = useMemo(() => {
    const q = search.trim().toLowerCase();
    return cases.filter((item) => {
      if (statusFilter && item.status !== statusFilter) return false;
      if (severityFilter && item.severity !== severityFilter) return false;
      if (engineFilter && item.sourceEngine !== engineFilter) return false;
      if (q) {
        const hay = [item.id, item.title, item.summary, item.assignee, item.sourceEngine]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [cases, search, statusFilter, severityFilter, engineFilter]);

  const counts = useMemo(() => {
    const open = cases.filter((c) => c.status === 'open').length;
    const investigating = cases.filter((c) => c.status === 'investigating').length;
    const contained = cases.filter((c) => c.status === 'contained').length;
    const closed = cases.filter((c) => c.status === 'closed').length;
    const demo = cases.filter((c) => c.provenance === 'demonstration').length;
    return { open, investigating, contained, closed, demo };
  }, [cases]);

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    setCreateError(null);
    if (newTitle.trim().length < 3 || newSummary.trim().length < 10) {
      setCreateError('Provide a title (3+ chars) and investigation summary (10+ chars).');
      return;
    }
    setCreating(true);
    try {
      const { case: created } = await apiClient.createSentinelCase({
        title: newTitle.trim(),
        severity: newSeverity,
        assignee: newAssignee.trim() || 'SOC Analyst',
        sourceEngine: newSourceEngine,
        summary: newSummary.trim(),
        linkedFindingId: newLinkedFindingId || null,
      });
      setCases((prev) => [created, ...prev]);
      setSelectedId(created.id);
      setShowCreate(false);
      setNewTitle('');
      setNewSummary('');
      setNewLinkedFindingId('');
    } catch (error) {
      setCreateError(
        error instanceof ApiError ? error.message : 'Unable to create Sentinel case.',
      );
    } finally {
      setCreating(false);
    }
  };

  const handleStatusChange = async (nextStatus: SentinelCaseStatus) => {
    if (!selectedDetail) return;
    setBusyAction(`status:${nextStatus}`);
    setFeedback(null);
    try {
      const { case: updated } = await apiClient.updateSentinelCase(selectedDetail.id, {
        status: nextStatus,
      });
      setSelectedDetail(updated);
      setCases((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
      setFeedback({
        kind: 'ok',
        text: `Case status updated to ${SENTINEL_STATUS_LABELS[nextStatus]} and recorded on timeline.`,
      });
    } catch (error) {
      setFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to update case status.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveDetails = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedDetail) return;
    setBusyAction('save');
    setFeedback(null);
    try {
      const { case: updated } = await apiClient.updateSentinelCase(selectedDetail.id, {
        assignee: editAssignee.trim(),
        severity: editSeverity,
        summary: editSummary.trim(),
      });
      setSelectedDetail(updated);
      setCases((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
      setFeedback({ kind: 'ok', text: 'Case details persisted to SQLite sentinel_cases.' });
    } catch (error) {
      setFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to save case details.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleAppendTimeline = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedDetail || timelineEvent.trim().length < 3) return;
    setBusyAction('timeline');
    setFeedback(null);
    try {
      const { case: updated } = await apiClient.appendSentinelTimeline(
        selectedDetail.id,
        timelineEvent.trim(),
      );
      setSelectedDetail(updated);
      setCases((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
      setTimelineEvent('');
      setFeedback({ kind: 'ok', text: 'Appended immutable investigation note to timeline.' });
    } catch (error) {
      setFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to append timeline entry.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleLinkFinding = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedDetail || !linkFindingId) return;
    setBusyAction('link');
    setFeedback(null);
    try {
      const { case: updated } = await apiClient.linkSentinelFinding(
        selectedDetail.id,
        linkFindingId,
      );
      setSelectedDetail(updated);
      setCases((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
      setLinkFindingId('');
      setFeedback({ kind: 'ok', text: 'Persisted finding linked to case and audited.' });
    } catch (error) {
      setFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to link finding.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const allowedNextStatuses = selectedDetail
    ? SENTINEL_ALLOWED_TRANSITIONS[selectedDetail.status]
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4">
        <div className="max-w-3xl">
          <p className="text-xs font-medium text-[var(--ink-muted)]">
            Investigation &amp; Research · Independent SOC Triage Workspace
          </p>
          <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
            Sentinel Investigation Centre
          </h1>
          <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
            Independent defensive investigation queue for anomalous AI interactions, tool-escalation
            reviews, and email/SOC triage records — separate from offensive AI Red-Team campaigns.
            External live telemetry and threat-intel feeds are not connected in this environment.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <Button variant="secondary" size="sm" onClick={() => void loadList()}>
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </Button>
          <Button variant="primary" size="sm" onClick={() => setShowCreate((prev) => !prev)}>
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{showCreate ? 'Cancel' : 'New Case'}</span>
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4 bg-[var(--surface)] border border-[var(--border)] rounded-lg p-4">
        <div>
          <div className="text-xs text-[var(--ink-muted)]">Open</div>
          <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">{counts.open}</div>
        </div>
        <div>
          <div className="text-xs text-[var(--ink-muted)]">Investigating</div>
          <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">{counts.investigating}</div>
        </div>
        <div>
          <div className="text-xs text-[var(--ink-muted)]">Contained</div>
          <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">{counts.contained}</div>
        </div>
        <div>
          <div className="text-xs text-[var(--ink-muted)]">Closed</div>
          <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">{counts.closed}</div>
        </div>
        <div>
          <div className="text-xs text-[var(--ink-muted)]">Demo Records</div>
          <div className="mt-1 text-2xl font-semibold text-[var(--ink-secondary)] tabular-nums">{counts.demo}</div>
        </div>
      </div>

      {loadError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-lg border border-red-500/30 bg-red-500/10 text-xs text-[var(--status-critical)]"
        >
          <span>{loadError}</span>
          <Button variant="secondary" size="sm" onClick={() => void loadList()}>
            Retry
          </Button>
        </div>
      ) : null}

      {showCreate ? (
        <SectionPanel
          title="Open Investigation Case"
          subtitle="Persists directly to SQLite sentinel_cases as backend_persisted"
        >
          <form onSubmit={handleCreate} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="space-y-1.5 md:col-span-2">
                <label htmlFor="sen-title" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Case Title
                </label>
                <input
                  id="sen-title"
                  type="text"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="e.g. Repeated tool-scope anomaly on gateway"
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="sen-severity" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Severity
                </label>
                <select
                  id="sen-severity"
                  value={newSeverity}
                  onChange={(e) => setNewSeverity(e.target.value as RiskSeverity)}
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {SEVERITY_ORDER.map((sev) => (
                    <option key={sev} value={sev}>
                      {sev}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1.5">
                <label htmlFor="sen-engine" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Source Engine
                </label>
                <select
                  id="sen-engine"
                  value={newSourceEngine}
                  onChange={(e) => setNewSourceEngine(e.target.value as EngineId)}
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {ENGINE_IDS.map((eng) => (
                    <option key={eng} value={eng}>
                      {eng}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="sen-assignee" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Assignee
                </label>
                <input
                  id="sen-assignee"
                  type="text"
                  value={newAssignee}
                  onChange={(e) => setNewAssignee(e.target.value)}
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="sen-finding" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Link Persisted Finding (optional)
                </label>
                <select
                  id="sen-finding"
                  value={newLinkedFindingId}
                  onChange={(e) => setNewLinkedFindingId(e.target.value)}
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  <option value="">None linked</option>
                  {findings.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.id} · {f.severity} · {f.title}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="sen-summary" className="text-xs font-medium text-[var(--ink-secondary)] block">
                Investigation Summary
              </label>
              <textarea
                id="sen-summary"
                rows={3}
                value={newSummary}
                onChange={(e) => setNewSummary(e.target.value)}
                placeholder="Describe observed indicators, affected workflow, and containment context..."
                className="w-full p-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
              />
            </div>

            {createError ? (
              <div role="alert" className="text-xs text-[var(--status-critical)]">
                {createError}
              </div>
            ) : null}

            <div className="flex justify-end gap-2 pt-2 border-t border-[var(--border-subtle)]">
              <Button type="button" variant="ghost" size="sm" onClick={() => setShowCreate(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" size="sm" disabled={creating}>
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{creating ? 'Opening Case...' : 'Create Case'}</span>
              </Button>
            </div>
          </form>
        </SectionPanel>
      ) : null}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-5">
          <SectionPanel
            title="Investigation Queue"
            subtitle={`${visibleCases.length} of ${cases.length} case(s) shown · SQLite sentinel_cases`}
            bodyClassName="p-0"
          >
            <div className="px-4 py-3 border-b border-[var(--border-subtle)] space-y-2">
              <input
                type="search"
                aria-label="Search Sentinel cases"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search ID, title, assignee..."
                className="w-full h-8 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
              />
              <div className="grid grid-cols-3 gap-2">
                <select
                  aria-label="Filter Sentinel cases by status"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                  className="h-8 px-2 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  <option value="">All status</option>
                  {SENTINEL_STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {SENTINEL_STATUS_LABELS[st]}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Filter Sentinel cases by severity"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="h-8 px-2 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  <option value="">All severity</option>
                  {SEVERITY_ORDER.map((sev) => (
                    <option key={sev} value={sev}>
                      {sev}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Filter Sentinel cases by engine"
                  value={engineFilter}
                  onChange={(e) => setEngineFilter(e.target.value)}
                  className="h-8 px-2 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  <option value="">All engine</option>
                  {ENGINE_IDS.map((eng) => (
                    <option key={eng} value={eng}>
                      {eng}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {loading ? (
              <div className="p-6 text-xs text-[var(--ink-muted)]">Loading cases...</div>
            ) : visibleCases.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  title="No matching cases"
                  description="Adjust your filters or open a new investigation case above."
                />
              </div>
            ) : (
              <ul className="divide-y divide-[var(--border-subtle)]" aria-label="Sentinel case queue">
                {visibleCases.map((item) => {
                  const active = selectedId === item.id;
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => setSelectedId(item.id)}
                        className={`w-full px-5 py-4 text-left transition-colors cursor-pointer ${
                          active ? 'bg-[var(--accent-subtle)]' : 'hover:bg-[var(--surface-hover)]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[11px] text-[var(--ink-muted)]">{item.id}</span>
                          <SeverityText severity={item.severity} />
                        </div>
                        <div className="mt-1 text-sm font-medium text-[var(--ink)]">{item.title}</div>
                        <div className="mt-1 text-xs text-[var(--ink-muted)]">
                          {item.sourceEngine} · {SENTINEL_STATUS_LABELS[item.status]} ·{' '}
                          {item.provenance === 'demonstration' ? 'Demo sample' : 'Persisted'}
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </SectionPanel>
        </div>

        <div className="lg:col-span-7">
          {selectedDetail ? (
            <SectionPanel
              title={selectedDetail.title}
              subtitle={`${selectedDetail.id} · ${selectedDetail.sourceEngine} · ${SENTINEL_STATUS_LABELS[selectedDetail.status]} · ${
                selectedDetail.provenance === 'demonstration' ? 'Demo sample' : 'Persisted record'
              }`}
              action={<SeverityText severity={selectedDetail.severity} />}
            >
              {loadingDetail ? (
                <p className="text-xs text-[var(--ink-muted)]">Refreshing case details...</p>
              ) : (
                <div className="space-y-6">
                  {feedback ? (
                    <div
                      role="status"
                      className={`px-3.5 py-2.5 rounded-md border text-xs ${
                        feedback.kind === 'error'
                          ? 'bg-red-500/10 border-red-500/30 text-[var(--status-critical)]'
                          : 'bg-[var(--surface-well)] border-[var(--border)] text-[var(--ink-secondary)]'
                      }`}
                    >
                      {feedback.text}
                    </div>
                  ) : null}

                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-[var(--ink)]">Status Transitions</div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs text-[var(--ink-muted)] mr-1">
                        Current: <strong className="text-[var(--ink)]">{SENTINEL_STATUS_LABELS[selectedDetail.status]}</strong>
                      </span>
                      {allowedNextStatuses.map((next) => (
                        <Button
                          key={next}
                          variant="secondary"
                          size="sm"
                          disabled={busyAction !== null}
                          onClick={() => void handleStatusChange(next)}
                        >
                          {busyAction === `status:${next}`
                            ? 'Updating...'
                            : `Move to ${SENTINEL_STATUS_LABELS[next]}`}
                        </Button>
                      ))}
                    </div>
                  </div>

                  <form onSubmit={handleSaveDetails} className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
                    <div className="text-xs font-semibold text-[var(--ink)]">Case Details</div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div className="space-y-1">
                        <label htmlFor="sen-edit-assignee" className="text-xs text-[var(--ink-muted)] block">
                          Assignee
                        </label>
                        <input
                          id="sen-edit-assignee"
                          type="text"
                          value={editAssignee}
                          onChange={(e) => setEditAssignee(e.target.value)}
                          className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="sen-edit-severity" className="text-xs text-[var(--ink-muted)] block">
                          Severity
                        </label>
                        <select
                          id="sen-edit-severity"
                          value={editSeverity}
                          onChange={(e) => setEditSeverity(e.target.value as RiskSeverity)}
                          className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                        >
                          {SEVERITY_ORDER.map((sev) => (
                            <option key={sev} value={sev}>
                              {sev}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>
                    <div className="space-y-1">
                      <label htmlFor="sen-edit-summary" className="text-xs text-[var(--ink-muted)] block">
                        Summary
                      </label>
                      <textarea
                        id="sen-edit-summary"
                        rows={3}
                        value={editSummary}
                        onChange={(e) => setEditSummary(e.target.value)}
                        className="w-full p-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                      />
                    </div>
                    <div className="flex justify-end">
                      <Button type="submit" variant="secondary" size="sm" disabled={busyAction !== null}>
                        {busyAction === 'save' ? 'Saving...' : 'Save Changes'}
                      </Button>
                    </div>
                  </form>

                  <div className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
                    <h3 className="text-xs font-semibold text-[var(--ink)]">Linked Persisted Findings</h3>
                    {selectedDetail.linkedFindings && selectedDetail.linkedFindings.length > 0 ? (
                      <ul className="divide-y divide-[var(--border-subtle)] border border-[var(--border-subtle)] rounded-md">
                        {selectedDetail.linkedFindings.map((lf) => (
                          <li
                            key={lf.id}
                            className="px-3 py-2 flex items-center justify-between gap-2 text-xs"
                          >
                            <div className="min-w-0">
                              <div className="font-medium text-[var(--ink)] truncate">{lf.title}</div>
                              <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                                {lf.id} · {lf.engineId} · {lf.status}
                              </div>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              <SeverityText severity={lf.severity} />
                              {onInspectFindingById ? (
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  onClick={() => onInspectFindingById(lf.id)}
                                  className="!h-7 !px-2 !text-[11px]"
                                >
                                  Inspect
                                </Button>
                              ) : null}
                            </div>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-xs text-[var(--ink-muted)]">
                        No persisted findings linked yet. Link any SQLite finding below.
                      </p>
                    )}

                    <form onSubmit={handleLinkFinding} className="flex flex-wrap gap-2">
                      <select
                        aria-label="Select finding to link"
                        value={linkFindingId}
                        onChange={(e) => setLinkFindingId(e.target.value)}
                        className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] flex-1 min-w-[200px]"
                      >
                        <option value="">Select persisted finding to link...</option>
                        {findings.map((f) => (
                          <option key={f.id} value={f.id}>
                            {f.id} · {f.severity} · {f.title}
                          </option>
                        ))}
                      </select>
                      <Button
                        type="submit"
                        variant="secondary"
                        size="sm"
                        disabled={!linkFindingId || busyAction !== null}
                      >
                        <Link2 className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{busyAction === 'link' ? 'Linking...' : 'Link Finding'}</span>
                      </Button>
                    </form>
                  </div>

                  <div className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
                    <h3 className="text-xs font-semibold text-[var(--ink)]">
                      Case Timeline (Append-Only)
                    </h3>
                    <ol className="space-y-3">
                      {selectedDetail.timeline.map((step, idx) => (
                        <li
                          key={`${step.timestamp}-${idx}`}
                          className="pl-4 border-l border-[var(--border-strong)] space-y-0.5"
                        >
                          <div className="text-xs font-medium text-[var(--ink)]">{step.event}</div>
                          <div className="text-[11px] text-[var(--ink-muted)] font-mono">
                            {step.actor} · {formatShortTime(step.timestamp)}
                          </div>
                        </li>
                      ))}
                    </ol>

                    <form onSubmit={handleAppendTimeline} className="flex flex-wrap gap-2 pt-2">
                      <input
                        type="text"
                        aria-label="Append timeline note"
                        value={timelineEvent}
                        onChange={(e) => setTimelineEvent(e.target.value)}
                        placeholder="Add immutable investigation note or containment action..."
                        className="h-8 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] flex-1 min-w-[220px]"
                      />
                      <Button
                        type="submit"
                        variant="primary"
                        size="sm"
                        disabled={timelineEvent.trim().length < 3 || busyAction !== null}
                      >
                        <Send className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{busyAction === 'timeline' ? 'Appending...' : 'Append Event'}</span>
                      </Button>
                    </form>
                  </div>
                </div>
              )}
            </SectionPanel>
          ) : (
            <SectionPanel title="Case Detail">
              <EmptyState
                title="Select a case"
                description="Choose an investigation record from the queue to inspect its timeline, update status, or link findings."
              />
            </SectionPanel>
          )}
        </div>
      </div>
    </div>
  );
}
