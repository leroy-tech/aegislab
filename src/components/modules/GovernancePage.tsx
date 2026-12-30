import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link2, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { apiClient, ApiError } from '../../services/api/client';
import type {
  GovernanceControlRecord,
  GovernanceStatus,
  NormalizedFinding,
} from '../../types/domain';
import { formatShortTime } from '../../utils/formatters';
import {
  GOVERNANCE_STATUS_DESCRIPTIONS,
  GOVERNANCE_STATUS_LABELS,
  GOVERNANCE_STATUSES,
} from '../../utils/operationsLifecycle';
import { Button } from '../ui/Button';
import { DataTable, type DataTableColumn } from '../ui/DataTable';
import { Drawer } from '../ui/Drawer';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';
import { SeverityText } from '../ui/StatusLabel';

export interface GovernancePageProps {
  onInspectFindingById?: (findingId: string) => void;
}

export function GovernancePage({ onInspectFindingById }: GovernancePageProps) {
  const [controls, setControls] = useState<GovernanceControlRecord[]>([]);
  const [findings, setFindings] = useState<NormalizedFinding[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [frameworkFilter, setFrameworkFilter] = useState('');
  const [domainFilter, setDomainFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  // Create form
  const [showCreate, setShowCreate] = useState(false);
  const [newFramework, setNewFramework] = useState('OWASP LLM Top 10');
  const [newCode, setNewCode] = useState('');
  const [newTitle, setNewTitle] = useState('');
  const [newDomain, setNewDomain] = useState('Application Security');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  // Detail drawer
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<GovernanceControlRecord | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [editStatus, setEditStatus] = useState<GovernanceStatus>('planned');
  const [reviewNote, setReviewNote] = useState('');
  const [evidenceFindingId, setEvidenceFindingId] = useState('');
  const [evidenceNote, setEvidenceNote] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [detailFeedback, setDetailFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(
    null,
  );

  const loadData = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [ctrlRes, findRes] = await Promise.all([
        apiClient.getGovernanceControls(),
        apiClient.getFindings(),
      ]);
      setControls(ctrlRes.controls);
      setFindings(findRes.findings);
    } catch (error) {
      setLoadError(
        error instanceof ApiError
          ? error.message
          : 'Unable to load governance controls from /api/governance/controls.',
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
      const { control } = await apiClient.getGovernanceControl(id);
      setSelectedDetail(control);
      setEditStatus(control.status);
      setReviewNote('');
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to load control details.',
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

  const frameworks = useMemo(
    () => Array.from(new Set(controls.map((c) => c.framework))).sort(),
    [controls],
  );
  const domains = useMemo(
    () => Array.from(new Set(controls.map((c) => c.domain))).sort(),
    [controls],
  );

  const visibleControls = useMemo(() => {
    const q = search.trim().toLowerCase();
    return controls.filter((c) => {
      if (frameworkFilter && c.framework !== frameworkFilter) return false;
      if (domainFilter && c.domain !== domainFilter) return false;
      if (statusFilter && c.status !== statusFilter) return false;
      if (q) {
        const hay = [c.id, c.framework, c.controlCode, c.title, c.domain].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [controls, search, frameworkFilter, domainFilter, statusFilter]);

  const counts = useMemo(() => {
    const byStatus: Record<GovernanceStatus, number> = {
      planned: 0,
      partial: 0,
      mapped: 0,
      reviewed: 0,
    };
    let evidenceTotal = 0;
    for (const c of controls) {
      byStatus[c.status] += 1;
      evidenceTotal += c.evidenceCount ?? 0;
    }
    return { byStatus, evidenceTotal };
  }, [controls]);

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    setCreateError(null);
    if (!newFramework.trim() || !newCode.trim() || newTitle.trim().length < 3 || !newDomain.trim()) {
      setCreateError('Provide framework, control code, title (3+ chars), and domain.');
      return;
    }
    setCreating(true);
    try {
      const { control } = await apiClient.createGovernanceControl({
        framework: newFramework.trim(),
        controlCode: newCode.trim(),
        title: newTitle.trim(),
        domain: newDomain.trim(),
        status: 'planned',
      });
      setControls((prev) => [...prev, control]);
      setNewCode('');
      setNewTitle('');
      setShowCreate(false);
      setSelectedId(control.id);
    } catch (error) {
      setCreateError(
        error instanceof ApiError ? error.message : 'Unable to create governance control.',
      );
    } finally {
      setCreating(false);
    }
  };

  const handleSaveStatus = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedDetail) return;
    setBusyAction('status');
    setDetailFeedback(null);
    try {
      const { control } = await apiClient.updateGovernanceControl(selectedDetail.id, {
        status: editStatus,
        reviewNote: reviewNote.trim() || undefined,
      });
      setSelectedDetail(control);
      setControls((prev) => prev.map((c) => (c.id === control.id ? control : c)));
      setReviewNote('');
      setDetailFeedback({
        kind: 'ok',
        text: `Control review status updated to "${GOVERNANCE_STATUS_LABELS[control.status]}" and logged to audit_logs.`,
      });
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to update control status.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddEvidence = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedDetail || evidenceNote.trim().length < 3) return;
    setBusyAction('evidence');
    setDetailFeedback(null);
    try {
      const { control } = await apiClient.addGovernanceEvidence(selectedDetail.id, {
        findingId: evidenceFindingId || null,
        evidenceNote: evidenceNote.trim(),
      });
      setSelectedDetail(control);
      setControls((prev) => prev.map((c) => (c.id === control.id ? control : c)));
      setEvidenceFindingId('');
      setEvidenceNote('');
      setDetailFeedback({
        kind: 'ok',
        text: `Evidence linked. Control status remains "${GOVERNANCE_STATUS_LABELS[control.status]}" until manually reviewed.`,
      });
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to link evidence.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteEvidence = async (linkId: string) => {
    setBusyAction(`del:${linkId}`);
    setDetailFeedback(null);
    try {
      const { control } = await apiClient.deleteGovernanceEvidence(linkId);
      if (control) {
        setSelectedDetail(control);
        setControls((prev) => prev.map((c) => (c.id === control.id ? control : c)));
      }
      setDetailFeedback({ kind: 'ok', text: `Removed evidence link ${linkId}.` });
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to remove evidence link.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const columns: DataTableColumn<GovernanceControlRecord>[] = [
    {
      key: 'code',
      header: 'Control',
      render: (row) => (
        <div>
          <div className="font-mono text-xs text-[var(--ink-muted)]">
            {row.framework} · {row.controlCode}
          </div>
          <div className="text-sm font-medium text-[var(--ink)] mt-0.5">{row.title}</div>
        </div>
      ),
    },
    {
      key: 'domain',
      header: 'Domain',
      render: (row) => <span className="text-xs text-[var(--ink-secondary)]">{row.domain}</span>,
    },
    {
      key: 'status',
      header: 'Review Status',
      render: (row) => (
        <span className="text-xs font-medium text-[var(--ink)] whitespace-nowrap">
          {GOVERNANCE_STATUS_LABELS[row.status]}
        </span>
      ),
    },
    {
      key: 'evidence',
      header: 'Evidence Links',
      align: 'right',
      render: (row) => (
        <span className="font-mono text-xs text-[var(--ink-secondary)] tabular-nums">
          {row.evidenceCount ?? 0}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4">
        <div className="max-w-3xl">
          <p className="text-xs font-medium text-[var(--ink-muted)]">
            Governance &amp; Trust · Control Registry &amp; Evidence Mapping
          </p>
          <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
            AI Governance &amp; Compliance
          </h1>
          <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
            Map AI security framework controls to persisted SQLite findings and manual evidence
            notes. Attaching evidence never automatically marks a control satisfied — compliance
            status requires explicit human review.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <Button variant="secondary" size="sm" onClick={() => void loadData()}>
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </Button>
          <Button variant="primary" size="sm" onClick={() => setShowCreate((prev) => !prev)}>
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{showCreate ? 'Cancel' : 'New Control'}</span>
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4 bg-[var(--surface)] border border-[var(--border)] rounded-lg p-4">
        <div>
          <div className="text-xs text-[var(--ink-muted)]">Not Assessed</div>
          <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
            {counts.byStatus.planned}
          </div>
        </div>
        <div>
          <div className="text-xs text-[var(--ink-muted)]">Partially Satisfied</div>
          <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
            {counts.byStatus.partial}
          </div>
        </div>
        <div>
          <div className="text-xs text-[var(--ink-muted)]">Evidence Mapped</div>
          <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
            {counts.byStatus.mapped}
          </div>
        </div>
        <div>
          <div className="text-xs text-[var(--ink-muted)]">Satisfied (Reviewed)</div>
          <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
            {counts.byStatus.reviewed}
          </div>
        </div>
        <div>
          <div className="text-xs text-[var(--ink-muted)]">Evidence Links</div>
          <div className="mt-1 text-2xl font-semibold text-[var(--ink-secondary)] tabular-nums">
            {counts.evidenceTotal}
          </div>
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

      {showCreate ? (
        <SectionPanel
          title="Register Governance Control"
          subtitle="Starts as Not Assessed (planned) in SQLite governance_controls"
        >
          <form onSubmit={handleCreate} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="gov-framework" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Framework
                </label>
                <input
                  id="gov-framework"
                  type="text"
                  value={newFramework}
                  onChange={(e) => setNewFramework(e.target.value)}
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="gov-code" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Control Code
                </label>
                <input
                  id="gov-code"
                  type="text"
                  value={newCode}
                  onChange={(e) => setNewCode(e.target.value)}
                  placeholder="e.g. LLM06"
                  className="w-full h-9 px-3 text-xs font-mono rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="space-y-1.5 md:col-span-2">
                <label htmlFor="gov-title" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Control Title
                </label>
                <input
                  id="gov-title"
                  type="text"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="e.g. Excessive agency prevention & tool scoping"
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
            </div>

            <div className="space-y-1.5 max-w-md">
              <label htmlFor="gov-domain" className="text-xs font-medium text-[var(--ink-secondary)] block">
                Domain
              </label>
              <input
                id="gov-domain"
                type="text"
                value={newDomain}
                onChange={(e) => setNewDomain(e.target.value)}
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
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
                {creating ? 'Creating...' : 'Save Control'}
              </Button>
            </div>
          </form>
        </SectionPanel>
      ) : null}

      <SectionPanel
        title="Control Registry"
        subtitle={`${visibleControls.length} of ${controls.length} control(s) · Click any row to attach evidence or record manual review.`}
        bodyClassName="p-0"
      >
        <div className="px-5 py-3 border-b border-[var(--border-subtle)] flex flex-wrap gap-2">
          <input
            type="search"
            aria-label="Search governance controls"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search framework, code, title, domain..."
            className="h-8 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] flex-1 min-w-[200px]"
          />
          <select
            aria-label="Filter controls by framework"
            value={frameworkFilter}
            onChange={(e) => setFrameworkFilter(e.target.value)}
            className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
          >
            <option value="">All frameworks</option>
            {frameworks.map((fw) => (
              <option key={fw} value={fw}>
                {fw}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter controls by domain"
            value={domainFilter}
            onChange={(e) => setDomainFilter(e.target.value)}
            className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
          >
            <option value="">All domains</option>
            {domains.map((dom) => (
              <option key={dom} value={dom}>
                {dom}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter controls by review status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
          >
            <option value="">All statuses</option>
            {GOVERNANCE_STATUSES.map((st) => (
              <option key={st} value={st}>
                {GOVERNANCE_STATUS_LABELS[st]}
              </option>
            ))}
          </select>
        </div>

        {loading ? (
          <div className="p-6 text-xs text-[var(--ink-muted)]">Loading governance controls...</div>
        ) : (
          <DataTable
            ariaLabel="Governance controls table"
            columns={columns}
            rows={visibleControls}
            rowKey={(row) => row.id}
            onRowClick={(row) => setSelectedId(row.id)}
            emptyState={
              <EmptyState
                title="No matching controls"
                description="Clear filters or register a new framework control above."
              />
            }
          />
        )}
      </SectionPanel>

      <Drawer
        open={Boolean(selectedId)}
        onClose={() => setSelectedId(null)}
        title={selectedDetail ? `${selectedDetail.framework} ${selectedDetail.controlCode}` : 'Control Details'}
        subtitle={selectedDetail ? `${selectedDetail.title} · ${selectedDetail.domain}` : 'Loading...'}
      >
        {loadingDetail || !selectedDetail ? (
          <p className="text-xs text-[var(--ink-muted)]">Loading control details...</p>
        ) : (
          <div className="space-y-6">
            {detailFeedback ? (
              <div
                role="status"
                className={`px-3.5 py-2.5 rounded-md border text-xs ${
                  detailFeedback.kind === 'error'
                    ? 'bg-red-500/10 border-red-500/30 text-[var(--status-critical)]'
                    : 'bg-[var(--surface-well)] border-[var(--border)] text-[var(--ink-secondary)]'
                }`}
              >
                {detailFeedback.text}
              </div>
            ) : null}

            <form onSubmit={handleSaveStatus} className="space-y-3">
              <div className="text-xs font-semibold text-[var(--ink)]">Manual Review Status</div>
              <div className="space-y-1">
                <label htmlFor="gov-edit-status" className="text-xs text-[var(--ink-muted)] block">
                  Status
                </label>
                <select
                  id="gov-edit-status"
                  value={editStatus}
                  onChange={(e) => setEditStatus(e.target.value as GovernanceStatus)}
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {GOVERNANCE_STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {GOVERNANCE_STATUS_LABELS[st]}
                    </option>
                  ))}
                </select>
                <p className="text-[11px] text-[var(--ink-muted)]">
                  {GOVERNANCE_STATUS_DESCRIPTIONS[editStatus]}
                </p>
              </div>
              <div className="space-y-1">
                <label htmlFor="gov-review-note" className="text-xs text-[var(--ink-muted)] block">
                  Review Note (optional — recorded in audit log)
                </label>
                <input
                  id="gov-review-note"
                  type="text"
                  value={reviewNote}
                  onChange={(e) => setReviewNote(e.target.value)}
                  placeholder="Document rationale for status change..."
                  className="w-full h-8 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="flex justify-end">
                <Button type="submit" variant="primary" size="sm" disabled={busyAction !== null}>
                  {busyAction === 'status' ? 'Saving...' : 'Update Review Status'}
                </Button>
              </div>
            </form>

            <div className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
              <div className="text-xs font-semibold text-[var(--ink)]">
                Linked Evidence ({selectedDetail.evidenceLinks?.length ?? 0})
              </div>
              <p className="text-[11px] text-[var(--ink-muted)]">
                Attaching evidence links records supporting context only. It does not automatically
                mark this control Satisfied (Reviewed).
              </p>

              {selectedDetail.evidenceLinks && selectedDetail.evidenceLinks.length > 0 ? (
                <ul className="divide-y divide-[var(--border-subtle)] border border-[var(--border-subtle)] rounded-md">
                  {selectedDetail.evidenceLinks.map((link) => (
                    <li key={link.id} className="p-3 text-xs space-y-1.5">
                      <div className="flex items-start justify-between gap-2">
                        <div className="text-[var(--ink)]">{link.evidenceNote}</div>
                        <button
                          type="button"
                          onClick={() => void handleDeleteEvidence(link.id)}
                          disabled={busyAction !== null}
                          aria-label={`Remove evidence link ${link.id}`}
                          className="text-[var(--ink-muted)] hover:text-[var(--status-critical)] cursor-pointer shrink-0"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </div>
                      {link.findingId ? (
                        <div className="flex flex-wrap items-center gap-2 text-[11px]">
                          <span className="font-mono text-[var(--ink-muted)]">{link.findingId}</span>
                          {link.findingSeverity ? (
                            <SeverityText severity={link.findingSeverity} />
                          ) : null}
                          {link.findingTitle ? (
                            <span className="text-[var(--ink-secondary)] truncate">{link.findingTitle}</span>
                          ) : null}
                          {onInspectFindingById ? (
                            <button
                              type="button"
                              onClick={() => onInspectFindingById(link.findingId!)}
                              className="underline text-[var(--accent)] cursor-pointer"
                            >
                              Inspect
                            </button>
                          ) : null}
                        </div>
                      ) : null}
                      <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                        {link.id} · {link.provenance === 'demonstration' ? 'Demo sample' : 'Persisted'} ·{' '}
                        {formatShortTime(link.createdAt)}
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-[var(--ink-muted)]">No evidence linked to this control yet.</p>
              )}

              <form onSubmit={handleAddEvidence} className="space-y-2.5 pt-2">
                <div className="space-y-1">
                  <label htmlFor="gov-ev-finding" className="text-xs text-[var(--ink-muted)] block">
                    Link Persisted Finding (optional)
                  </label>
                  <select
                    id="gov-ev-finding"
                    value={evidenceFindingId}
                    onChange={(e) => setEvidenceFindingId(e.target.value)}
                    className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  >
                    <option value="">Evidence note only (no finding linked)</option>
                    {findings.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.id} · {f.severity} · {f.title}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1">
                  <label htmlFor="gov-ev-note" className="text-xs text-[var(--ink-muted)] block">
                    Evidence Note
                  </label>
                  <textarea
                    id="gov-ev-note"
                    rows={2}
                    value={evidenceNote}
                    onChange={(e) => setEvidenceNote(e.target.value)}
                    placeholder="Describe supporting policy, test artifact, or review note..."
                    className="w-full p-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  />
                </div>
                <div className="flex justify-end">
                  <Button
                    type="submit"
                    variant="secondary"
                    size="sm"
                    disabled={evidenceNote.trim().length < 3 || busyAction !== null}
                  >
                    <Link2 className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{busyAction === 'evidence' ? 'Linking...' : 'Link Evidence'}</span>
                  </Button>
                </div>
              </form>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
