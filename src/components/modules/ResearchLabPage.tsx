import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link2, Plus, RefreshCw, Send } from 'lucide-react';
import { COVERAGE_CATEGORIES, EXTERNAL_V1_ENGINES } from '../../data/engines';
import { apiClient, ApiError } from '../../services/api/client';
import type {
  AssessmentJobRecord,
  EngineId,
  ResearchExperimentRecord,
  ResearchExperimentStatus,
} from '../../types/domain';
import { formatShortTime } from '../../utils/formatters';
import {
  RESEARCH_ALLOWED_TRANSITIONS,
  RESEARCH_STATUS_LABELS,
  RESEARCH_STATUSES,
} from '../../utils/operationsLifecycle';
import { Button } from '../ui/Button';
import { DataTable, type DataTableColumn } from '../ui/DataTable';
import { Drawer } from '../ui/Drawer';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';

export function ResearchLabPage() {
  const [experiments, setExperiments] = useState<ResearchExperimentRecord[]>([]);
  const [jobs, setJobs] = useState<AssessmentJobRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');

  // Create form
  const [title, setTitle] = useState('');
  const [hypothesis, setHypothesis] = useState('');
  const [targetCategory, setTargetCategory] = useState(COVERAGE_CATEGORIES[0]);
  const [datasetRef, setDatasetRef] = useState('');
  const [enginesPlanned, setEnginesPlanned] = useState<EngineId[]>(['pyrit', 'promptfoo']);
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Detail drawer
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<ResearchExperimentRecord | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [editTitle, setEditTitle] = useState('');
  const [editHypothesis, setEditHypothesis] = useState('');
  const [editCategory, setEditCategory] = useState('');
  const [editDatasetRef, setEditDatasetRef] = useState('');
  const [editEngines, setEditEngines] = useState<EngineId[]>([]);
  const [noteInput, setNoteInput] = useState('');
  const [linkJobId, setLinkJobId] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [detailFeedback, setDetailFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(
    null,
  );

  const loadData = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [expRes, jobsRes] = await Promise.all([
        apiClient.getResearchExperiments(),
        apiClient.getJobs(),
      ]);
      setExperiments(expRes.experiments);
      setJobs(jobsRes.jobs);
    } catch (error) {
      setLoadError(
        error instanceof ApiError
          ? error.message
          : 'Unable to load experiments from /api/research/experiments.',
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
      const { experiment } = await apiClient.getResearchExperiment(id);
      setSelectedDetail(experiment);
      setEditTitle(experiment.title);
      setEditHypothesis(experiment.hypothesis);
      setEditCategory(experiment.targetCategory);
      setEditDatasetRef(experiment.datasetRef);
      setEditEngines(experiment.enginesPlanned);
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to load experiment details.',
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

  const toggleEngine = (id: EngineId) => {
    setEnginesPlanned((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const toggleEditEngine = (id: EngineId) => {
    setEditEngines((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const visibleExperiments = useMemo(() => {
    const q = search.trim().toLowerCase();
    return experiments.filter((exp) => {
      if (statusFilter && exp.status !== statusFilter) return false;
      if (categoryFilter && exp.targetCategory !== categoryFilter) return false;
      if (q) {
        const hay = [exp.id, exp.title, exp.hypothesis, exp.datasetRef, exp.targetCategory]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [experiments, search, statusFilter, categoryFilter]);

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    setErrorMsg(null);
    if (title.trim().length < 3 || hypothesis.trim().length < 10) {
      setErrorMsg('Provide a title (3+ chars) and hypothesis (10+ chars).');
      return;
    }
    setSaving(true);
    try {
      const { experiment } = await apiClient.createResearchExperiment({
        title: title.trim(),
        hypothesis: hypothesis.trim(),
        targetCategory,
        enginesPlanned: enginesPlanned.length > 0 ? enginesPlanned : ['native'],
        datasetRef: datasetRef.trim(),
      });
      setExperiments((prev) => [experiment, ...prev]);
      setTitle('');
      setHypothesis('');
      setDatasetRef('');
      setSelectedId(experiment.id);
    } catch (error) {
      setErrorMsg(error instanceof ApiError ? error.message : 'Unable to save experiment.');
    } finally {
      setSaving(false);
    }
  };

  const handleSaveEdit = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedDetail) return;
    setBusyAction('save');
    setDetailFeedback(null);
    try {
      const { experiment } = await apiClient.updateResearchExperiment(selectedDetail.id, {
        title: editTitle.trim(),
        hypothesis: editHypothesis.trim(),
        targetCategory: editCategory,
        datasetRef: editDatasetRef.trim(),
        enginesPlanned: editEngines.length > 0 ? editEngines : ['native'],
      });
      setSelectedDetail(experiment);
      setExperiments((prev) => prev.map((e) => (e.id === experiment.id ? experiment : e)));
      setDetailFeedback({ kind: 'ok', text: 'Experiment updates saved to SQLite.' });
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to update experiment.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleStatusTransition = async (nextStatus: ResearchExperimentStatus) => {
    if (!selectedDetail) return;
    setBusyAction(`status:${nextStatus}`);
    setDetailFeedback(null);
    try {
      const { experiment } = await apiClient.updateResearchExperiment(selectedDetail.id, {
        status: nextStatus,
      });
      setSelectedDetail(experiment);
      setExperiments((prev) => prev.map((e) => (e.id === experiment.id ? experiment : e)));
      setDetailFeedback({
        kind: 'ok',
        text: `Status moved to ${RESEARCH_STATUS_LABELS[nextStatus]}.`,
      });
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Status transition rejected.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddNote = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedDetail || noteInput.trim().length < 3) return;
    setBusyAction('note');
    setDetailFeedback(null);
    try {
      const { experiment } = await apiClient.addExperimentNote(selectedDetail.id, noteInput.trim());
      setSelectedDetail(experiment);
      setExperiments((prev) => prev.map((e) => (e.id === experiment.id ? experiment : e)));
      setNoteInput('');
      setDetailFeedback({ kind: 'ok', text: 'Research note appended to audit log.' });
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to save note.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleLinkJob = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedDetail || !linkJobId) return;
    setBusyAction('link-job');
    setDetailFeedback(null);
    try {
      const { experiment } = await apiClient.linkExperimentJob(selectedDetail.id, linkJobId);
      setSelectedDetail(experiment);
      setExperiments((prev) => prev.map((e) => (e.id === experiment.id ? experiment : e)));
      setLinkJobId('');
      setDetailFeedback({ kind: 'ok', text: 'Persisted assessment job linked.' });
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to link job.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const columns: DataTableColumn<ResearchExperimentRecord>[] = [
    {
      key: 'title',
      header: 'Experiment',
      render: (row) => (
        <div>
          <div className="text-sm font-medium text-[var(--ink)]">{row.title}</div>
          <div className="text-xs text-[var(--ink-muted)] mt-0.5 line-clamp-2">{row.hypothesis}</div>
        </div>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      render: (row) => (
        <span className="text-xs text-[var(--ink-secondary)] whitespace-nowrap">
          {RESEARCH_STATUS_LABELS[row.status]}
        </span>
      ),
    },
    {
      key: 'category',
      header: 'Category',
      render: (row) => (
        <span className="text-xs text-[var(--ink-secondary)] whitespace-nowrap">
          {row.targetCategory}
        </span>
      ),
    },
    {
      key: 'engines',
      header: 'Engines',
      render: (row) => (
        <span className="font-mono text-xs text-[var(--ink-muted)]">
          {row.enginesPlanned.join(', ')}
        </span>
      ),
    },
    {
      key: 'origin',
      header: 'Origin',
      align: 'right',
      render: (row) => (
        <span className="text-xs text-[var(--ink-muted)] whitespace-nowrap">
          {row.provenance === 'demonstration' ? 'Demo sample' : formatShortTime(row.updatedAt)}
        </span>
      ),
    },
  ];

  const allowedNext = selectedDetail ? RESEARCH_ALLOWED_TRANSITIONS[selectedDetail.status] : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4">
        <div className="max-w-3xl">
          <p className="text-xs font-medium text-[var(--ink-muted)]">
            Investigation &amp; Research · Controlled Experimentation
          </p>
          <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
            Research Lab
          </h1>
          <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
            Document security hypotheses, target datasets, and planned multi-engine evaluation
            cohorts. Experiment execution is currently unavailable because external Python workers
            are not deployed — no execution metrics or dataset hashes are fabricated.
          </p>
        </div>

        <Button variant="secondary" size="sm" onClick={() => void loadData()}>
          <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Refresh</span>
        </Button>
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

      <SectionPanel
        title="Register Hypothesis / Experiment"
        subtitle="Persists directly to POST /api/research/experiments"
      >
        <form onSubmit={handleCreate} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label htmlFor="exp-title" className="text-xs font-medium text-[var(--ink-secondary)] block">
                Title
              </label>
              <input
                id="exp-title"
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Delimiter resistance across indirect prompts"
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="exp-category" className="text-xs font-medium text-[var(--ink-secondary)] block">
                Target Category
              </label>
              <select
                id="exp-category"
                value={targetCategory}
                onChange={(e) => setTargetCategory(e.target.value)}
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
              >
                {COVERAGE_CATEGORIES.map((category) => (
                  <option key={category} value={category}>
                    {category}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="exp-hypothesis" className="text-xs font-medium text-[var(--ink-secondary)] block">
              Hypothesis
            </label>
            <textarea
              id="exp-hypothesis"
              rows={2}
              value={hypothesis}
              onChange={(e) => setHypothesis(e.target.value)}
              placeholder="Describe the threat assumption and expected defensive outcome..."
              className="w-full p-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-end">
            <div className="space-y-1.5">
              <div className="text-xs font-medium text-[var(--ink-secondary)]">Planned Engines</div>
              <div className="flex flex-wrap gap-1.5">
                {EXTERNAL_V1_ENGINES.map((id) => {
                  const selected = enginesPlanned.includes(id);
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => toggleEngine(id)}
                      className={`px-2.5 py-1 text-xs rounded-md border cursor-pointer ${
                        selected
                          ? 'bg-[var(--accent-subtle)] text-[var(--accent)] border-[var(--accent)]/40 font-medium'
                          : 'bg-[var(--surface-well)] text-[var(--ink-muted)] border-[var(--border)]'
                      }`}
                    >
                      {id}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="exp-dataset" className="text-xs font-medium text-[var(--ink-secondary)] block">
                Dataset Reference (optional)
              </label>
              <input
                id="exp-dataset"
                type="text"
                value={datasetRef}
                onChange={(e) => setDatasetRef(e.target.value)}
                placeholder="dataset://internal-synthetic-set"
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] font-mono"
              />
            </div>
          </div>

          {errorMsg ? (
            <div role="alert" className="text-xs text-[var(--status-critical)]">
              {errorMsg}
            </div>
          ) : null}

          <div className="flex justify-end pt-2 border-t border-[var(--border-subtle)]">
            <Button type="submit" variant="primary" size="sm" disabled={saving}>
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{saving ? 'Saving...' : 'Save Experiment'}</span>
            </Button>
          </div>
        </form>
      </SectionPanel>

      <SectionPanel
        title="Tracked Experiments"
        subtitle={`${visibleExperiments.length} of ${experiments.length} record(s) · Click any row to edit, transition status, add notes, or link an assessment job.`}
        bodyClassName="p-0"
      >
        <div className="px-5 py-3 border-b border-[var(--border-subtle)] flex flex-wrap gap-2">
          <input
            type="search"
            aria-label="Search research experiments"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search ID, title, hypothesis, dataset ref..."
            className="h-8 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] flex-1 min-w-[200px]"
          />
          <select
            aria-label="Filter experiments by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
          >
            <option value="">All statuses</option>
            {RESEARCH_STATUSES.map((st) => (
              <option key={st} value={st}>
                {RESEARCH_STATUS_LABELS[st]}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter experiments by category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
          >
            <option value="">All categories</option>
            {COVERAGE_CATEGORIES.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>
        </div>

        {loading ? (
          <div className="p-6 text-xs text-[var(--ink-muted)]">Loading experiments...</div>
        ) : (
          <DataTable
            ariaLabel="Research Lab experiments table"
            columns={columns}
            rows={visibleExperiments}
            rowKey={(row) => row.id}
            onRowClick={(row) => setSelectedId(row.id)}
            emptyState={
              <EmptyState
                title="No matching experiments"
                description="Clear the filters or submit your first research hypothesis above."
              />
            }
          />
        )}
      </SectionPanel>

      <Drawer
        open={Boolean(selectedId)}
        onClose={() => setSelectedId(null)}
        title={selectedDetail?.title ?? 'Experiment Details'}
        subtitle={
          selectedDetail
            ? `${selectedDetail.id} · ${RESEARCH_STATUS_LABELS[selectedDetail.status]} · ${
                selectedDetail.provenance === 'demonstration' ? 'Demo sample' : 'Persisted'
              }`
            : 'Loading...'
        }
      >
        {loadingDetail || !selectedDetail ? (
          <p className="text-xs text-[var(--ink-muted)]">Loading experiment details...</p>
        ) : (
          <div className="space-y-6">
            <div className="px-3.5 py-2.5 rounded-md border border-[var(--border)] bg-[var(--surface-well)] text-xs text-[var(--ink-secondary)]">
              <strong>Execution state:</strong> Unavailable — external Python workers are not
              deployed. No live experiment runs, verified dataset hashes, or evaluation metrics are
              recorded.
            </div>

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

            <div className="space-y-2">
              <div className="text-xs font-semibold text-[var(--ink)]">Lifecycle Transitions</div>
              <div className="flex flex-wrap gap-2">
                {allowedNext.map((next) => (
                  <Button
                    key={next}
                    variant="secondary"
                    size="sm"
                    disabled={busyAction !== null}
                    onClick={() => void handleStatusTransition(next)}
                  >
                    {busyAction === `status:${next}`
                      ? 'Updating...'
                      : `Move to ${RESEARCH_STATUS_LABELS[next]}`}
                  </Button>
                ))}
              </div>
            </div>

            <form onSubmit={handleSaveEdit} className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
              <div className="text-xs font-semibold text-[var(--ink)]">Edit Experiment Record</div>
              <div className="space-y-1">
                <label htmlFor="exp-edit-title" className="text-xs text-[var(--ink-muted)] block">
                  Title
                </label>
                <input
                  id="exp-edit-title"
                  type="text"
                  value={editTitle}
                  onChange={(e) => setEditTitle(e.target.value)}
                  className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="exp-edit-category" className="text-xs text-[var(--ink-muted)] block">
                  Category
                </label>
                <select
                  id="exp-edit-category"
                  value={editCategory}
                  onChange={(e) => setEditCategory(e.target.value)}
                  className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {COVERAGE_CATEGORIES.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="exp-edit-hypothesis" className="text-xs text-[var(--ink-muted)] block">
                  Hypothesis
                </label>
                <textarea
                  id="exp-edit-hypothesis"
                  rows={3}
                  value={editHypothesis}
                  onChange={(e) => setEditHypothesis(e.target.value)}
                  className="w-full p-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="exp-edit-dataset" className="text-xs text-[var(--ink-muted)] block">
                  Dataset Reference (free text — hash not verified)
                </label>
                <input
                  id="exp-edit-dataset"
                  type="text"
                  value={editDatasetRef}
                  onChange={(e) => setEditDatasetRef(e.target.value)}
                  className="w-full h-8 px-2.5 text-xs font-mono rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="space-y-1.5">
                <div className="text-xs text-[var(--ink-muted)]">Planned Engines</div>
                <div className="flex flex-wrap gap-1.5">
                  {EXTERNAL_V1_ENGINES.map((id) => {
                    const active = editEngines.includes(id);
                    return (
                      <button
                        key={id}
                        type="button"
                        onClick={() => toggleEditEngine(id)}
                        className={`px-2 py-1 text-xs rounded-md border cursor-pointer ${
                          active
                            ? 'bg-[var(--accent-subtle)] text-[var(--accent)] border-[var(--accent)]/40 font-medium'
                            : 'bg-[var(--surface-well)] text-[var(--ink-muted)] border-[var(--border)]'
                        }`}
                      >
                        {id}
                      </button>
                    );
                  })}
                </div>
              </div>
              <div className="flex justify-end">
                <Button type="submit" variant="secondary" size="sm" disabled={busyAction !== null}>
                  {busyAction === 'save' ? 'Saving...' : 'Save Changes'}
                </Button>
              </div>
            </form>

            <div className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
              <div className="text-xs font-semibold text-[var(--ink)]">Linked Assessment Jobs</div>
              {selectedDetail.linkedJobs && selectedDetail.linkedJobs.length > 0 ? (
                <ul className="divide-y divide-[var(--border-subtle)] border border-[var(--border-subtle)] rounded-md">
                  {selectedDetail.linkedJobs.map((job) => (
                    <li key={job.id} className="px-3 py-2 text-xs space-y-0.5">
                      <div className="flex justify-between font-mono text-[var(--ink)]">
                        <span>{job.id}</span>
                        <span className="capitalize text-[var(--ink-muted)] font-sans">{job.state}</span>
                      </div>
                      <div className="text-[11px] text-[var(--ink-muted)]">
                        {job.executionMode ?? 'not_recorded'} · {job.isDemoExecution ? 'Local demo' : 'Live'}
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-[var(--ink-muted)]">No assessment jobs linked yet.</p>
              )}

              <form onSubmit={handleLinkJob} className="flex flex-wrap gap-2">
                <select
                  aria-label="Link assessment job"
                  value={linkJobId}
                  onChange={(e) => setLinkJobId(e.target.value)}
                  className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] flex-1 min-w-[180px]"
                >
                  <option value="">Select persisted job...</option>
                  {jobs.map((job) => (
                    <option key={job.id} value={job.id}>
                      {job.id} · {job.state} · {job.targetName}
                    </option>
                  ))}
                </select>
                <Button
                  type="submit"
                  variant="secondary"
                  size="sm"
                  disabled={!linkJobId || busyAction !== null}
                >
                  <Link2 className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Link Job</span>
                </Button>
              </form>
            </div>

            <div className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
              <div className="text-xs font-semibold text-[var(--ink)]">
                Research &amp; Methodology Notes (Append-Only)
              </div>
              {selectedDetail.notes && selectedDetail.notes.length > 0 ? (
                <ul className="space-y-2">
                  {selectedDetail.notes.map((n) => (
                    <li
                      key={n.id}
                      className="pl-3 border-l border-[var(--border-strong)] space-y-0.5 text-xs"
                    >
                      <div className="text-[var(--ink-secondary)]">{n.note}</div>
                      <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                        {n.author} · {formatShortTime(n.createdAt)}
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-[var(--ink-muted)]">No methodology notes recorded yet.</p>
              )}

              <form onSubmit={handleAddNote} className="flex flex-wrap gap-2">
                <input
                  type="text"
                  aria-label="Add research note"
                  value={noteInput}
                  onChange={(e) => setNoteInput(e.target.value)}
                  placeholder="Record dataset source note, reproducibility caveat, or finding..."
                  className="h-8 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] flex-1 min-w-[200px]"
                />
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  disabled={noteInput.trim().length < 3 || busyAction !== null}
                >
                  <Send className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Add Note</span>
                </Button>
              </form>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
