import { useEffect, useState, type FormEvent } from 'react';
import { Plus } from 'lucide-react';
import { COVERAGE_CATEGORIES, EXTERNAL_V1_ENGINES } from '../../data/engines';
import { apiClient, ApiError } from '../../services/api/client';
import type { EngineId, ResearchExperimentRecord } from '../../types/domain';
import { formatShortTime } from '../../utils/formatters';
import { Button } from '../ui/Button';
import { DataTable, type DataTableColumn } from '../ui/DataTable';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';

export function ResearchLabPage() {
  const [experiments, setExperiments] = useState<ResearchExperimentRecord[]>([]);
  const [title, setTitle] = useState('');
  const [hypothesis, setHypothesis] = useState('');
  const [targetCategory, setTargetCategory] = useState(COVERAGE_CATEGORIES[0]);
  const [datasetRef, setDatasetRef] = useState('');
  const [enginesPlanned, setEnginesPlanned] = useState<EngineId[]>(['pyrit', 'promptfoo']);
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    apiClient
      .getResearchExperiments()
      .then((res) => {
        if (active) setExperiments(res.experiments);
      })
      .catch(() => {
        // Offline fallback.
      });
    return () => {
      active = false;
    };
  }, []);

  const toggleEngine = (id: EngineId) => {
    setEnginesPlanned((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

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
    } catch (error) {
      setErrorMsg(error instanceof ApiError ? error.message : 'Unable to save experiment.');
    } finally {
      setSaving(false);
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

  return (
    <div className="space-y-6">
      <div className="max-w-3xl">
        <p className="text-xs font-medium text-[var(--ink-muted)]">
          Investigation &amp; Research · Controlled Experimentation
        </p>
        <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
          Research Lab
        </h1>
        <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
          Document security hypotheses, target datasets, and planned multi-engine evaluation
          cohorts. New experiments persist locally in the SQLite research_experiments table.
        </p>
      </div>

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
        subtitle="Stored in SQLite research_experiments"
        bodyClassName="p-0"
      >
        <DataTable
          ariaLabel="Research Lab experiments table"
          columns={columns}
          rows={experiments}
          rowKey={(row) => row.id}
          emptyState={
            <EmptyState
              title="No experiments registered"
              description="Submit your first research hypothesis above to persist it in SQLite."
            />
          }
        />
      </SectionPanel>
    </div>
  );
}
