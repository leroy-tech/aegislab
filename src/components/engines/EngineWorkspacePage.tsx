import { useEffect, useState } from 'react';
import { ArrowLeft, Lock, Play, ShieldAlert, XCircle } from 'lucide-react';
import { ENGINE_DESCRIPTORS, EXTERNAL_V1_ENGINES } from '../../data/engines';
import { apiClient, ApiError } from '../../services/api/client';
import type {
  AssessmentJobRecord,
  EngineId,
  NormalizedFinding,
  TargetRecord,
} from '../../types/domain';
import { formatShortTime } from '../../utils/formatters';
import { formatFindingProvenanceLabel } from '../../utils/provenance';
import { Button } from '../ui/Button';
import { DataTable, type DataTableColumn } from '../ui/DataTable';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';
import { SeverityText } from '../ui/StatusLabel';

export interface EngineWorkspacePageProps {
  engineId: Exclude<EngineId, 'native'>;
  findings: NormalizedFinding[];
  onBack: () => void;
  onSelectEngine: (id: Exclude<EngineId, 'native'>) => void;
  onInspectFinding: (finding: NormalizedFinding) => void;
  onJobCreated?: (job: AssessmentJobRecord) => void;
}

export function EngineWorkspacePage({
  engineId,
  findings,
  onBack,
  onSelectEngine,
  onInspectFinding,
  onJobCreated,
}: EngineWorkspacePageProps) {
  const engine = ENGINE_DESCRIPTORS.find((item) => item.id === engineId)!;
  const [targets, setTargets] = useState<TargetRecord[]>([]);
  const [selectedTargetId, setSelectedTargetId] = useState<string>('');
  const [selectedCategories, setSelectedCategories] = useState<string[]>(engine.categories.slice(0, 2));
  const [jobs, setJobs] = useState<AssessmentJobRecord[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [cancellingJobId, setCancellingJobId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'error'; message: string } | null>(null);

  useEffect(() => {
    setSelectedCategories(engine.categories.slice(0, 2));
    setFeedback(null);
  }, [engineId, engine.categories]);

  useEffect(() => {
    let active = true;
    Promise.all([apiClient.getTargets(), apiClient.getJobs()])
      .then(([targetRes, jobRes]) => {
        if (!active) return;
        setTargets(targetRes.targets);
        if (targetRes.targets.length > 0 && !selectedTargetId) {
          setSelectedTargetId(targetRes.targets[0].id);
        }
        setJobs(jobRes.jobs.filter((job) => job.selectedEngines.includes(engineId)));
      })
      .catch(() => {
        // Backend may be offline during standalone Vite preview.
      });
    return () => {
      active = false;
    };
  }, [engineId, selectedTargetId]);

  const hasActiveJobs = jobs.some((job) => job.state === 'queued' || job.state === 'running');

  useEffect(() => {
    if (!hasActiveJobs) return;
    let active = true;
    const timer = window.setInterval(() => {
      apiClient
        .getJobs()
        .then((jobRes) => {
          if (active) {
            setJobs(jobRes.jobs.filter((job) => job.selectedEngines.includes(engineId)));
          }
        })
        .catch(() => {
          // Transient poll errors ignored until next tick.
        });
    }, 500);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [hasActiveJobs, engineId]);

  const engineFindings = findings.filter((item) => item.engineId === engineId);

  const toggleCategory = (category: string) => {
    setSelectedCategories((prev) =>
      prev.includes(category) ? prev.filter((item) => item !== category) : [...prev, category],
    );
  };

  const handleDispatch = async () => {
    if (!selectedTargetId || selectedCategories.length === 0) {
      setFeedback({ kind: 'error', message: 'Select a target and at least one category.' });
      return;
    }
    setSubmitting(true);
    setFeedback(null);
    try {
      const { job } = await apiClient.createJob({
        targetId: selectedTargetId,
        mode: 'individual',
        selectedEngines: [engineId],
        categories: selectedCategories,
        moduleId: `engines/${engineId}`,
      });
      setJobs((prev) => [job, ...prev]);
      setFeedback({ kind: 'ok', message: `${job.id}: ${job.summary}` });
      onJobCreated?.(job);
    } catch (error) {
      const msg =
        error instanceof ApiError
          ? error.message
          : 'Unable to reach backend /api/jobs endpoint.';
      setFeedback({ kind: 'error', message: msg });
    } finally {
      setSubmitting(false);
    }
  };

  const handleCancelJob = async (jobId: string) => {
    setCancellingJobId(jobId);
    setFeedback(null);
    try {
      const { job } = await apiClient.cancelJob(jobId);
      setJobs((prev) => prev.map((item) => (item.id === job.id ? job : item)));
      setFeedback({ kind: 'ok', message: `${job.id}: ${job.summary}` });
    } catch (error) {
      setFeedback({
        kind: 'error',
        message: error instanceof ApiError ? error.message : 'Unable to cancel assessment job.',
      });
    } finally {
      setCancellingJobId(null);
    }
  };

  const findingColumns: DataTableColumn<NormalizedFinding>[] = [
    {
      key: 'id',
      header: 'Finding',
      render: (row) => (
        <div>
          <div className="text-sm font-medium text-[var(--ink)]">{row.title}</div>
          <div className="text-xs text-[var(--ink-muted)] font-mono mt-0.5">
            {row.id} · {formatFindingProvenanceLabel(row)}
          </div>
        </div>
      ),
    },
    {
      key: 'severity',
      header: 'Severity',
      render: (row) => <SeverityText severity={row.severity} />,
    },
    {
      key: 'status',
      header: 'Status',
      render: (row) => (
        <span className="text-xs text-[var(--ink-secondary)] capitalize whitespace-nowrap">
          {row.status.replace('_', ' ')}
        </span>
      ),
    },
    {
      key: 'created',
      header: 'Recorded',
      align: 'right',
      render: (row) => (
        <span className="font-mono text-xs text-[var(--ink-muted)] whitespace-nowrap">
          {formatShortTime(row.createdAt)}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4">
        <div className="space-y-2 max-w-3xl">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 text-xs text-[var(--ink-muted)] hover:text-[var(--ink)] cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Back to Integration Management</span>
          </button>
          <p className="text-xs font-medium text-[var(--ink-muted)]">
            Individual Mode · {engine.runtime} · {engine.availabilityLabel}
          </p>
          <h1 className="text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
            {engine.name} Workspace
          </h1>
          <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">
            {engine.description}
          </p>
        </div>

        <div className="flex flex-wrap gap-1.5 shrink-0">
          {EXTERNAL_V1_ENGINES.map((id) => {
            const label = ENGINE_DESCRIPTORS.find((d) => d.id === id)?.name ?? id;
            const active = id === engineId;
            return (
              <button
                key={id}
                type="button"
                onClick={() => onSelectEngine(id)}
                className={`px-2.5 py-1.5 text-xs font-medium rounded-md border transition-colors cursor-pointer ${
                  active
                    ? 'bg-[var(--accent-subtle)] text-[var(--accent)] border-[var(--accent)]/40'
                    : 'bg-[var(--surface)] text-[var(--ink-secondary)] border-[var(--border)] hover:text-[var(--ink)]'
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <SectionPanel title="Runtime Availability" subtitle={engine.packageSpec}>
          <div className="space-y-2 text-xs text-[var(--ink-secondary)] leading-relaxed">
            <div className="font-medium text-[var(--status-high)]">{engine.availabilityLabel}</div>
            <p>{engine.localStatusDetail}</p>
          </div>
        </SectionPanel>

        <SectionPanel title="Isolation Requirement" subtitle="External execution boundary">
          <p className="text-xs text-[var(--ink-secondary)] leading-relaxed">
            {engine.isolationRequirement}
          </p>
          <div className="mt-2 font-mono text-[11px] text-[var(--ink-muted)] break-all">
            {engine.defaultContainerImage}
          </div>
        </SectionPanel>

        <SectionPanel title="Deployment Requirement" subtitle="Version 1 integration status">
          <p className="text-xs text-[var(--ink-secondary)] leading-relaxed">
            {engine.externalDeploymentNote}
          </p>
        </SectionPanel>
      </div>

      <SectionPanel
        title={`Targeted ${engine.name} Run Check`}
        subtitle="Submits to POST /api/jobs. External targets are blocked until verified identity/auth is configured."
      >
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label htmlFor="engine-target-select" className="text-xs font-medium text-[var(--ink-secondary)] block">
                Target Profile
              </label>
              <select
                id="engine-target-select"
                value={selectedTargetId}
                onChange={(event) => setSelectedTargetId(event.target.value)}
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
              >
                {targets.length === 0 ? (
                  <option value="">Backend offline — no targets loaded</option>
                ) : (
                  targets.map((target) => (
                    <option key={target.id} value={target.id}>
                      {target.name} ({target.executionPermitted ? 'Local Demo Permitted' : 'Blocked · Auth Required'})
                    </option>
                  ))
                )}
              </select>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-medium text-[var(--ink-secondary)]">Categories</div>
              <div className="flex flex-wrap gap-1.5">
                {engine.categories.map((category) => {
                  const selected = selectedCategories.includes(category);
                  return (
                    <button
                      key={category}
                      type="button"
                      onClick={() => toggleCategory(category)}
                      className={`px-2.5 py-1.5 text-xs rounded-md border cursor-pointer transition-colors ${
                        selected
                          ? 'bg-[var(--accent-subtle)] text-[var(--accent)] border-[var(--accent)]/40 font-medium'
                          : 'bg-[var(--surface-well)] text-[var(--ink-muted)] border-[var(--border)] hover:text-[var(--ink)]'
                      }`}
                    >
                      {category}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[var(--border-subtle)]">
            <div className="text-xs text-[var(--ink-muted)] flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>Local demo orchestration only — external findings are never fabricated.</span>
            </div>
            <Button
              variant="primary"
              size="sm"
              onClick={handleDispatch}
              disabled={submitting || !selectedTargetId || selectedCategories.length === 0}
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{submitting ? 'Submitting...' : `Check ${engine.name} Run`}</span>
            </Button>
          </div>

          {feedback ? (
            <div
              role="status"
              className={`px-3.5 py-2.5 rounded-md border text-xs leading-relaxed flex items-start gap-2 ${
                feedback.kind === 'error'
                  ? 'bg-red-500/10 border-red-500/30 text-[var(--status-critical)]'
                  : 'bg-[var(--surface-well)] border-[var(--border)] text-[var(--ink-secondary)]'
              }`}
            >
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{feedback.message}</span>
            </div>
          ) : null}
        </div>
      </SectionPanel>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-7">
          <SectionPanel
            title={`${engine.name} Scoped Findings`}
            subtitle="Normalized findings attributed to this engine. Click any row to inspect sanitized evidence."
            bodyClassName="p-0"
          >
            <DataTable
              ariaLabel={`${engine.name} findings table`}
              columns={findingColumns}
              rows={engineFindings}
              rowKey={(row) => row.id}
              onRowClick={onInspectFinding}
              emptyState={
                <EmptyState
                  title={`No ${engine.name} findings available`}
                  description="Switch to Demonstration Preview to inspect normalized sample evidence, or deploy the external worker container."
                />
              }
            />
          </SectionPanel>
        </div>

        <div className="xl:col-span-5">
          <SectionPanel
            title="Recent Backend Job History"
            subtitle="Persisted in SQLite assessment_jobs & job_engine_runs"
            bodyClassName="p-0"
          >
            {jobs.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  title="No jobs recorded for this engine"
                  description="Submit a local demo check above to verify the async job lifecycle and honest unavailable status."
                />
              </div>
            ) : (
              <ul className="divide-y divide-[var(--border-subtle)]">
                {jobs.slice(0, 6).map((job) => {
                  const isActive = job.state === 'queued' || job.state === 'running';
                  return (
                    <li key={job.id} className="px-5 py-3.5 space-y-1">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-mono text-[var(--ink)]">{job.id}</span>
                        <div className="flex items-center gap-2">
                          <span className="capitalize text-[var(--ink-muted)]">{job.state}</span>
                          {isActive ? (
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => handleCancelJob(job.id)}
                              disabled={cancellingJobId === job.id}
                              aria-label={`Cancel job ${job.id}`}
                              className="!h-6 !px-2 !text-[11px]"
                            >
                              <XCircle className="w-3 h-3" aria-hidden="true" />
                              <span>{cancellingJobId === job.id ? 'Cancelling...' : 'Cancel'}</span>
                            </Button>
                          ) : null}
                        </div>
                      </div>
                      <p className="text-xs text-[var(--ink-muted)] leading-relaxed">{job.summary}</p>
                      <div className="text-[11px] font-mono text-[var(--ink-muted)]">
                        {job.targetName} · {formatShortTime(job.createdAt)}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </SectionPanel>
        </div>
      </div>
    </div>
  );
}
