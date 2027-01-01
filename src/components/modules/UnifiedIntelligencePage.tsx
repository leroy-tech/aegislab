import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Lock, Play, RefreshCw, Server, XCircle } from 'lucide-react';
import {
  COVERAGE_CATEGORIES,
  deriveCoverageMatrixFromJobs,
  ENGINE_DESCRIPTORS,
  ENGINE_IDS,
} from '../../data/engines';
import { DEMO_HEATMAP_ROWS } from '../../data/intelligenceDemo';
import { apiClient, ApiError, type BackendHealthSnapshot } from '../../services/api/client';
import type {
  AssessmentJobRecord,
  AssessmentSuiteRecord,
  DataPreviewMode,
  EngineDescriptor,
  EngineId,
  FindingStatus,
  NormalizedFinding,
  OperatingMode,
  PersistedIntelligenceSummary,
  Phase2COperationsSummary,
  RiskSeverity,
  TargetRecord,
} from '../../types/domain';
import type { NavSectionId } from '../../types/navigation';
import {
  getDefaultEnginesForMode,
  previewSuiteCoverage,
  summarizeTargetReadiness,
} from '../../utils/assessmentConfig';
import {
  formatFindingProvenanceLabel,
  isSyntheticFinding,
} from '../../utils/provenance';
import {
  filterFindings,
  FINDING_STATUSES,
  FINDING_STATUS_LABELS,
  SEVERITY_ORDER,
} from '../../utils/triageLifecycle';
import { formatShortTime } from '../../utils/formatters';
import { CoverageMatrix } from '../charts/CoverageMatrix';
import { RiskHeatmap } from '../charts/RiskHeatmap';
import { Button } from '../ui/Button';
import { DataTable, type DataTableColumn } from '../ui/DataTable';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';
import { SeverityText } from '../ui/StatusLabel';
import { NativeAssessmentPanel } from './NativeAssessmentPanel';
import { OperationsSummaryPanel } from './OperationsSummaryPanel';
import { PersistedPostureSummary } from './PersistedPostureSummary';
import { TargetSuiteControls } from './TargetSuiteControls';

export interface UnifiedIntelligencePageProps {
  previewMode: DataPreviewMode;
  operatingMode: OperatingMode;
  findings: NormalizedFinding[];
  onInspectFinding: (finding: NormalizedFinding) => void;
  onInspectFindingById?: (findingId: string) => void;
  onOpenRemediation?: () => void;
  onNavigateSection?: (section: NavSectionId) => void;
  onOpenEngineWorkspace: (engineId: Exclude<EngineId, 'native'>) => void;
  onJobsSettled?: () => void;
}

export function UnifiedIntelligencePage({
  previewMode,
  operatingMode,
  findings,
  onInspectFinding,
  onInspectFindingById,
  onOpenRemediation,
  onNavigateSection,
  onOpenEngineWorkspace,
  onJobsSettled,
}: UnifiedIntelligencePageProps) {
  const [health, setHealth] = useState<BackendHealthSnapshot | null>(null);
  const [engineRegistry, setEngineRegistry] = useState<EngineDescriptor[]>(ENGINE_DESCRIPTORS);
  const [targets, setTargets] = useState<TargetRecord[]>([]);
  const [suites, setSuites] = useState<AssessmentSuiteRecord[]>([]);
  const [jobs, setJobs] = useState<AssessmentJobRecord[]>([]);
  const [persistedSummary, setPersistedSummary] = useState<PersistedIntelligenceSummary | null>(
    null,
  );
  const [operationsSummary, setOperationsSummary] = useState<Phase2COperationsSummary | null>(null);
  const [loadingInitial, setLoadingInitial] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [selectedTargetId, setSelectedTargetId] = useState('');
  const [selectedSuiteId, setSelectedSuiteId] = useState('');
  const [selectedEngines, setSelectedEngines] = useState<EngineId[]>(() =>
    getDefaultEnginesForMode(operatingMode, ENGINE_IDS),
  );
  const [selectedCategories, setSelectedCategories] = useState<string[]>([COVERAGE_CATEGORIES[0]]);
  const [filterDomain, setFilterDomain] = useState<string | null>(null);
  const [filterSeverity, setFilterSeverity] = useState<RiskSeverity | null>(null);
  const [filterStatus, setFilterStatus] = useState<FindingStatus | ''>('');
  const [filterCategory, setFilterCategory] = useState('');
  const [filterEngine, setFilterEngine] = useState('');
  const [filterJobId, setFilterJobId] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [running, setRunning] = useState(false);
  const [cancellingJobId, setCancellingJobId] = useState<string | null>(null);
  const [showAllJobs, setShowAllJobs] = useState(false);
  const [jobMessage, setJobMessage] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);

  const loadWorkspaceData = useCallback(async () => {
    setLoadingInitial(true);
    setLoadError(null);
    try {
      const [healthRes, enginesRes, targetsRes, suitesRes, jobsRes, summaryRes, opsRes] =
        await Promise.all([
          apiClient.getHealth(),
          apiClient.getEngines(),
          apiClient.getTargets(),
          apiClient.getSuites(),
          apiClient.getJobs(),
          apiClient.getIntelligenceSummary(),
          apiClient.getOperationsSummary(),
        ]);
      setHealth(healthRes);
      setEngineRegistry(enginesRes.engines);
      setTargets(targetsRes.targets);
      setSelectedTargetId((prev) =>
        prev && targetsRes.targets.some((t) => t.id === prev)
          ? prev
          : targetsRes.targets[0]?.id ?? '',
      );
      setSuites(suitesRes.suites);
      setSelectedSuiteId((prev) =>
        prev && suitesRes.suites.some((s) => s.id === prev) ? prev : '',
      );
      setJobs(jobsRes.jobs);
      setPersistedSummary(summaryRes.summary);
      setOperationsSummary(opsRes.summary);
    } catch (error) {
      setLoadError(
        error instanceof ApiError
          ? error.message
          : 'Unable to reach local backend APIs (/api/health, /api/targets, /api/suites, /api/jobs, /api/intelligence/summary).',
      );
    } finally {
      setLoadingInitial(false);
    }
  }, []);

  useEffect(() => {
    void loadWorkspaceData();
  }, [loadWorkspaceData]);

  useEffect(() => {
    if (!selectedSuiteId) {
      setSelectedEngines(getDefaultEnginesForMode(operatingMode, ENGINE_IDS));
    }
  }, [operatingMode, selectedSuiteId]);

  const hasActiveJobs = jobs.some((job) => job.state === 'queued' || job.state === 'running');
  const prevActiveRef = useRef(false);

  useEffect(() => {
    if (prevActiveRef.current && !hasActiveJobs && onJobsSettled) {
      onJobsSettled();
    }
    prevActiveRef.current = hasActiveJobs;
  }, [hasActiveJobs, onJobsSettled]);

  useEffect(() => {
    if (!hasActiveJobs) return;
    let active = true;
    const timer = window.setInterval(() => {
      apiClient
        .getJobs()
        .then((res) => {
          if (active) setJobs(res.jobs);
        })
        .catch(() => {
          // Transient poll errors are ignored until next interval.
        });
    }, 500);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [hasActiveJobs]);

  const liveCoverageCells = useMemo(
    () => deriveCoverageMatrixFromJobs(jobs, engineRegistry, COVERAGE_CATEGORIES),
    [jobs, engineRegistry],
  );

  const activeTarget = useMemo(
    () => targets.find((t) => t.id === selectedTargetId) ?? null,
    [targets, selectedTargetId],
  );

  const activeSuite = useMemo(
    () => suites.find((s) => s.id === selectedSuiteId) ?? null,
    [suites, selectedSuiteId],
  );

  const targetReadiness = useMemo(
    () => summarizeTargetReadiness(activeTarget),
    [activeTarget],
  );

  const coveragePreview = useMemo(
    () => previewSuiteCoverage(selectedEngines, selectedCategories, engineRegistry),
    [selectedEngines, selectedCategories, engineRegistry],
  );

  const visibleFindings = useMemo(
    () =>
      filterFindings(findings, {
        q: searchQuery,
        domain: filterDomain,
        severity: filterSeverity ?? '',
        status: filterStatus,
        category: filterCategory,
        engineId: filterEngine,
        jobId: filterJobId,
      }),
    [
      findings,
      searchQuery,
      filterDomain,
      filterSeverity,
      filterStatus,
      filterCategory,
      filterEngine,
      filterJobId,
    ],
  );

  const hasFindingFilters = Boolean(
    searchQuery ||
      filterDomain ||
      filterSeverity ||
      filterStatus ||
      filterCategory ||
      filterEngine ||
      filterJobId,
  );

  const uniqueFindingCategories = useMemo(
    () => Array.from(new Set(findings.map((f) => f.category))).sort(),
    [findings],
  );

  const uniqueFindingJobs = useMemo(
    () => Array.from(new Set(findings.map((f) => f.jobId))).sort(),
    [findings],
  );

  // Keep persisted summary in sync when parent findings change
  useEffect(() => {
    apiClient
      .getIntelligenceSummary()
      .then((res) => setPersistedSummary(res.summary))
      .catch(() => {
        // Ignore transient background refresh error.
      });
  }, [findings]);

  const toggleEngine = (id: EngineId) => {
    setSelectedEngines((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const toggleCategory = (category: string) => {
    setSelectedCategories((prev) =>
      prev.includes(category) ? prev.filter((item) => item !== category) : [...prev, category],
    );
  };

  const handleSelectSuite = (suiteId: string) => {
    setSelectedSuiteId(suiteId);
    if (!suiteId) {
      return;
    }
    const found = suites.find((s) => s.id === suiteId);
    if (found) {
      setSelectedEngines(found.defaultEngines);
      setSelectedCategories(found.categories);
      setJobMessage({
        kind: 'ok',
        text: `Applied suite "${found.name}" (${found.defaultEngines.length} engine(s), ${found.categories.length} category selection(s)).`,
      });
    }
  };

  const handleRunUnified = async () => {
    if (!selectedTargetId || selectedEngines.length === 0 || selectedCategories.length === 0) return;
    setRunning(true);
    setJobMessage(null);
    try {
      const { job } = await apiClient.createJob({
        targetId: selectedTargetId,
        suiteId: selectedSuiteId || undefined,
        mode: operatingMode,
        selectedEngines,
        categories: selectedCategories,
        moduleId: 'unified-intelligence-core',
      });
      setJobs((prev) => [job, ...prev]);
      setJobMessage({ kind: 'ok', text: `${job.id}: ${job.summary}` });
    } catch (error) {
      setJobMessage({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Backend orchestration API unreachable.',
      });
    } finally {
      setRunning(false);
    }
  };

  const handleCancelJob = async (jobId: string) => {
    setCancellingJobId(jobId);
    setJobMessage(null);
    try {
      const { job } = await apiClient.cancelJob(jobId);
      setJobs((prev) => prev.map((item) => (item.id === job.id ? job : item)));
      setJobMessage({ kind: 'ok', text: `${job.id}: ${job.summary}` });
    } catch (error) {
      setJobMessage({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to cancel assessment job.',
      });
    } finally {
      setCancellingJobId(null);
    }
  };

  const columns: DataTableColumn<NormalizedFinding>[] = [
    {
      key: 'finding',
      header: 'Normalized Finding',
      render: (row) => (
        <div className="min-w-0">
          <div className="text-sm font-medium text-[var(--ink)]">{row.title}</div>
          <div className="text-xs text-[var(--ink-muted)] mt-0.5 flex flex-wrap gap-x-1.5">
            <span className="font-mono">{row.id}</span>
            <span aria-hidden="true">·</span>
            <span>{row.domain}</span>
            <span aria-hidden="true">·</span>
            <span>{row.engineId}</span>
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
      key: 'correlated',
      header: 'Links',
      align: 'right',
      render: (row) => (
        <span className="font-mono text-xs text-[var(--ink-secondary)]">
          {row.correlatedFindingIds.length}
        </span>
      ),
    },
    {
      key: 'provenance',
      header: 'Origin',
      align: 'right',
      render: (row) => (
        <span
          className={`text-xs whitespace-nowrap ${
            isSyntheticFinding(row)
              ? 'text-amber-300 font-medium'
              : 'text-[var(--ink-muted)]'
          }`}
        >
          {formatFindingProvenanceLabel(row)}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div className="max-w-3xl">
        <p className="text-xs font-medium text-[var(--ink-muted)]">
          Command Centre · Mode: {operatingMode === 'unified' ? 'Unified Mode' : 'Individual Mode'}
        </p>
        <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
          Unified Intelligence Core
        </h1>
        <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
          Coordinates AegisLab Native Core with Promptfoo, garak, PyRIT, DeepEval, and Giskard.
          Tracks exact engine execution outcomes, correlates duplicate findings across tools, and
          preserves sanitized evidence provenance.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 bg-[var(--surface)] border border-[var(--border)] rounded-lg divide-y md:divide-y-0 md:divide-x divide-[var(--border-subtle)]">
        <div className="p-4 flex items-start gap-3">
          <Server className="w-4 h-4 text-[var(--accent)] mt-0.5 shrink-0" aria-hidden="true" />
          <div className="text-xs">
            <div className="font-semibold text-[var(--ink)]">SQLite Persistence</div>
            <div className="text-[var(--ink-muted)] mt-0.5">
              {health
                ? `${health.database.tableCount} tables · ${health.database.migrationsApplied} migration(s) verified`
                : loadingInitial
                  ? 'Connecting to local backend...'
                  : 'Unavailable'}
            </div>
          </div>
        </div>
        <div className="p-4 flex items-start gap-3">
          <Lock className="w-4 h-4 text-[var(--status-high)] mt-0.5 shrink-0" aria-hidden="true" />
          <div className="text-xs">
            <div className="font-semibold text-[var(--ink)]">Authorization Boundary</div>
            <div className="text-[var(--ink-muted)] mt-0.5">
              {health?.auth.externalAssessmentsPermitted
                ? 'External targets permitted'
                : 'Local demo only · External blocked until auth'}
            </div>
          </div>
        </div>
        <div className="p-4 flex items-start gap-3">
          <Server className="w-4 h-4 text-[var(--ink-muted)] mt-0.5 shrink-0" aria-hidden="true" />
          <div className="text-xs">
            <div className="font-semibold text-[var(--ink)]">Python 3.12 Gateway</div>
            <div className="text-[var(--ink-muted)] mt-0.5">
              {health?.pythonGateway.reachable
                ? 'Reachable'
                : 'Offline / Not configured'}
            </div>
          </div>
        </div>
      </div>

      {loadError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-lg border border-red-500/30 bg-red-500/10 text-xs text-[var(--status-critical)]"
        >
          <span>{loadError}</span>
          <Button variant="secondary" size="sm" onClick={() => void loadWorkspaceData()}>
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Retry</span>
          </Button>
        </div>
      ) : null}

      <SectionPanel
        title="Cross-Engine Coverage Matrix"
        subtitle="Shows actual capability coverage and current worker availability across Native Core and all 5 Version 1 integrations."
        bodyClassName="p-0"
      >
        <CoverageMatrix
          cells={liveCoverageCells}
          onSelectEngine={(id) => {
            if (id !== 'native') {
              onOpenEngineWorkspace(id);
            }
          }}
        />
      </SectionPanel>

      <SectionPanel
        title="Local Orchestration Runner"
        subtitle="Manage targets and reusable assessment suites backed by SQLite, then run local orchestration checks. Uninstalled external engines are honestly recorded as unavailable."
      >
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label htmlFor="unified-target" className="text-xs font-medium text-[var(--ink-secondary)] block">
                Target
              </label>
              <select
                id="unified-target"
                value={selectedTargetId}
                onChange={(event) => setSelectedTargetId(event.target.value)}
                disabled={loadingInitial || targets.length === 0}
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
              >
                {targets.length === 0 ? (
                  <option value="">{loadingInitial ? 'Loading targets...' : 'No targets registered'}</option>
                ) : (
                  targets.map((target) => (
                    <option key={target.id} value={target.id}>
                      {target.name} ({target.executionPermitted ? 'Permitted' : 'Blocked · Auth Required'})
                    </option>
                  ))
                )}
              </select>
              <p className="text-[11px] text-[var(--ink-muted)] leading-snug">
                {targetReadiness.label}: {targetReadiness.detail}
              </p>
            </div>
            <div className="space-y-1.5">
              <label htmlFor="unified-suite" className="text-xs font-medium text-[var(--ink-secondary)] block">
                Assessment Suite Template
              </label>
              <select
                id="unified-suite"
                value={selectedSuiteId}
                onChange={(event) => handleSelectSuite(event.target.value)}
                disabled={loadingInitial}
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
              >
                <option value="">Custom selection (no suite linked)</option>
                {suites.map((suite) => (
                  <option key={suite.id} value={suite.id}>
                    {suite.name} ({suite.isDemoTemplate ? 'Template' : 'Custom'})
                  </option>
                ))}
              </select>
              <p className="text-[11px] text-[var(--ink-muted)] leading-snug">
                {activeSuite
                  ? `${activeSuite.description || 'Persisted assessment suite.'} (${activeSuite.id})`
                  : 'Select a saved suite to populate engines and categories, or save the current selection below.'}
              </p>
            </div>
          </div>

          <TargetSuiteControls
            selectedEngines={selectedEngines}
            selectedCategories={selectedCategories}
            activeTarget={activeTarget}
            activeSuite={activeSuite}
            onTargetCreated={(target) => {
              setTargets((prev) => [target, ...prev]);
              setSelectedTargetId(target.id);
            }}
            onTargetDeleted={(deletedId) => {
              setTargets((prev) => {
                const next = prev.filter((item) => item.id !== deletedId);
                if (selectedTargetId === deletedId) {
                  setSelectedTargetId(next[0]?.id ?? '');
                }
                return next;
              });
            }}
            onSuiteCreated={(suite) => {
              setSuites((prev) => [suite, ...prev]);
              setSelectedSuiteId(suite.id);
            }}
            onSuiteDeleted={(deletedId) => {
              setSuites((prev) => prev.filter((item) => item.id !== deletedId));
              if (selectedSuiteId === deletedId) {
                setSelectedSuiteId('');
              }
            }}
            onFeedback={setJobMessage}
          />

          <div className="space-y-1.5">
            <div className="text-xs font-medium text-[var(--ink-secondary)]">Assessment Categories</div>
            <div className="flex flex-wrap gap-1.5">
              {COVERAGE_CATEGORIES.map((category) => {
                const active = selectedCategories.includes(category);
                return (
                  <button
                    key={category}
                    type="button"
                    aria-pressed={active}
                    onClick={() => toggleCategory(category)}
                    className={`px-2.5 py-1.5 text-xs rounded-md border cursor-pointer transition-colors ${
                      active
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

          <div className="space-y-1.5">
            <div className="text-xs font-medium text-[var(--ink-secondary)]">Selected Engines</div>
            <div className="flex flex-wrap gap-1.5">
              {ENGINE_IDS.map((id) => {
                const name = engineRegistry.find((e) => e.id === id)?.name ?? id;
                const active = selectedEngines.includes(id);
                return (
                  <button
                    key={id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => toggleEngine(id)}
                    className={`px-2.5 py-1.5 text-xs rounded-md border cursor-pointer transition-colors ${
                      active
                        ? 'bg-[var(--accent-subtle)] text-[var(--accent)] border-[var(--accent)]/40 font-medium'
                        : 'bg-[var(--surface-well)] text-[var(--ink-muted)] border-[var(--border)] hover:text-[var(--ink)]'
                    }`}
                  >
                    {name}
                  </button>
                );
              })}
            </div>
            {coveragePreview.length > 0 ? (
              <div className="text-[11px] text-[var(--ink-muted)] pt-1">
                Expected run breakdown:{' '}
                {coveragePreview.filter((p) => p.status === 'covered_local').length} local check,{' '}
                {coveragePreview.filter(
                  (p) =>
                    p.status === 'covered_external_unavailable' ||
                    p.status === 'covered_external_unverified',
                ).length}{' '}
                external unavailable,{' '}
                {coveragePreview.filter((p) => p.status === 'not_covered').length} not covered.
              </div>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[var(--border-subtle)]">
            <span className="text-xs text-[var(--ink-muted)]">
              Engines: {selectedEngines.length} · Categories: {selectedCategories.length} · Mode: {operatingMode}
            </span>
            <Button
              variant="primary"
              size="sm"
              onClick={handleRunUnified}
              disabled={
                running ||
                !selectedTargetId ||
                selectedEngines.length === 0 ||
                selectedCategories.length === 0
              }
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{running ? 'Running...' : 'Run Orchestration Check'}</span>
            </Button>
          </div>

          {jobMessage ? (
            <div
              role="status"
              className={`px-3.5 py-2.5 rounded-md border text-xs ${
                jobMessage.kind === 'error'
                  ? 'bg-red-500/10 border-red-500/30 text-[var(--status-critical)]'
                  : 'bg-[var(--surface-well)] border-[var(--border)] text-[var(--ink-secondary)]'
              }`}
            >
              {jobMessage.text}
            </div>
          ) : null}
        </div>
      </SectionPanel>

      <NativeAssessmentPanel
        targets={targets}
        selectedTargetId={selectedTargetId}
        onSelectTargetId={setSelectedTargetId}
        jobs={jobs}
        onJobCreated={(job) => setJobs((prev) => [job, ...prev.filter((j) => j.id !== job.id)])}
        onInspectFindingById={(id) => {
          const matched = findings.find((f) => f.id === id);
          if (matched) {
            onInspectFinding(matched);
          } else {
            onInspectFindingById?.(id);
          }
        }}
      />

      <PersistedPostureSummary
        summary={persistedSummary}
        loading={loadingInitial}
        onOpenRemediation={() => onOpenRemediation?.()}
        onOpenFindingId={(id) => {
          const matched = findings.find((f) => f.id === id);
          if (matched) {
            onInspectFinding(matched);
          } else {
            onInspectFindingById?.(id);
          }
        }}
      />

      <OperationsSummaryPanel
        summary={operationsSummary}
        loading={loadingInitial}
        onNavigate={onNavigateSection}
      />

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-7">
          <SectionPanel
            title="Normalized Cross-Engine Findings"
            subtitle={
              hasFindingFilters
                ? `Filtered (${visibleFindings.length} of ${findings.length} shown)`
                : previewMode === 'demo'
                  ? 'Showing demonstration sample records alongside any persisted database findings — click any row to inspect evidence & triage.'
                  : 'Persisted SQLite findings only (empty until verified engine runs record findings).'
            }
            bodyClassName="p-0"
            action={
              hasFindingFilters ? (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setSearchQuery('');
                    setFilterDomain(null);
                    setFilterSeverity(null);
                    setFilterStatus('');
                    setFilterCategory('');
                    setFilterEngine('');
                    setFilterJobId('');
                  }}
                >
                  Clear Filters
                </Button>
              ) : undefined
            }
          >
            <div className="px-5 py-3.5 border-b border-[var(--border-subtle)] space-y-2.5">
              <div className="flex flex-wrap gap-2">
                <input
                  type="search"
                  aria-label="Search findings"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search ID, title, target, fingerprint..."
                  className="h-8 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] flex-1 min-w-[180px]"
                />
                <select
                  aria-label="Filter findings by severity"
                  value={filterSeverity ?? ''}
                  onChange={(e) =>
                    setFilterSeverity((e.target.value || null) as RiskSeverity | null)
                  }
                  className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  <option value="">All severities</option>
                  {SEVERITY_ORDER.map((sev) => (
                    <option key={sev} value={sev}>
                      {sev}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Filter findings by status"
                  value={filterStatus}
                  onChange={(e) => setFilterStatus(e.target.value as FindingStatus | '')}
                  className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  <option value="">All statuses</option>
                  {FINDING_STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {FINDING_STATUS_LABELS[st]}
                    </option>
                  ))}
                </select>
              </div>
              <div className="flex flex-wrap gap-2">
                <select
                  aria-label="Filter findings by category"
                  value={filterCategory}
                  onChange={(e) => setFilterCategory(e.target.value)}
                  className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  <option value="">All categories</option>
                  {uniqueFindingCategories.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Filter findings by engine"
                  value={filterEngine}
                  onChange={(e) => setFilterEngine(e.target.value)}
                  className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  <option value="">All engines</option>
                  {ENGINE_IDS.map((eng) => (
                    <option key={eng} value={eng}>
                      {eng}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Filter findings by assessment job"
                  value={filterJobId}
                  onChange={(e) => setFilterJobId(e.target.value)}
                  className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  <option value="">All jobs</option>
                  {uniqueFindingJobs.map((jid) => (
                    <option key={jid} value={jid}>
                      {jid}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <DataTable
              ariaLabel="Normalized cross-engine findings"
              columns={columns}
              rows={visibleFindings}
              rowKey={(row) => row.id}
              onRowClick={onInspectFinding}
              emptyState={
                <EmptyState
                  title="No matching findings"
                  description="Clear the filters or switch to Demonstration Preview to inspect normalized sample records."
                />
              }
            />
          </SectionPanel>
        </div>

        <div className="xl:col-span-5 space-y-6">
          <SectionPanel
            title="Domain × Severity Risk Heatmap"
            subtitle="Demonstration sample counts. Click any cell to filter the findings table."
          >
            {previewMode === 'demo' ? (
              <RiskHeatmap
                rows={DEMO_HEATMAP_ROWS}
                onSelectCell={(domain, severity) => {
                  setFilterDomain(domain);
                  setFilterSeverity(severity);
                }}
              />
            ) : (
              <EmptyState
                title="No verified risk matrix yet"
                description="Heatmap counts populate once engine runs complete."
              />
            )}
          </SectionPanel>

          <SectionPanel
            title="Recent Orchestration Jobs"
            subtitle="Live records from SQLite assessment_jobs"
            bodyClassName="p-0"
            action={
              jobs.length > 4 ? (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => setShowAllJobs((prev) => !prev)}
                  aria-expanded={showAllJobs}
                  aria-controls="recent-jobs-list"
                >
                  {showAllJobs ? 'Show recent (4)' : `Show all (${jobs.length})`}
                </Button>
              ) : undefined
            }
          >
            {jobs.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  title="No jobs executed yet"
                  description="Use the Local Orchestration Runner above to test SQLite job persistence and per-engine availability."
                />
              </div>
            ) : (
              <ul id="recent-jobs-list" className="divide-y divide-[var(--border-subtle)]">
                {(showAllJobs ? jobs : jobs.slice(0, 4)).map((job) => {
                  const isActive = job.state === 'queued' || job.state === 'running';
                  const hasProvenance = Boolean(
                    job.executionMode ||
                      job.engineVersion ||
                      job.cancellationMode ||
                      job.rawOutputSha256 ||
                      job.configSha256,
                  );
                  return (
                    <li key={job.id} className="px-5 py-3 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2 font-mono text-[var(--ink)]">
                        <span>{job.id}</span>
                        <div className="flex items-center gap-2">
                          <span className="capitalize text-[var(--ink-muted)] font-sans">
                            {job.state}
                          </span>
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
                      <p className="text-[var(--ink-muted)]">{job.summary}</p>
                      {job.errorCode ? (
                        <div className="font-mono text-[11px] text-[var(--status-critical)]">
                          Code: {job.errorCode}
                        </div>
                      ) : null}
                      {job.engineRuns && job.engineRuns.length > 0 ? (
                        <div className="mt-2 pt-2 border-t border-[var(--border-subtle)] space-y-1">
                          {job.engineRuns.map((run) => (
                            <div
                              key={run.id}
                              className="flex flex-wrap items-baseline justify-between gap-x-2 text-[11px]"
                            >
                              <span className="font-mono text-[var(--ink-secondary)]">
                                {run.engineId}
                              </span>
                              <span className="text-[var(--ink-muted)]">
                                {run.outcome}
                                {run.durationMs !== null ? ` · ${run.durationMs} ms` : ''}
                              </span>
                              {run.errorSummary ? (
                                <span className="w-full text-[var(--ink-muted)] truncate" title={run.errorSummary}>
                                  {run.errorSummary}
                                </span>
                              ) : null}
                            </div>
                          ))}
                        </div>
                      ) : null}
                      {hasProvenance ? (
                        <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[11px] text-[var(--ink-secondary)]">
                          {job.executionMode ? <span>mode={job.executionMode}</span> : null}
                          {job.engineVersion ? <span>ver={job.engineVersion}</span> : null}
                          {job.cancellationMode ? <span>cancel={job.cancellationMode}</span> : null}
                          {job.rawOutputSha256 ? (
                            <span title={job.rawOutputSha256}>
                              out={job.rawOutputSha256.slice(0, 12)}
                            </span>
                          ) : null}
                          {job.configSha256 ? (
                            <span title={job.configSha256}>
                              cfg={job.configSha256.slice(0, 12)}
                            </span>
                          ) : null}
                        </div>
                      ) : null}
                      <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                        {formatShortTime(job.createdAt)}
                        {job.suiteId ? ` · suite=${job.suiteId}` : ''}
                        {job.durationMs !== null && job.durationMs !== undefined
                          ? ` · Total ${job.durationMs} ms`
                          : ''}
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
