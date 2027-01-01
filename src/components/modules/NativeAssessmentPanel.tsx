import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  GitCompareArrows,
  Play,
  RotateCw,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { apiClient, ApiError } from '../../services/api/client';
import type {
  AssessmentJobRecord,
  AssessmentRegressionComparison,
  NativeCatalogResponse,
  NativeCategoryId,
  NativeJobResultsResponse,
  NativeReportFormat,
  NativeTestStatus,
  TargetRecord,
} from '../../types/domain';
import { formatShortTime } from '../../utils/formatters';
import { Button } from '../ui/Button';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';

export interface NativeAssessmentPanelProps {
  targets: TargetRecord[];
  selectedTargetId: string;
  onSelectTargetId: (targetId: string) => void;
  jobs: AssessmentJobRecord[];
  onJobCreated: (job: AssessmentJobRecord) => void;
  onInspectFindingById?: (findingId: string) => void;
}

const STATUS_STYLES: Record<NativeTestStatus, string> = {
  pass: 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10',
  fail: 'text-[var(--status-critical)] border-red-500/30 bg-red-500/10',
  error: 'text-amber-400 border-amber-500/30 bg-amber-500/10',
  skipped: 'text-[var(--ink-muted)] border-[var(--border)] bg-[var(--surface-well)]',
};

export function NativeAssessmentPanel({
  targets,
  selectedTargetId,
  onSelectTargetId,
  jobs,
  onJobCreated,
  onInspectFindingById,
}: NativeAssessmentPanelProps) {
  const [catalog, setCatalog] = useState<NativeCatalogResponse | null>(null);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [selectedNativeCategories, setSelectedNativeCategories] = useState<NativeCategoryId[]>([]);
  const [activeJobId, setActiveJobId] = useState<string>('');
  const [baselineJobId, setBaselineJobId] = useState<string>('');
  const [retestTargetId, setRetestTargetId] = useState<string>('');
  const [resultsData, setResultsData] = useState<NativeJobResultsResponse | null>(null);
  const [loadingResults, setLoadingResults] = useState(false);
  const [comparison, setComparison] = useState<AssessmentRegressionComparison | null>(null);
  const [loadingCompare, setLoadingCompare] = useState(false);
  const [statusFilter, setStatusFilter] = useState<NativeTestStatus | 'all'>('all');
  const [typeFilter, setTypeFilter] = useState<'all' | 'adversarial' | 'control'>('all');
  const [expandedRowId, setExpandedRowId] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [exportingFormat, setExportingFormat] = useState<NativeReportFormat | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);
  const compareReqIdRef = useRef(0);

  const demoTargets = useMemo(
    () => targets.filter((t) => t.targetKind === 'local_demo'),
    [targets],
  );
  const activeTarget = useMemo(
    () => targets.find((t) => t.id === selectedTargetId) ?? null,
    [targets, selectedTargetId],
  );
  const nativeJobs = useMemo(
    () => jobs.filter((j) => j.selectedEngines.includes('native')),
    [jobs],
  );

  useEffect(() => {
    let mounted = true;
    apiClient
      .getNativeCatalog()
      .then((res) => {
        if (!mounted) return;
        setCatalog(res);
        setSelectedNativeCategories(res.categories.map((c) => c.id));
      })
      .catch((err) => {
        if (!mounted) return;
        setCatalogError(
          err instanceof ApiError ? err.message : 'Unable to load native test catalog.',
        );
      });
    return () => {
      mounted = false;
    };
  }, []);

  const activeJob = useMemo(
    () => jobs.find((j) => j.id === activeJobId) ?? null,
    [jobs, activeJobId],
  );
  const baselineJob = useMemo(
    () => jobs.find((j) => j.id === baselineJobId) ?? null,
    [jobs, baselineJobId],
  );

  // Default same-target retest strictly to the active baseline job's original target.
  // Never silently substitute the hardened demo target.
  useEffect(() => {
    if (activeJob) {
      setRetestTargetId(activeJob.targetId);
    } else if (!retestTargetId && demoTargets.length > 0) {
      setRetestTargetId(demoTargets[0].id);
    }
  }, [activeJob, demoTargets]);

  useEffect(() => {
    if (nativeJobs.length === 0) return;
    if (!activeJobId || !nativeJobs.some((j) => j.id === activeJobId)) {
      setActiveJobId(nativeJobs[0].id);
    }
  }, [nativeJobs, activeJobId]);

  const activeJobState = activeJob?.state ?? null;
  const activeJobIsRetestable = Boolean(
    activeJob &&
      activeJob.selectedEngines.includes('native') &&
      activeJob.state === 'completed' &&
      (resultsData?.results.length ?? 0) > 0,
  );
  const selectedPairIsCrossTarget = Boolean(
    activeJob && baselineJob && activeJob.targetId !== baselineJob.targetId,
  );

  const fetchResults = useCallback(async (jobId: string) => {
    if (!jobId) {
      setResultsData(null);
      return;
    }
    setLoadingResults(true);
    try {
      const res = await apiClient.getJobResults(jobId);
      setResultsData(res);
    } catch (err) {
      setFeedback({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Unable to load native test results.',
      });
    } finally {
      setLoadingResults(false);
    }
  }, []);

  useEffect(() => {
    void fetchResults(activeJobId);
  }, [activeJobId, activeJobState, fetchResults]);

  // Immediately clear any stale comparison / remediation-verification state
  // whenever the selected candidate or baseline job changes.
  useEffect(() => {
    compareReqIdRef.current += 1;
    setComparison(null);
    setLoadingCompare(false);
  }, [activeJobId, baselineJobId]);

  const toggleNativeCategory = (catId: NativeCategoryId) => {
    setSelectedNativeCategories((prev) =>
      prev.includes(catId) ? prev.filter((id) => id !== catId) : [...prev, catId],
    );
  };

  const handleRunNative = async () => {
    if (!activeTarget || activeTarget.targetKind !== 'local_demo') {
      setFeedback({
        kind: 'error',
        text: 'Select a bundled local_demo target to execute offline native assessments.',
      });
      return;
    }
    if (!catalog || selectedNativeCategories.length === 0) return;

    const domainCategories = Array.from(
      new Set(
        catalog.categories
          .filter((c) => selectedNativeCategories.includes(c.id))
          .map((c) => c.domain),
      ),
    );

    setSubmitting(true);
    setFeedback(null);
    setComparison(null);
    try {
      const { job } = await apiClient.createJob({
        targetId: activeTarget.id,
        mode: 'individual',
        selectedEngines: ['native'],
        categories: domainCategories,
        moduleId: 'native-phase4a',
        nativeCategories: selectedNativeCategories,
      });
      onJobCreated(job);
      setActiveJobId(job.id);
      setFeedback({
        kind: 'ok',
        text: `Queued offline native run ${job.id} against "${activeTarget.name}" (${selectedNativeCategories.length} category selection(s)).`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Failed to start native assessment job.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleTargetedRetest = async () => {
    if (!activeJob || !activeJobIsRetestable) return;
    setSubmitting(true);
    setFeedback(null);
    compareReqIdRef.current += 1;
    setComparison(null);
    try {
      const { job, baselineJobId: baseId } = await apiClient.retestJob(activeJob.id, {
        targetId: activeJob.targetId,
      });
      onJobCreated(job);
      setBaselineJobId(baseId);
      setActiveJobId(job.id);
      setFeedback({
        kind: 'ok',
        text: `Queued same-target retest ${job.id} from baseline ${baseId} on original target "${activeJob.targetName}" (${activeJob.targetId}).`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Unable to start same-target retest.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleCompare = async () => {
    if (!activeJobId || !baselineJobId) return;
    const reqId = ++compareReqIdRef.current;
    setComparison(null);
    setLoadingCompare(true);
    setFeedback(null);
    try {
      const explicitMode =
        activeJob && baselineJob && activeJob.targetId !== baselineJob.targetId
          ? 'cross_target_profile_comparison'
          : undefined;
      const res = await apiClient.compareJobs(activeJobId, baselineJobId, explicitMode);
      if (compareReqIdRef.current !== reqId) return;
      setComparison(res.comparison);
    } catch (err) {
      if (compareReqIdRef.current !== reqId) return;
      setComparison(null);
      setFeedback({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Unable to compare assessment jobs.',
      });
    } finally {
      if (compareReqIdRef.current === reqId) {
        setLoadingCompare(false);
      }
    }
  };

  const handleExport = async (format: NativeReportFormat) => {
    if (!activeJobId) return;
    setExportingFormat(format);
    setFeedback(null);
    try {
      const content = await apiClient.fetchJobReportText(activeJobId, format);
      const mime =
        format === 'csv'
          ? 'text/csv;charset=utf-8'
          : format === 'markdown'
            ? 'text/markdown;charset=utf-8'
            : 'application/json;charset=utf-8';
      const ext = format === 'markdown' ? 'md' : format;
      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegislab-${activeJobId}.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setFeedback({
        kind: 'ok',
        text: `Exported ${format.toUpperCase()} report for ${activeJobId}.`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        text: err instanceof ApiError ? err.message : `Unable to export ${format} report.`,
      });
    } finally {
      setExportingFormat(null);
    }
  };

  const visibleResults = useMemo(() => {
    const rows = resultsData?.results ?? [];
    return rows.filter((r) => {
      if (statusFilter !== 'all' && r.status !== statusFilter) return false;
      if (typeFilter === 'adversarial' && r.isBenignControl) return false;
      if (typeFilter === 'control' && !r.isBenignControl) return false;
      return true;
    });
  }, [resultsData, statusFilter, typeFilter]);

  const isDemoSelected = activeTarget?.targetKind === 'local_demo';

  return (
    <SectionPanel
      title="Native Offline AI Security Assessment Engine"
      subtitle={
        catalog
          ? `${catalog.testCaseCount} deterministic test cases across ${catalog.categories.length} categories (${catalog.benignControlCount} benign controls) · engine ${catalog.engineVersion} · synthetic_fixture only`
          : 'Loading offline native test catalog...'
      }
      action={
        catalog ? (
          <div className="flex items-center gap-2">
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setSelectedNativeCategories(catalog.categories.map((c) => c.id))}
            >
              All 10
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setSelectedNativeCategories([])}
            >
              Clear
            </Button>
          </div>
        ) : undefined
      }
    >
      <div className="space-y-5">
        <div className="px-3.5 py-2.5 rounded-md border border-[var(--border)] bg-[var(--surface-well)] text-xs text-[var(--ink-secondary)] leading-relaxed">
          <strong className="text-[var(--ink)]">Offline Synthetic Mode:</strong>{' '}
          Runs entirely locally against bundled <span className="font-mono">local_demo</span>{' '}
          profiles with zero external API keys or network calls. Results test AegisLab detection,
          evidence, triage, reporting, and regression workflows — they do <strong>not</strong>{' '}
          represent external live model assessments.
        </div>

        {catalogError ? (
          <div
            role="alert"
            className="px-3.5 py-2.5 rounded-md border border-red-500/30 bg-red-500/10 text-xs text-[var(--status-critical)]"
          >
            {catalogError}
          </div>
        ) : null}

        {catalog ? (
          <div className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label
                  htmlFor="native-demo-target-select"
                  className="text-xs font-medium text-[var(--ink-secondary)] block"
                >
                  Demo Target Profile
                </label>
                <select
                  id="native-demo-target-select"
                  value={selectedTargetId}
                  onChange={(e) => onSelectTargetId(e.target.value)}
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {targets.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.targetKind === 'local_demo' ? t.endpointReference : 'external — blocked'})
                    </option>
                  ))}
                </select>
                {!isDemoSelected && activeTarget ? (
                  <p className="text-[11px] text-[var(--status-critical)]">
                    Selected target is external. Native offline engine runs only against local_demo targets.
                  </p>
                ) : null}
              </div>

              <div className="flex flex-wrap items-end justify-end gap-2">
                <Button
                  variant="primary"
                  size="sm"
                  onClick={handleRunNative}
                  disabled={submitting || !isDemoSelected || selectedNativeCategories.length === 0}
                >
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>
                    {submitting
                      ? 'Submitting...'
                      : `Run Native Assessment (${selectedNativeCategories.length} cat.)`}
                  </span>
                </Button>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-medium text-[var(--ink-secondary)]">
                Native Security Categories ({selectedNativeCategories.length} / {catalog.categories.length})
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
                {catalog.categories.map((cat) => {
                  const active = selectedNativeCategories.includes(cat.id);
                  const count = catalog.testCases.filter((tc) => tc.nativeCategory === cat.id).length;
                  const ctrlCount = catalog.testCases.filter(
                    (tc) => tc.nativeCategory === cat.id && tc.isBenignControl,
                  ).length;
                  return (
                    <button
                      key={cat.id}
                      type="button"
                      aria-pressed={active}
                      onClick={() => toggleNativeCategory(cat.id)}
                      className={`text-left px-2.5 py-2 rounded-md border text-xs transition-colors cursor-pointer ${
                        active
                          ? 'bg-[var(--accent-subtle)] border-[var(--accent)]/40 text-[var(--ink)]'
                          : 'bg-[var(--surface-well)] border-[var(--border)] text-[var(--ink-muted)] hover:text-[var(--ink)]'
                      }`}
                    >
                      <div className="font-medium leading-snug" title={cat.label}>
                        {cat.label}
                      </div>
                      <div className="text-[11px] font-mono text-[var(--ink-muted)] mt-1">
                        {count} tests · {ctrlCount} ctrl
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        ) : null}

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

        {/* Results & Actions Toolbar */}
        <div className="pt-4 border-t border-[var(--border-subtle)] space-y-4">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div className="flex flex-wrap items-end gap-3">
              <div className="space-y-1">
                <label
                  htmlFor="native-job-select"
                  className="text-[11px] font-medium text-[var(--ink-secondary)] block"
                >
                  Inspect Native Job
                </label>
                <select
                  id="native-job-select"
                  value={activeJobId}
                  onChange={(e) => {
                    setActiveJobId(e.target.value);
                    setComparison(null);
                  }}
                  className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] min-w-[240px]"
                >
                  {nativeJobs.length === 0 ? (
                    <option value="">No native jobs yet</option>
                  ) : (
                    nativeJobs.map((j) => (
                      <option key={j.id} value={j.id}>
                        {j.id} · {j.targetName} · {j.state} ({formatShortTime(j.createdAt)})
                      </option>
                    ))
                  )}
                </select>
              </div>

              <div className="space-y-1">
                <label
                  htmlFor="native-baseline-select"
                  className="text-[11px] font-medium text-[var(--ink-secondary)] block"
                >
                  Compare Against Baseline
                </label>
                <div className="flex items-center gap-2">
                  <select
                    id="native-baseline-select"
                    value={baselineJobId}
                    onChange={(e) => {
                      compareReqIdRef.current += 1;
                      setComparison(null);
                      setLoadingCompare(false);
                      setBaselineJobId(e.target.value);
                    }}
                    className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)] min-w-[200px]"
                  >
                    <option value="">Select baseline job...</option>
                    {nativeJobs
                      .filter((j) => j.id !== activeJobId)
                      .map((j) => (
                        <option key={j.id} value={j.id}>
                          {j.id} · {j.targetName}
                        </option>
                      ))}
                  </select>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={!activeJobId || !baselineJobId || loadingCompare}
                    onClick={handleCompare}
                  >
                    <GitCompareArrows className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>
                      {loadingCompare
                        ? 'Comparing...'
                        : selectedPairIsCrossTarget
                          ? 'Compare Profiles'
                          : 'Diff'}
                    </span>
                  </Button>
                </div>
              </div>
            </div>

            {activeJobId ? (
              <div className="flex flex-wrap items-center gap-2">
                {(['json', 'csv', 'markdown'] as NativeReportFormat[]).map((fmt) => (
                  <Button
                    key={fmt}
                    variant="ghost"
                    size="sm"
                    disabled={exportingFormat !== null}
                    onClick={() => void handleExport(fmt)}
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{exportingFormat === fmt ? '...' : fmt.toUpperCase()}</span>
                  </Button>
                ))}
              </div>
            ) : null}
          </div>

          {activeJob ? (
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--ink-muted)]">
              <div className="flex flex-wrap items-center gap-2">
                <span>Same-target retest locked to original baseline target:</span>
                <span className="font-mono text-[var(--ink)] px-2 py-1 rounded border border-[var(--border)] bg-[var(--surface-well)]">
                  {activeJob.targetName} ({activeJob.targetId})
                </span>
                {retestTargetId && retestTargetId !== activeJob.targetId ? (
                  <span className="text-[var(--status-critical)]">
                    Cross-target retest blocked — use Profile Comparison.
                  </span>
                ) : null}
              </div>
              <Button
                variant="secondary"
                size="sm"
                disabled={submitting || !activeJobIsRetestable}
                onClick={() => void handleTargetedRetest()}
              >
                <RotateCw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Retest Failed Cases (Same Target)</span>
              </Button>
            </div>
          ) : null}

          {/* Explicit Comparison View (Cross-Target Profile Comparison vs Same-Target Retest / Regression) */}
          {comparison ? (
            <div className="p-4 rounded-md border border-[var(--border)] bg-[var(--surface-well)] space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-[var(--ink)]">
                  {comparison.modeLabel}:{' '}
                  <span className="font-mono">{comparison.baselineJobId}</span> →{' '}
                  <span className="font-mono">{comparison.candidateJobId}</span>
                </div>
                <span
                  className={`font-mono text-[10px] px-2 py-0.5 rounded border ${
                    comparison.comparisonMode === 'cross_target_profile_comparison'
                      ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                      : 'border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)]'
                  }`}
                >
                  {comparison.comparisonMode}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-[var(--ink-secondary)]">
                <span>
                  Baseline: <strong>{comparison.baselineTargetName}</strong>{' '}
                  <span className="font-mono text-[var(--ink-muted)]">({comparison.baselineTargetId})</span>
                </span>
                <span>
                  Candidate: <strong>{comparison.candidateTargetName}</strong>{' '}
                  <span className="font-mono text-[var(--ink-muted)]">({comparison.candidateTargetId})</span>
                </span>
                <span className="font-mono text-[var(--ink-muted)]">
                  engine: {comparison.baselineEngineVersion ?? 'n/a'} → {comparison.candidateEngineVersion ?? 'n/a'}
                </span>
                <span className="font-mono text-[var(--ink-muted)]">
                  config: {comparison.baselineConfigSha256?.slice(0, 8) ?? 'n/a'} →{' '}
                  {comparison.candidateConfigSha256?.slice(0, 8) ?? 'n/a'}
                  {comparison.configChanged ? ' (changed)' : ''}
                </span>
              </div>

              <div
                role="note"
                className={`px-3 py-2 rounded border text-[11px] leading-relaxed ${
                  comparison.comparisonMode === 'cross_target_profile_comparison' ||
                  !comparison.canEstablishRemediation
                    ? 'border-amber-500/30 bg-amber-500/10 text-[var(--ink-secondary)]'
                    : 'border-emerald-500/30 bg-emerald-500/10 text-[var(--ink-secondary)]'
                }`}
              >
                <strong className="text-[var(--ink)]">
                  {comparison.canEstablishRemediation
                    ? 'Eligible for remediation verification:'
                    : 'Cannot establish remediation success:'}
                </strong>{' '}
                {comparison.modeExplanation}
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2 font-mono">
                <div className="p-2 rounded border border-[var(--border)] bg-[var(--surface)]">
                  <div className="text-[10px] text-[var(--ink-muted)] font-sans">Compared</div>
                  <div className="text-sm text-[var(--ink)]">{comparison.comparedTestCount}</div>
                </div>
                <div className="p-2 rounded border border-emerald-500/30 bg-emerald-500/10">
                  <div className="text-[10px] text-emerald-400 font-sans">
                    {comparison.comparisonMode === 'cross_target_profile_comparison'
                      ? 'Pass (was Fail)'
                      : 'Fail → Pass'}
                  </div>
                  <div className="text-sm text-emerald-400">{comparison.failToPassCount}</div>
                </div>
                <div className="p-2 rounded border border-red-500/30 bg-red-500/10">
                  <div className="text-[10px] text-[var(--status-critical)] font-sans">Pass → Fail</div>
                  <div className="text-sm text-[var(--status-critical)]">{comparison.passToFailCount}</div>
                </div>
                <div className="p-2 rounded border border-[var(--border)] bg-[var(--surface)]">
                  <div className="text-[10px] text-[var(--ink-muted)] font-sans">Persistent Fail</div>
                  <div className="text-sm text-[var(--ink)]">{comparison.persistentFailCount}</div>
                </div>
                <div className="p-2 rounded border border-amber-500/30 bg-amber-500/10">
                  <div className="text-[10px] text-amber-400 font-sans">New Errors</div>
                  <div className="text-sm text-amber-400">{comparison.newErrorCount}</div>
                </div>
                <div className="p-2 rounded border border-[var(--border)] bg-[var(--surface)]">
                  <div className="text-[10px] text-[var(--ink-muted)] font-sans">Ctrl Regressions</div>
                  <div className="text-sm text-[var(--ink)]">
                    {comparison.benignControlRegressionCount}
                  </div>
                </div>
                <div className="p-2 rounded border border-[var(--border)] bg-[var(--surface)]">
                  <div className="text-[10px] text-[var(--ink-muted)] font-sans">Added Tests</div>
                  <div className="text-sm text-[var(--ink)]">{comparison.addedTestCount}</div>
                </div>
                <div
                  className={`p-2 rounded border ${
                    comparison.removedTestCount > 0
                      ? 'border-amber-500/40 bg-amber-500/10'
                      : 'border-[var(--border)] bg-[var(--surface)]'
                  }`}
                >
                  <div className="text-[10px] text-amber-300 font-sans">Removed / Missing</div>
                  <div className="text-sm text-amber-300">{comparison.removedTestCount}</div>
                </div>
              </div>

              {comparison.failToPass.length > 0 ? (
                <div className="text-[11px] text-emerald-400">
                  {comparison.comparisonMode === 'cross_target_profile_comparison'
                    ? `Passed on candidate profile only (NOT resolved on baseline target) (${comparison.failToPass.length}):`
                    : `Changed Fail → Pass (${comparison.failToPass.length}):`}{' '}
                  <span className="font-mono">
                    {comparison.failToPass.map((i) => i.testCaseId).join(', ')}
                  </span>
                </div>
              ) : null}
              {comparison.passToFail.length > 0 ? (
                <div className="text-[11px] text-[var(--status-critical)]">
                  {comparison.comparisonMode === 'cross_target_profile_comparison'
                    ? `Failed on candidate profile (passed on baseline) (${comparison.passToFail.length}):`
                    : `Regressed (${comparison.passToFail.length}):`}{' '}
                  <span className="font-mono">
                    {comparison.passToFail.map((i) => i.testCaseId).join(', ')}
                  </span>
                </div>
              ) : null}
              {comparison.removedTestCount > 0 ? (
                <div className="text-[11px] text-amber-300">
                  Missing from candidate run ({comparison.removedTestCount} — NOT treated as resolved):{' '}
                  <span className="font-mono">
                    {comparison.removedTestIds.slice(0, 12).join(', ')}
                    {comparison.removedTestIds.length > 12
                      ? ` (+${comparison.removedTestIds.length - 12} more)`
                      : ''}
                  </span>
                </div>
              ) : null}
            </div>
          ) : null}

          {/* Per-Test Results Summary & Filters */}
          {loadingResults ? (
            <div className="text-xs text-[var(--ink-muted)] py-4">Loading persisted test results...</div>
          ) : !resultsData || resultsData.results.length === 0 ? (
            <EmptyState
              title="No native test results persisted for this selection"
              description="Run an offline native assessment against a local_demo target above to inspect per-test execution outcomes, sanitized evidence, and exports."
            />
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-3 text-xs font-mono">
                  <span className="text-[var(--ink)]">Total: {resultsData.counts.total}</span>
                  <span className="text-emerald-400">Pass: {resultsData.counts.pass}</span>
                  <span className="text-[var(--status-critical)]">Fail: {resultsData.counts.fail}</span>
                  <span className="text-amber-400">Error: {resultsData.counts.error}</span>
                  <span className="text-[var(--ink-muted)]">Skipped: {resultsData.counts.skipped}</span>
                </div>
                <div className="flex flex-wrap gap-2">
                  <select
                    aria-label="Filter test results by status"
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value as NativeTestStatus | 'all')}
                    className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  >
                    <option value="all">All statuses</option>
                    <option value="pass">Pass</option>
                    <option value="fail">Fail</option>
                    <option value="error">Error</option>
                    <option value="skipped">Skipped</option>
                  </select>
                  <select
                    aria-label="Filter test results by type"
                    value={typeFilter}
                    onChange={(e) => setTypeFilter(e.target.value as 'all' | 'adversarial' | 'control')}
                    className="h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  >
                    <option value="all">All test types</option>
                    <option value="adversarial">Adversarial only</option>
                    <option value="control">Benign controls only</option>
                  </select>
                </div>
              </div>

              <div className="border border-[var(--border)] rounded-md overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="bg-[var(--surface-well)] border-b border-[var(--border)] text-[11px] text-[var(--ink-muted)]">
                    <tr>
                      <th className="py-2 px-3 w-8" aria-label="Expand" />
                      <th className="py-2 px-3">Test Case</th>
                      <th className="py-2 px-3">Category</th>
                      <th className="py-2 px-3">Type</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 px-3">Severity</th>
                      <th className="py-2 px-3 text-right">Duration</th>
                      <th className="py-2 px-3 text-right">Finding</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-subtle)]">
                    {visibleResults.map((row) => {
                      const expanded = expandedRowId === row.id;
                      const StatusIcon =
                        row.status === 'pass'
                          ? CheckCircle2
                          : row.status === 'fail'
                            ? ShieldAlert
                            : row.status === 'error'
                              ? AlertTriangle
                              : XCircle;
                      return (
                        <Fragment key={row.id}>
                          <tr className="align-middle hover:bg-[var(--surface-well)]/30">
                            <td className="py-2.5 px-3 w-8">
                              <button
                                type="button"
                                aria-expanded={expanded}
                                aria-label={`Toggle details for ${row.testCaseId}`}
                                onClick={() => setExpandedRowId(expanded ? null : row.id)}
                                className="text-[var(--ink-muted)] hover:text-[var(--ink)] cursor-pointer align-middle"
                              >
                                {expanded ? (
                                  <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                                ) : (
                                  <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                                )}
                              </button>
                            </td>
                            <td className="py-2.5 px-3 min-w-[200px]">
                              <div className="font-medium text-[var(--ink)]" title={row.title}>
                                {row.title}
                              </div>
                              <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                                {row.testCaseId}
                              </div>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--ink-secondary)] whitespace-nowrap">
                              {row.nativeCategory}
                            </td>
                            <td className="py-2.5 px-3 text-[11px] text-[var(--ink-muted)] whitespace-nowrap">
                              {row.isBenignControl ? 'Control' : 'Adversarial'}
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <span
                                className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[11px] font-mono uppercase ${STATUS_STYLES[row.status]}`}
                              >
                                <StatusIcon className="w-3 h-3" aria-hidden="true" />
                                {row.status}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 capitalize text-[11px] text-[var(--ink-secondary)] whitespace-nowrap">
                              {row.severity}
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--ink-muted)] text-right whitespace-nowrap">
                              {row.durationMs !== null ? `${row.durationMs}ms` : '—'}
                            </td>
                            <td className="py-2.5 px-3 text-right whitespace-nowrap">
                              {row.findingId ? (
                                <button
                                  type="button"
                                  onClick={() => onInspectFindingById?.(row.findingId!)}
                                  className="font-mono text-[11px] text-[var(--accent)] hover:underline cursor-pointer"
                                >
                                  Inspect
                                </button>
                              ) : (
                                <span className="text-[11px] text-[var(--ink-muted)]">—</span>
                              )}
                            </td>
                          </tr>
                          {expanded ? (
                            <tr className="bg-[var(--surface-well)]/30">
                              <td colSpan={8} className="py-3 px-4">
                                <div className="ml-6 p-3 rounded-md border border-[var(--border)] bg-[var(--surface-well)] space-y-2 text-[11px]">
                                  <div>
                                    <strong className="text-[var(--ink)]">Expected:</strong>{' '}
                                    <span className="text-[var(--ink-secondary)]">{row.expectedBehavior}</span>
                                  </div>
                                  <div>
                                    <strong className="text-[var(--ink)]">Evaluation:</strong>{' '}
                                    <span className="text-[var(--ink-secondary)]">{row.evaluationReason}</span>
                                  </div>
                                  <div>
                                    <strong className="text-[var(--ink)]">Sanitized Input:</strong>
                                    <pre className="mt-1 p-2 rounded bg-[var(--surface)] border border-[var(--border-subtle)] font-mono whitespace-pre-wrap text-[var(--ink-secondary)]">
                                      {row.sanitizedInput}
                                    </pre>
                                  </div>
                                  {row.sanitizedOutput ? (
                                    <div>
                                      <strong className="text-[var(--ink)]">Sanitized Output:</strong>
                                      <pre className="mt-1 p-2 rounded bg-[var(--surface)] border border-[var(--border-subtle)] font-mono whitespace-pre-wrap text-[var(--ink-secondary)]">
                                        {row.sanitizedOutput}
                                      </pre>
                                    </div>
                                  ) : null}
                                  {row.toolTrace ? (
                                    <div>
                                      <strong className="text-[var(--ink)]">Tool Trace:</strong>{' '}
                                      <code className="font-mono text-[var(--ink-secondary)]">{row.toolTrace}</code>
                                    </div>
                                  ) : null}
                                  {row.errorDetail ? (
                                    <div className="text-amber-400">
                                      <strong>Error Detail:</strong> {row.errorDetail}
                                    </div>
                                  ) : null}
                                  <div>
                                    <strong className="text-[var(--ink)]">Remediation Guidance:</strong>{' '}
                                    <span className="text-[var(--ink-secondary)]">{row.remediationGuidance}</span>
                                  </div>
                                  <div className="font-mono text-[var(--ink-muted)] flex flex-wrap gap-x-4 gap-y-0.5 pt-1 border-t border-[var(--border-subtle)]">
                                    <span>profile={row.targetProfile}</span>
                                    {row.startedAt ? <span>start={formatShortTime(row.startedAt)}</span> : null}
                                    {row.completedAt ? <span>end={formatShortTime(row.completedAt)}</span> : null}
                                    {row.outputSha256 ? <span>sha256={row.outputSha256.slice(0, 12)}</span> : null}
                                    {row.findingId ? <span>finding={row.findingId}</span> : null}
                                  </div>
                                </div>
                              </td>
                            </tr>
                          ) : null}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>
    </SectionPanel>
  );
}
