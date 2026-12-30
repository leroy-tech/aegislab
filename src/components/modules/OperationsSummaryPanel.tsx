import { ArrowUpRight } from 'lucide-react';
import type { Phase2COperationsSummary } from '../../types/domain';
import type { NavSectionId } from '../../types/navigation';
import { SectionPanel } from '../ui/SectionPanel';

export interface OperationsSummaryPanelProps {
  summary: Phase2COperationsSummary | null;
  loading: boolean;
  onNavigate?: (section: NavSectionId) => void;
}

export function OperationsSummaryPanel({
  summary,
  loading,
  onNavigate,
}: OperationsSummaryPanelProps) {
  return (
    <SectionPanel
      title="Operations, Research, CI/CD & Governance Summary"
      subtitle="Strict SQLite counts from /api/intelligence/operations-summary. Demonstration records are explicitly separated."
    >
      {loading && !summary ? (
        <p className="text-xs text-[var(--ink-muted)]">Loading operations summary...</p>
      ) : !summary ? (
        <p className="text-xs text-[var(--ink-muted)]">
          Operations summary unavailable (backend offline).
        </p>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          <div className="p-4 rounded-md border border-[var(--border-subtle)] bg-[var(--surface-well)] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[var(--ink)]">Sentinel Cases</span>
              {onNavigate ? (
                <button
                  type="button"
                  onClick={() => onNavigate('sentinel-investigation')}
                  className="inline-flex items-center gap-0.5 text-[11px] text-[var(--accent)] hover:underline cursor-pointer"
                >
                  <span>Open</span>
                  <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                </button>
              ) : null}
            </div>
            <div className="text-2xl font-semibold text-[var(--ink)] tabular-nums">
              {summary.sentinel.openOrInvestigating}
              <span className="text-xs font-normal text-[var(--ink-muted)] ml-1.5">
                active / {summary.sentinel.total} total
              </span>
            </div>
            <div className="text-[11px] text-[var(--ink-muted)]">
              {summary.sentinel.persistedCount} persisted · {summary.sentinel.demoCount} demo sample
            </div>
          </div>

          <div className="p-4 rounded-md border border-[var(--border-subtle)] bg-[var(--surface-well)] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[var(--ink)]">Research Lab</span>
              {onNavigate ? (
                <button
                  type="button"
                  onClick={() => onNavigate('research-lab')}
                  className="inline-flex items-center gap-0.5 text-[11px] text-[var(--accent)] hover:underline cursor-pointer"
                >
                  <span>Open</span>
                  <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                </button>
              ) : null}
            </div>
            <div className="text-2xl font-semibold text-[var(--ink)] tabular-nums">
              {summary.research.total}
              <span className="text-xs font-normal text-[var(--ink-muted)] ml-1.5">
                experiments
              </span>
            </div>
            <div className="text-[11px] text-[var(--ink-muted)]">
              {summary.research.draft} draft · {summary.research.ready} planned ·{' '}
              {summary.research.demoCount} demo
            </div>
          </div>

          <div className="p-4 rounded-md border border-[var(--border-subtle)] bg-[var(--surface-well)] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[var(--ink)]">CI/CD Gates</span>
              {onNavigate ? (
                <button
                  type="button"
                  onClick={() => onNavigate('cicd-devsecops')}
                  className="inline-flex items-center gap-0.5 text-[11px] text-[var(--accent)] hover:underline cursor-pointer"
                >
                  <span>Open</span>
                  <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                </button>
              ) : null}
            </div>
            <div className="text-2xl font-semibold text-[var(--ink)] tabular-nums">
              {summary.cicd.totalPolicies}
              <span className="text-xs font-normal text-[var(--ink-muted)] ml-1.5">
                policies
              </span>
            </div>
            <div className="text-[11px] text-[var(--ink-muted)]">
              {summary.cicd.enabledPolicies} enabled · {summary.cicd.recordedEvents} local eval event(s)
            </div>
          </div>

          <div className="p-4 rounded-md border border-[var(--border-subtle)] bg-[var(--surface-well)] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[var(--ink)]">Governance Controls</span>
              {onNavigate ? (
                <button
                  type="button"
                  onClick={() => onNavigate('governance')}
                  className="inline-flex items-center gap-0.5 text-[11px] text-[var(--accent)] hover:underline cursor-pointer"
                >
                  <span>Open</span>
                  <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                </button>
              ) : null}
            </div>
            <div className="text-2xl font-semibold text-[var(--ink)] tabular-nums">
              {summary.governance.totalControls}
              <span className="text-xs font-normal text-[var(--ink-muted)] ml-1.5">
                controls
              </span>
            </div>
            <div className="text-[11px] text-[var(--ink-muted)]">
              {summary.governance.byStatus.reviewed} reviewed ·{' '}
              {summary.governance.evidenceLinks} evidence link(s)
            </div>
          </div>
        </div>
      )}
    </SectionPanel>
  );
}
