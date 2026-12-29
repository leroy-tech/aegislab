import { ChevronRight } from 'lucide-react';
import {
  DEMO_DOMAIN_RISKS,
  DEMO_RISK_DISTRIBUTION,
  EMPTY_RISK_DISTRIBUTION,
} from '../../data/demoData';
import type { DataPreviewMode, RiskSeverity } from '../../types/domain';
import type { NavSectionId } from '../../types/navigation';
import { calculateRiskPercentages } from '../../utils/formatters';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';
import { SeverityText } from '../ui/StatusLabel';

export interface RiskOverviewProps {
  previewMode: DataPreviewMode;
  onNavigate: (sectionId: NavSectionId) => void;
}

const BAR_COLOR: Record<RiskSeverity, string> = {
  critical: 'var(--status-critical)',
  high: 'var(--status-high)',
  medium: 'var(--status-medium)',
  low: 'var(--status-low)',
  informational: 'var(--status-info)',
};

export function RiskOverview({ previewMode, onNavigate }: RiskOverviewProps) {
  const source =
    previewMode === 'demo' ? DEMO_RISK_DISTRIBUTION : EMPTY_RISK_DISTRIBUTION;
  const rows = calculateRiskPercentages(source);
  const totalCount = rows.reduce((sum, item) => sum + item.count, 0);

  return (
    <SectionPanel
      title="Risk Overview"
      subtitle={
        previewMode === 'demo'
          ? 'Illustrative severity distribution across placeholder observations (not real scan results).'
          : 'No real risk findings recorded. Zero baseline shown until assessments run.'
      }
      bodyClassName="p-5 space-y-6"
    >
      {previewMode === 'empty' ? (
        <EmptyState
          title="No risk profile available"
          description="Severity distribution and domain exposure breakdowns will populate once verified assessments are completed by the backend engine."
        />
      ) : (
        <>
          <div className="space-y-3.5">
            <div className="flex items-baseline justify-between gap-2 text-xs">
              <span className="font-medium text-[var(--ink-secondary)]">
                Illustrative Severity Distribution
              </span>
              <span className="font-mono tabular-nums text-[var(--ink-muted)]">
                {totalCount} sample items
              </span>
            </div>

            <div className="space-y-2.5" role="list" aria-label="Illustrative severity breakdown">
              {rows.map((item) => (
                <div key={item.severity} role="listitem" className="space-y-1">
                  <div className="flex items-center justify-between gap-3 text-xs">
                    <SeverityText severity={item.severity} />
                    <span className="font-mono tabular-nums text-[var(--ink-secondary)]">
                      {item.count}{' '}
                      <span className="text-[var(--ink-muted)]">({item.percentage}%)</span>
                    </span>
                  </div>
                  <div
                    className="h-2 w-full rounded-sm bg-[var(--surface-subtle)] overflow-hidden"
                    aria-hidden="true"
                  >
                    <svg className="w-full h-full block" preserveAspectRatio="none" viewBox="0 0 100 8">
                      <rect
                        x="0"
                        y="0"
                        width={item.percentage}
                        height="8"
                        rx="1"
                        fill={BAR_COLOR[item.severity]}
                      />
                    </svg>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="pt-5 border-t border-[var(--border-subtle)] space-y-3">
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-xs font-medium text-[var(--ink-secondary)]">
                Domain Coverage Scope
              </h3>
              <span className="text-[11px] text-[var(--ink-muted)]">Demo sample counts</span>
            </div>

            <div className="divide-y divide-[var(--border-subtle)] border-t border-b border-[var(--border-subtle)]">
              {DEMO_DOMAIN_RISKS.map((domain) => (
                <button
                  key={domain.id}
                  type="button"
                  onClick={() => onNavigate(domain.targetSection)}
                  className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-[var(--surface-hover)] -mx-2 px-2 rounded-sm transition-colors cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-[var(--ink)] truncate">
                      {domain.domain}
                    </div>
                    <div className="text-xs text-[var(--ink-muted)] truncate mt-0.5">
                      {domain.scopeSummary}
                    </div>
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <span className="hidden sm:inline font-mono text-xs tabular-nums text-[var(--ink-secondary)]">
                      {domain.openSampleFindings}
                    </span>
                    <SeverityText severity={domain.highestSampleSeverity} />
                    <ChevronRight className="w-3.5 h-3.5 text-[var(--ink-muted)]" aria-hidden="true" />
                  </div>
                </button>
              ))}
            </div>
          </div>
        </>
      )}
    </SectionPanel>
  );
}
