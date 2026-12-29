import { ArrowUpRight } from 'lucide-react';
import type { AssessmentSummaryMetric } from '../../types/domain';
import type { NavSectionId } from '../../types/navigation';

export interface MetricStripProps {
  metrics: AssessmentSummaryMetric[];
  onNavigate: (sectionId: NavSectionId) => void;
}

export function MetricStrip({ metrics, onNavigate }: MetricStripProps) {
  return (
    <div
      className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 bg-[var(--surface)] border border-[var(--border)] rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-[var(--border-subtle)]"
      aria-label="Assessment summary metrics"
    >
      {metrics.map((metric, index) => (
        <button
          key={metric.id}
          type="button"
          onClick={() => onNavigate(metric.targetSection)}
          className={`group text-left p-5 transition-colors duration-150 hover:bg-[var(--surface-hover)] cursor-pointer flex flex-col justify-start min-w-0 ${
            index >= 2 ? 'sm:border-t xl:border-t-0 border-[var(--border-subtle)]' : ''
          }`}
        >
          <div className="flex items-start justify-between gap-2 w-full">
            <span className="text-xs font-medium text-[var(--ink-muted)] truncate">{metric.label}</span>
            <ArrowUpRight
              className="w-3.5 h-3.5 text-[var(--ink-muted)] opacity-60 group-hover:opacity-100 group-hover:text-[var(--accent)] transition-opacity shrink-0"
              aria-hidden="true"
            />
          </div>
          <div className="mt-3 font-mono text-[28px] font-medium tracking-tight text-[var(--ink)] tabular-nums leading-none">
            {metric.value}
          </div>
          <div className="mt-2.5 text-xs text-[var(--ink-muted)] leading-snug">
            {metric.sublabel}
          </div>
        </button>
      ))}
    </div>
  );
}
