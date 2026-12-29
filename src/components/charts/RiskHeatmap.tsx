import type { RiskSeverity } from '../../types/domain';
import type { HeatmapRow } from '../../data/intelligenceDemo';

const SEVERITIES: Array<{ key: RiskSeverity; label: string }> = [
  { key: 'critical', label: 'Critical' },
  { key: 'high', label: 'High' },
  { key: 'medium', label: 'Medium' },
  { key: 'low', label: 'Low' },
  { key: 'informational', label: 'Info' },
];

function getCellStyle(severity: RiskSeverity, count: number): string {
  if (count === 0) {
    return 'bg-[var(--surface-well)] text-[var(--ink-muted)] border-[var(--border-subtle)]';
  }
  switch (severity) {
    case 'critical':
      return count >= 2
        ? 'bg-red-500/25 text-red-200 border-red-500/40'
        : 'bg-red-500/15 text-[var(--status-critical)] border-red-500/30';
    case 'high':
      return count >= 2
        ? 'bg-orange-500/25 text-orange-200 border-orange-500/40'
        : 'bg-orange-500/15 text-[var(--status-high)] border-orange-500/30';
    case 'medium':
      return count >= 3
        ? 'bg-amber-500/25 text-amber-100 border-amber-500/40'
        : 'bg-amber-500/15 text-[var(--status-medium)] border-amber-500/30';
    case 'low':
      return 'bg-blue-500/15 text-[var(--status-low)] border-blue-500/30';
    default:
      return 'bg-slate-500/15 text-[var(--status-info)] border-slate-500/30';
  }
}

export interface RiskHeatmapProps {
  rows: HeatmapRow[];
  onSelectCell?: (domain: string, severity: RiskSeverity) => void;
}

export function RiskHeatmap({ rows, onSelectCell }: RiskHeatmapProps) {
  return (
    <div className="w-full overflow-x-auto clean-scroll">
      <table className="w-full border-separate border-spacing-1.5 text-left" aria-label="Domain by severity risk heatmap">
        <thead>
          <tr>
            <th scope="col" className="text-[11px] font-medium text-[var(--ink-muted)] pr-2 pb-1 whitespace-nowrap">
              Domain
            </th>
            {SEVERITIES.map((sev) => (
              <th
                key={sev.key}
                scope="col"
                className="text-[11px] font-medium text-[var(--ink-muted)] text-center pb-1 whitespace-nowrap"
              >
                {sev.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.domain}>
              <th scope="row" className="text-xs font-medium text-[var(--ink-secondary)] pr-2 whitespace-nowrap">
                {row.domain}
              </th>
              {SEVERITIES.map((sev) => {
                const count = row.counts[sev.key];
                return (
                  <td key={sev.key} className="p-0">
                    <button
                      type="button"
                      onClick={() => onSelectCell?.(row.domain, sev.key)}
                      aria-label={`${row.domain}, ${sev.label}: ${count} demonstration items`}
                      className={`w-full h-9 rounded-sm border font-mono text-xs tabular-nums transition-opacity duration-150 hover:opacity-85 cursor-pointer ${getCellStyle(
                        sev.key,
                        count,
                      )}`}
                    >
                      {count}
                    </button>
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
