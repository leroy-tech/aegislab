import { CheckCircle2, CircleSlash, Minus, XCircle } from 'lucide-react';
import { COVERAGE_CATEGORIES, ENGINE_DESCRIPTORS } from '../../data/engines';
import type { CoverageCell, EngineId, EngineRunOutcome } from '../../types/domain';

const OUTCOME_STYLE: Record<
  EngineRunOutcome,
  { label: string; color: string; Icon: typeof CheckCircle2 }
> = {
  ran: { label: 'Ran', color: 'text-[var(--status-nominal)]', Icon: CheckCircle2 },
  failed: { label: 'Failed', color: 'text-[var(--status-critical)]', Icon: XCircle },
  unavailable: { label: 'Unavailable', color: 'text-[var(--ink-muted)]', Icon: CircleSlash },
  not_covered: { label: 'Not covered', color: 'text-[var(--ink-muted)] opacity-60', Icon: Minus },
  skipped: { label: 'Skipped', color: 'text-[var(--status-medium)]', Icon: Minus },
  not_run: { label: 'Not run', color: 'text-[var(--ink-secondary)] opacity-80', Icon: Minus },
  queued: { label: 'Queued', color: 'text-[var(--accent)]', Icon: Minus },
  running: { label: 'Running', color: 'text-[var(--accent)]', Icon: Minus },
};

export interface CoverageMatrixProps {
  cells: CoverageCell[];
  onSelectEngine?: (engineId: EngineId) => void;
}

export function CoverageMatrix({ cells, onSelectEngine }: CoverageMatrixProps) {
  const lookup = new Map(cells.map((cell) => [`${cell.category}::${cell.engineId}`, cell]));

  return (
    <div className="w-full overflow-x-auto clean-scroll">
      <table className="w-full border-collapse text-left" aria-label="Cross-engine security coverage matrix">
        <thead>
          <tr className="border-b border-[var(--border-subtle)] bg-[var(--surface-well)]">
            <th scope="col" className="px-4 py-2.5 text-[11.5px] font-medium text-[var(--ink-muted)] whitespace-nowrap">
              Category
            </th>
            {ENGINE_DESCRIPTORS.map((engine) => (
              <th
                key={engine.id}
                scope="col"
                className="px-3 py-2.5 text-[11.5px] font-medium text-[var(--ink-secondary)] whitespace-nowrap"
              >
                <button
                  type="button"
                  onClick={() => onSelectEngine?.(engine.id)}
                  className="hover:text-[var(--accent)] transition-colors cursor-pointer"
                >
                  {engine.id === 'native' ? 'Native Core' : engine.name}
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-[var(--border-subtle)]">
          {COVERAGE_CATEGORIES.map((category) => (
            <tr key={category} className="hover:bg-[var(--surface-hover)] transition-colors">
              <th scope="row" className="px-4 py-2.5 text-xs font-medium text-[var(--ink)] whitespace-nowrap">
                {category}
              </th>
              {ENGINE_DESCRIPTORS.map((engine) => {
                const cell = lookup.get(`${category}::${engine.id}`);
                const outcome = cell?.outcome ?? 'not_covered';
                const cfg = OUTCOME_STYLE[outcome];
                const Icon = cfg.Icon;
                return (
                  <td
                    key={engine.id}
                    title={cell?.note}
                    className="px-3 py-2.5 text-[11.5px] whitespace-nowrap"
                  >
                    <span className={`inline-flex items-center gap-1.5 ${cfg.color}`}>
                      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>{cfg.label}</span>
                    </span>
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
