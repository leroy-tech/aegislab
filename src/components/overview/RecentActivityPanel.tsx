import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import type { ActivityCategory, ActivityEntry, DataPreviewMode } from '../../types/domain';
import type { NavSectionId } from '../../types/navigation';
import { filterActivities, formatShortTime } from '../../utils/formatters';
import { EmptyState } from '../ui/EmptyState';
import { FilterTabs, type FilterTabOption } from '../ui/FilterTabs';
import { SectionPanel } from '../ui/SectionPanel';

export interface RecentActivityPanelProps {
  previewMode: DataPreviewMode;
  entries: ActivityEntry[];
  onNavigate: (sectionId: NavSectionId) => void;
}

const FILTER_OPTIONS: FilterTabOption<ActivityCategory | 'all'>[] = [
  { value: 'all', label: 'All' },
  { value: 'assessment', label: 'Assessments' },
  { value: 'integration', label: 'Integrations' },
  { value: 'governance', label: 'Governance' },
  { value: 'session', label: 'This Session' },
];

export function RecentActivityPanel({
  previewMode,
  entries,
  onNavigate,
}: RecentActivityPanelProps) {
  const [category, setCategory] = useState<ActivityCategory | 'all'>('all');
  const [query, setQuery] = useState('');

  const filtered = useMemo(
    () => filterActivities(entries, category, query),
    [entries, category, query],
  );

  return (
    <SectionPanel
      title="Recent Activity"
      subtitle={
        previewMode === 'demo'
          ? 'Includes clearly marked demonstration samples alongside real actions from this session.'
          : 'Showing only real interactions recorded during your current browser session.'
      }
      bodyClassName="p-0"
      action={
        <div className="relative">
          <Search
            className="w-3.5 h-3.5 text-[var(--ink-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search activity"
            aria-label="Search recent activity"
            className="h-8 pl-8 pr-3 text-xs rounded-md bg-[var(--surface-hover)] border border-[var(--border)] text-[var(--ink)] placeholder:text-[var(--ink-muted)] w-40 sm:w-48 focus:border-[var(--accent)]"
          />
        </div>
      }
    >
      <div className="px-5 py-3 border-b border-[var(--border-subtle)] overflow-x-auto">
        <FilterTabs
          ariaLabel="Filter recent activity by category"
          options={FILTER_OPTIONS}
          value={category}
          onChange={setCategory}
        />
      </div>

      {filtered.length === 0 ? (
        <div className="p-6">
          <EmptyState
            title="No matching activity"
            description="No entries match the current filter. Try switching to All or clearing the search query."
          />
        </div>
      ) : (
        <ul className="divide-y divide-[var(--border-subtle)]" aria-label="Recent activity list">
          {filtered.slice(0, 8).map((entry) => {
            const inner = (
              <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-1.5 w-full">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-[var(--ink)]">{entry.title}</div>
                  <p className="mt-0.5 text-xs text-[var(--ink-muted)] leading-relaxed">
                    {entry.detail}
                  </p>
                  <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-[var(--ink-muted)]">
                    <span>
                      {entry.origin === 'demonstration'
                        ? 'Demonstration sample'
                        : 'Recorded locally'}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{entry.actor}</span>
                    <span aria-hidden="true">·</span>
                    <span className="capitalize">{entry.category}</span>
                  </div>
                </div>
                <time
                  dateTime={entry.timestamp}
                  className="font-mono text-[11.5px] tabular-nums text-[var(--ink-muted)] whitespace-nowrap shrink-0 sm:pt-0.5"
                >
                  {formatShortTime(entry.timestamp)}
                </time>
              </div>
            );

            return (
              <li key={entry.id}>
                {entry.targetSection ? (
                  <button
                    type="button"
                    onClick={() => onNavigate(entry.targetSection!)}
                    className="w-full px-5 py-3.5 text-left hover:bg-[var(--surface-hover)] transition-colors cursor-pointer"
                  >
                    {inner}
                  </button>
                ) : (
                  <div className="px-5 py-3.5">{inner}</div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </SectionPanel>
  );
}
