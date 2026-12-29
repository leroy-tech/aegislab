import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { DEMO_ASSESSMENT_ROWS } from '../../data/demoData';
import type { DataPreviewMode, DemonstrationAssessmentRow } from '../../types/domain';
import type { NavSectionId } from '../../types/navigation';
import { formatShortTime } from '../../utils/formatters';
import { DataTable, type DataTableColumn } from '../ui/DataTable';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';

export interface AssessmentSummariesProps {
  previewMode: DataPreviewMode;
  onNavigate: (sectionId: NavSectionId) => void;
}

export function AssessmentSummaries({ previewMode, onNavigate }: AssessmentSummariesProps) {
  const [query, setQuery] = useState('');

  const rows = useMemo(() => {
    if (previewMode === 'empty') {
      return [];
    }
    const normalized = query.trim().toLowerCase();
    if (!normalized) {
      return DEMO_ASSESSMENT_ROWS;
    }
    return DEMO_ASSESSMENT_ROWS.filter(
      (row) =>
        row.name.toLowerCase().includes(normalized) ||
        row.domain.toLowerCase().includes(normalized) ||
        row.id.toLowerCase().includes(normalized),
    );
  }, [previewMode, query]);

  const columns: DataTableColumn<DemonstrationAssessmentRow>[] = [
    {
      key: 'name',
      header: 'Assessment Template',
      render: (row) => (
        <div className="min-w-0">
          <div className="text-sm font-medium text-[var(--ink)] leading-snug">
            {row.name}
          </div>
          <div className="text-xs text-[var(--ink-muted)] mt-0.5 flex flex-wrap items-center gap-x-1.5">
            <span className="font-mono text-[11px]">{row.id}</span>
            <span aria-hidden="true">·</span>
            <span>{row.domain}</span>
          </div>
        </div>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      render: (row) => (
        <span className="text-xs text-[var(--ink-secondary)] whitespace-nowrap">
          {row.status}
        </span>
      ),
    },
    {
      key: 'findings',
      header: 'Samples',
      align: 'right',
      render: (row) => (
        <span className="font-mono text-xs text-[var(--ink)]">{row.findingsCount}</span>
      ),
    },
    {
      key: 'updated',
      header: 'Updated',
      align: 'right',
      render: (row) => (
        <span className="font-mono text-xs text-[var(--ink-muted)] whitespace-nowrap">
          {formatShortTime(row.updatedAt)}
        </span>
      ),
    },
  ];

  return (
    <SectionPanel
      title="Assessment Summaries"
      subtitle={
        previewMode === 'demo'
          ? 'Demonstration template rows only — click any row to open its module workspace.'
          : 'No real assessments loaded. Connect the backend API to populate this table.'
      }
      bodyClassName="p-0"
      action={
        previewMode === 'demo' ? (
          <div className="relative">
            <Search
              className="w-3.5 h-3.5 text-[var(--ink-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Filter templates"
              aria-label="Filter assessment templates"
              className="h-8 pl-8 pr-3 text-xs rounded-md bg-[var(--surface-hover)] border border-[var(--border)] text-[var(--ink)] placeholder:text-[var(--ink-muted)] w-44 sm:w-52 focus:border-[var(--accent)]"
            />
          </div>
        ) : undefined
      }
    >
      <DataTable
        ariaLabel="Assessment summaries table"
        columns={columns}
        rows={rows}
        rowKey={(row) => row.id}
        onRowClick={(row) => onNavigate(row.targetSection)}
        emptyState={
          <EmptyState
            title={
              previewMode === 'empty'
                ? 'No assessment summaries yet'
                : 'No templates match your filter'
            }
            description={
              previewMode === 'empty'
                ? 'Assessment records will appear here after backend services and the Python security engine are connected.'
                : 'Try clearing the search query to inspect all demonstration templates.'
            }
          />
        }
      />
    </SectionPanel>
  );
}
