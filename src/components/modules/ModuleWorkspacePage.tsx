import { Code2, Info, Layers, Server } from 'lucide-react';
import type { DataPreviewMode, ModuleBlueprint } from '../../types/domain';
import { AttackSurfaceDiagram } from '../charts/AttackSurfaceDiagram';
import { Button } from '../ui/Button';
import { DataTable, type DataTableColumn } from '../ui/DataTable';
import { EmptyState } from '../ui/EmptyState';
import { FilterTabs } from '../ui/FilterTabs';
import { SectionPanel } from '../ui/SectionPanel';

export interface ModuleWorkspacePageProps {
  blueprint: ModuleBlueprint;
  previewMode: DataPreviewMode;
  onChangePreviewMode: (mode: DataPreviewMode) => void;
  onInspectContract: (contractName: string) => void;
}

export function ModuleWorkspacePage({
  blueprint,
  previewMode,
  onChangePreviewMode,
  onInspectContract,
}: ModuleWorkspacePageProps) {
  const columns: DataTableColumn<Record<string, string>>[] = blueprint.placeholderColumns.map(
    (columnName, index) => ({
      key: columnName,
      header: columnName,
      render: (row) => (
        <span
          className={
            index === 0
              ? 'font-mono text-xs text-[var(--ink-muted)] whitespace-nowrap'
              : index === 1
                ? 'text-sm font-medium text-[var(--ink)]'
                : 'text-xs text-[var(--ink-secondary)] whitespace-nowrap'
          }
        >
          {row[columnName] ?? '—'}
        </span>
      ),
    }),
  );

  const tableRows = previewMode === 'demo' ? blueprint.demoRows : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4">
        <div className="min-w-0 max-w-3xl">
          <p className="text-xs font-medium text-[var(--ink-muted)]">{blueprint.kicker}</p>
          <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
            {blueprint.title}
          </h1>
          <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
            {blueprint.purpose}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => onInspectContract(blueprint.serviceContractName)}
          >
            <Code2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Inspect Contract</span>
          </Button>
        </div>
      </div>

      <div
        role="note"
        className="flex items-start gap-3 px-4 py-3 rounded-lg bg-[var(--surface-well)] border border-[var(--border)] text-xs text-[var(--ink-secondary)] leading-relaxed"
      >
        <Info className="w-4 h-4 text-[var(--accent)] shrink-0 mt-0.5" aria-hidden="true" />
        <div>
          <span className="font-semibold text-[var(--ink)]">Placeholder Module: </span>
          This workspace defines the UI layout and future integration boundary for{' '}
          {blueprint.title}. External engine workers are not installed in this container.
        </div>
      </div>

      {blueprint.id === 'rag-security' ? (
        <SectionPanel
          title="RAG Trust Boundary & Attack Surface"
          subtitle="Visual reference highlighting ingestion poisoning gates, tenant ACL filters, and synthesis grounding checks."
        >
          <AttackSurfaceDiagram variant="rag" />
        </SectionPanel>
      ) : null}

      {blueprint.id === 'agent-mcp-security' ? (
        <SectionPanel
          title="Agent & MCP Tool-Call Permission Surface"
          subtitle="Visual reference illustrating approval gates and least-privilege separation between read-only and mutating MCP tools."
        >
          <AttackSurfaceDiagram variant="mcp" />
        </SectionPanel>
      ) : null}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <SectionPanel
          title="Backend Service Dependency"
          subtitle="Separated orchestration and persistence layer"
        >
          <div className="flex items-start gap-3">
            <Server className="w-4 h-4 text-[var(--ink-muted)] shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-2 min-w-0">
              <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">
                {blueprint.backendDependency}
              </p>
              <div className="text-xs text-[var(--ink-muted)]">
                Contract:{' '}
                <button
                  type="button"
                  onClick={() => onInspectContract(blueprint.serviceContractName)}
                  className="font-mono text-[var(--accent)] hover:underline cursor-pointer"
                >
                  {blueprint.serviceContractName}
                </button>
              </div>
            </div>
          </div>
        </SectionPanel>

        <SectionPanel
          title="Python Security-Engine Dependency"
          subtitle="Isolated worker boundary for future analysis"
        >
          <div className="flex items-start gap-3">
            <Layers className="w-4 h-4 text-[var(--ink-muted)] shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-2 min-w-0">
              <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">
                {blueprint.pythonEngineDependency}
              </p>
              <div className="text-xs text-[var(--ink-muted)]">
                Current state: Not connected · Zero client-side simulation
              </div>
            </div>
          </div>
        </SectionPanel>
      </div>

      <SectionPanel
        title="Module Workspace Preview"
        subtitle={
          previewMode === 'demo'
            ? 'Showing clearly labeled illustrative template rows for layout inspection.'
            : 'Showing the unpopulated empty initial state.'
        }
        bodyClassName="p-0"
        action={
          <FilterTabs
            ariaLabel="Module preview display mode"
            value={previewMode}
            onChange={onChangePreviewMode}
            options={[
              { value: 'demo', label: 'Demo Sample' },
              { value: 'empty', label: 'Empty State' },
            ]}
          />
        }
      >
        <DataTable
          ariaLabel={`${blueprint.title} placeholder records`}
          columns={columns}
          rows={tableRows}
          rowKey={(row) => Object.values(row)[0] ?? JSON.stringify(row)}
          emptyState={
            <EmptyState
              title={blueprint.emptyStateTitle}
              description={blueprint.emptyStateDescription}
              action={
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => onInspectContract(blueprint.serviceContractName)}
                >
                  Review Service Interface
                </Button>
              }
            />
          }
        />
      </SectionPanel>

      <SectionPanel
        title="Planned Capabilities"
        subtitle="Implementation scope reserved for subsequent milestones."
        bodyClassName="p-0"
      >
        <ul className="divide-y divide-[var(--border-subtle)]">
          {blueprint.plannedCapabilities.map((capability, index) => (
            <li
              key={capability.name}
              className="px-5 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2"
            >
              <div className="min-w-0">
                <div className="text-sm font-medium text-[var(--ink)]">
                  0{index + 1}. {capability.name}
                </div>
                <p className="mt-0.5 text-xs text-[var(--ink-muted)] leading-relaxed">
                  {capability.description}
                </p>
              </div>
              <span className="text-xs text-[var(--ink-muted)] whitespace-nowrap shrink-0">
                {capability.stage}
              </span>
            </li>
          ))}
        </ul>
      </SectionPanel>
    </div>
  );
}
