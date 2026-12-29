import { Info } from 'lucide-react';
import {
  DEMO_ASSESSMENT_SUMMARIES,
  EMPTY_ASSESSMENT_SUMMARIES,
} from '../../data/demoData';
import { DEMO_TREND_SERIES, HONEST_COVERAGE_MATRIX } from '../../data/intelligenceDemo';
import type {
  ActivityEntry,
  DataPreviewMode,
  EngineId,
  OperatingMode,
} from '../../types/domain';
import type { NavSectionId } from '../../types/navigation';
import { CoverageMatrix } from '../charts/CoverageMatrix';
import { SecurityTrendChart } from '../charts/SecurityTrendChart';
import { EmptyState } from '../ui/EmptyState';
import { FilterTabs } from '../ui/FilterTabs';
import { MetricStrip } from '../ui/MetricStrip';
import { SectionPanel } from '../ui/SectionPanel';
import { AssessmentSummaries } from './AssessmentSummaries';
import { IntegrationHealthPanel } from './IntegrationHealthPanel';
import { RecentActivityPanel } from './RecentActivityPanel';
import { RiskOverview } from './RiskOverview';

export interface OverviewPageProps {
  previewMode: DataPreviewMode;
  operatingMode: OperatingMode;
  onChangePreviewMode: (mode: DataPreviewMode) => void;
  onChangeOperatingMode: (mode: OperatingMode) => void;
  activityEntries: ActivityEntry[];
  onNavigate: (sectionId: NavSectionId) => void;
  onSelectEngine: (engineId: Exclude<EngineId, 'native'>) => void;
  onInspectContract: (contractName: string) => void;
}

export function OverviewPage({
  previewMode,
  operatingMode,
  onChangePreviewMode,
  onChangeOperatingMode,
  activityEntries,
  onNavigate,
  onSelectEngine,
  onInspectContract,
}: OverviewPageProps) {
  const metrics =
    previewMode === 'demo' ? DEMO_ASSESSMENT_SUMMARIES : EMPTY_ASSESSMENT_SUMMARIES;

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
        <div className="min-w-0">
          <p className="text-xs font-medium text-[var(--ink-muted)]">
            AI Security Assessment and Research Platform ·{' '}
            {operatingMode === 'unified' ? 'Unified Mode' : 'Individual Mode'}
          </p>
          <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
            Platform Overview
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <FilterTabs<OperatingMode>
            ariaLabel="Operating mode"
            value={operatingMode}
            onChange={onChangeOperatingMode}
            options={[
              { value: 'unified', label: 'Unified Mode' },
              { value: 'individual', label: 'Individual Mode' },
            ]}
          />
          <FilterTabs<DataPreviewMode>
            ariaLabel="Dashboard data display mode"
            value={previewMode}
            onChange={onChangePreviewMode}
            options={[
              { value: 'demo', label: 'Demo Preview' },
              { value: 'empty', label: 'Empty State' },
            ]}
          />
        </div>
      </div>

      <div
        role="note"
        className="flex items-start gap-3 px-4 py-2.5 rounded-lg bg-[var(--surface-well)] border border-[var(--border)] text-xs text-[var(--ink-secondary)] leading-relaxed"
      >
        <Info className="w-4 h-4 text-[var(--accent)] shrink-0 mt-0.5" aria-hidden="true" />
        <div>
          <span className="font-semibold text-[var(--ink)]">Phase 1 Security &amp; Data Notice: </span>
          {previewMode === 'demo'
            ? 'Charts and rows marked as demonstration samples are illustrative placeholders. External engines (Promptfoo, garak, PyRIT, DeepEval, Giskard) are not installed in this container and external target execution stays blocked until user auth is configured.'
            : 'Showing the unpopulated initial state. 0 of 5 external integrations are connected and no real assessment scans have executed.'}
        </div>
      </div>

      <MetricStrip metrics={metrics} onNavigate={onNavigate} />

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-7 space-y-6 min-w-0">
          <SectionPanel
            title="Security Posture Trend"
            subtitle={
              previewMode === 'demo'
                ? 'Illustrative 6-week demonstration series (observations, mitigations, critical/high).'
                : 'No historical assessment runs recorded yet.'
            }
          >
            {previewMode === 'demo' ? (
              <SecurityTrendChart data={DEMO_TREND_SERIES} />
            ) : (
              <EmptyState
                title="No trend history available"
                description="Time-series trends will populate as verified assessment jobs complete."
              />
            )}
          </SectionPanel>

          <AssessmentSummaries previewMode={previewMode} onNavigate={onNavigate} />
          <RecentActivityPanel
            previewMode={previewMode}
            entries={activityEntries}
            onNavigate={onNavigate}
          />
        </div>

        <div className="xl:col-span-5 space-y-6 min-w-0">
          <RiskOverview previewMode={previewMode} onNavigate={onNavigate} />
          <IntegrationHealthPanel
            onNavigate={onNavigate}
            onInspectContract={onInspectContract}
          />
        </div>
      </div>

      <SectionPanel
        title="Cross-Engine Coverage Summary"
        subtitle="Honest capability and worker availability status across Native Core and all 5 V1 integrations. Click any external engine header to open its Individual Mode workspace."
        bodyClassName="p-0"
      >
        <CoverageMatrix
          cells={HONEST_COVERAGE_MATRIX}
          onSelectEngine={(engineId) => {
            if (engineId !== 'native') {
              onSelectEngine(engineId);
            }
          }}
        />
      </SectionPanel>
    </div>
  );
}
