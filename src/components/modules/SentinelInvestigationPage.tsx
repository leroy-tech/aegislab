import { useEffect, useState } from 'react';
import { apiClient } from '../../services/api/client';
import type { SentinelCaseRecord } from '../../types/domain';
import { formatShortTime } from '../../utils/formatters';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';
import { SeverityText } from '../ui/StatusLabel';

export function SentinelInvestigationPage() {
  const [cases, setCases] = useState<SentinelCaseRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    apiClient
      .getSentinelCases()
      .then((res) => {
        if (!active) return;
        setCases(res.cases);
        if (res.cases.length > 0) {
          setSelectedId(res.cases[0].id);
        }
      })
      .catch(() => {
        // Offline fallback.
      });
    return () => {
      active = false;
    };
  }, []);

  const selectedCase = cases.find((item) => item.id === selectedId) ?? cases[0] ?? null;

  return (
    <div className="space-y-6">
      <div className="max-w-3xl">
        <p className="text-xs font-medium text-[var(--ink-muted)]">
          Investigation &amp; Research · Purpose-Built Triage Workspace
        </p>
        <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
          Sentinel Investigation Centre
        </h1>
        <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
          Focused split-pane triage queue for anomalous AI interactions, tool-escalation reviews,
          and cross-engine correlation timelines. Currently seeded with clearly marked demonstration
          records in SQLite.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-5">
          <SectionPanel
            title="Investigation Queue"
            subtitle={`${cases.length} record(s) from SQLite sentinel_cases`}
            bodyClassName="p-0"
          >
            {cases.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  title="No investigation cases"
                  description="Start the backend API server or connect Sentinel telemetry ingestion to review cases."
                />
              </div>
            ) : (
              <ul className="divide-y divide-[var(--border-subtle)]" aria-label="Sentinel case queue">
                {cases.map((item) => {
                  const active = selectedCase?.id === item.id;
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => setSelectedId(item.id)}
                        className={`w-full px-5 py-4 text-left transition-colors cursor-pointer ${
                          active ? 'bg-[var(--accent-subtle)]' : 'hover:bg-[var(--surface-hover)]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[11px] text-[var(--ink-muted)]">{item.id}</span>
                          <SeverityText severity={item.severity} />
                        </div>
                        <div className="mt-1 text-sm font-medium text-[var(--ink)]">{item.title}</div>
                        <div className="mt-1 text-xs text-[var(--ink-muted)]">
                          {item.sourceEngine} · {item.status} · {item.provenance === 'demonstration' ? 'Demo sample' : 'Persisted'}
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </SectionPanel>
        </div>

        <div className="lg:col-span-7">
          {selectedCase ? (
            <SectionPanel
              title={selectedCase.title}
              subtitle={`${selectedCase.id} · Source engine: ${selectedCase.sourceEngine} · Assignee: ${selectedCase.assignee}`}
              action={<SeverityText severity={selectedCase.severity} />}
            >
              <div className="space-y-6">
                <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">
                  {selectedCase.summary}
                </p>

                <div className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
                  <h3 className="text-xs font-semibold text-[var(--ink)]">Case Timeline</h3>
                  <ol className="space-y-3">
                    {selectedCase.timeline.map((step, idx) => (
                      <li
                        key={`${step.timestamp}-${idx}`}
                        className="pl-4 border-l border-[var(--border-strong)] space-y-0.5"
                      >
                        <div className="text-xs font-medium text-[var(--ink)]">{step.event}</div>
                        <div className="text-[11px] text-[var(--ink-muted)] font-mono">
                          {step.actor} · {formatShortTime(step.timestamp)}
                        </div>
                      </li>
                    ))}
                  </ol>
                </div>
              </div>
            </SectionPanel>
          ) : (
            <SectionPanel title="Case Detail">
              <EmptyState
                title="Select a case"
                description="Choose an investigation record from the queue to inspect its timeline and attribution."
              />
            </SectionPanel>
          )}
        </div>
      </div>
    </div>
  );
}
