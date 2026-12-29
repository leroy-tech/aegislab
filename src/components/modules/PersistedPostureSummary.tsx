import { ArrowUpRight } from 'lucide-react';
import type { PersistedIntelligenceSummary } from '../../types/domain';
import { formatShortTime } from '../../utils/formatters';
import {
  FINDING_STATUS_LABELS,
  REMEDIATION_STATUS_LABELS,
  SEVERITY_ORDER,
} from '../../utils/triageLifecycle';
import { Button } from '../ui/Button';
import { SectionPanel } from '../ui/SectionPanel';
import { SeverityText } from '../ui/StatusLabel';

export interface PersistedPostureSummaryProps {
  summary: PersistedIntelligenceSummary | null;
  loading: boolean;
  onOpenRemediation: () => void;
  onOpenFindingId: (findingId: string) => void;
}

export function PersistedPostureSummary({
  summary,
  loading,
  onOpenRemediation,
  onOpenFindingId,
}: PersistedPostureSummaryProps) {
  return (
    <SectionPanel
      title="Persisted Findings & Remediation Summary"
      subtitle="Strict SQLite counts from /api/intelligence/summary. Demonstration sample fixtures are excluded."
      action={
        <Button variant="secondary" size="sm" onClick={onOpenRemediation}>
          <span>Open Remediation Queue</span>
          <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
        </Button>
      }
    >
      {loading && !summary ? (
        <p className="text-xs text-[var(--ink-muted)]">Loading persisted posture summary...</p>
      ) : !summary ? (
        <p className="text-xs text-[var(--ink-muted)]">
          Persisted summary unavailable (backend offline).
        </p>
      ) : (
        <div className="space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 pb-4 border-b border-[var(--border-subtle)]">
            <div>
              <div className="text-xs text-[var(--ink-muted)]">Persisted Findings</div>
              <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
                {summary.totalPersistedFindings}
              </div>
            </div>
            <div>
              <div className="text-xs text-[var(--ink-muted)]">Open Remediations</div>
              <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
                {summary.openRemediations}
              </div>
            </div>
            <div>
              <div className="text-xs text-[var(--ink-muted)]">Awaiting Retest</div>
              <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
                {summary.awaitingRetest}
              </div>
            </div>
            <div>
              <div className="text-xs text-[var(--ink-muted)]">Verified Closed</div>
              <div className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
                {summary.verifiedClosed}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
            <div className="space-y-2">
              <div className="font-semibold text-[var(--ink)]">Findings by Severity</div>
              <div className="flex flex-wrap gap-x-4 gap-y-1.5 text-[var(--ink-secondary)]">
                {SEVERITY_ORDER.map((sev) => (
                  <span key={sev} className="inline-flex items-center gap-1.5">
                    <SeverityText severity={sev} />
                    <span className="font-mono text-[var(--ink)] tabular-nums">
                      {summary.bySeverity[sev]}
                    </span>
                  </span>
                ))}
              </div>
            </div>

            <div className="space-y-2">
              <div className="font-semibold text-[var(--ink)]">Findings by Triage Status</div>
              <div className="flex flex-wrap gap-x-4 gap-y-1.5 text-[var(--ink-secondary)]">
                {(
                  ['open', 'triaged', 'in_remediation', 'resolved', 'accepted'] as const
                ).map((st) => (
                  <span key={st} className="inline-flex items-center gap-1">
                    <span className="text-[var(--ink-muted)]">{FINDING_STATUS_LABELS[st]}:</span>
                    <span className="font-mono text-[var(--ink)] tabular-nums">
                      {summary.byStatus[st]}
                    </span>
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 pt-4 border-t border-[var(--border-subtle)] text-xs">
            <div className="space-y-2">
              <div className="font-semibold text-[var(--ink)]">Recently Updated Findings</div>
              {summary.recentlyUpdatedFindings.length === 0 ? (
                <p className="text-[var(--ink-muted)]">
                  No persisted findings recorded in SQLite yet.
                </p>
              ) : (
                <ul className="divide-y divide-[var(--border-subtle)]">
                  {summary.recentlyUpdatedFindings.map((item) => (
                    <li key={item.id} className="py-2 flex items-center justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => onOpenFindingId(item.id)}
                        className="text-left min-w-0 hover:text-[var(--accent)] cursor-pointer"
                      >
                        <div className="font-medium text-[var(--ink)] truncate">{item.title}</div>
                        <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                          {item.id} · {FINDING_STATUS_LABELS[item.status]} · {item.engineId}
                        </div>
                      </button>
                      <span className="font-mono text-[11px] text-[var(--ink-muted)] whitespace-nowrap">
                        {formatShortTime(item.updatedAt)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="space-y-2">
              <div className="font-semibold text-[var(--ink)]">Recently Updated Remediations</div>
              {summary.recentlyUpdatedRemediations.length === 0 ? (
                <p className="text-[var(--ink-muted)]">
                  No remediation items created in SQLite yet.
                </p>
              ) : (
                <ul className="divide-y divide-[var(--border-subtle)]">
                  {summary.recentlyUpdatedRemediations.map((rem) => (
                    <li key={rem.id} className="py-2 flex items-center justify-between gap-2">
                      <button
                        type="button"
                        onClick={onOpenRemediation}
                        className="text-left min-w-0 hover:text-[var(--accent)] cursor-pointer"
                      >
                        <div className="font-medium text-[var(--ink)] truncate">
                          {rem.findingTitle}
                        </div>
                        <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                          {rem.id} · {REMEDIATION_STATUS_LABELS[rem.status]} · {rem.owner}
                        </div>
                      </button>
                      <span className="font-mono text-[11px] text-[var(--ink-muted)] whitespace-nowrap">
                        {formatShortTime(rem.updatedAt)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      )}
    </SectionPanel>
  );
}
