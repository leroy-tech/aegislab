import { ArrowRight } from 'lucide-react';
import { INTEGRATION_SLOTS } from '../../data/demoData';
import type { NavSectionId } from '../../types/navigation';
import { Button } from '../ui/Button';
import { SectionPanel } from '../ui/SectionPanel';
import { IntegrationStatusText } from '../ui/StatusLabel';

export interface IntegrationHealthPanelProps {
  onNavigate: (sectionId: NavSectionId) => void;
  onInspectContract: (contractName: string) => void;
}

export function IntegrationHealthPanel({
  onNavigate,
  onInspectContract,
}: IntegrationHealthPanelProps) {
  return (
    <SectionPanel
      title="Integration Health"
      subtitle="Actual connection state of future backend API and Python security-engine boundaries."
      bodyClassName="p-0"
      action={
        <Button variant="ghost" size="sm" onClick={() => onNavigate('integration-management')}>
          <span>Manage</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </Button>
      }
    >
      <ul className="divide-y divide-[var(--border-subtle)]" aria-label="Integration boundary statuses">
        {INTEGRATION_SLOTS.map((slot) => (
          <li key={slot.id}>
            <button
              type="button"
              onClick={() => onInspectContract(slot.contractName)}
              className="w-full px-5 py-3.5 flex items-start justify-between gap-4 text-left hover:bg-[var(--surface-hover)] transition-colors cursor-pointer"
            >
              <div className="min-w-0">
                <div className="text-sm font-medium text-[var(--ink)]">{slot.name}</div>
                <div className="text-xs text-[var(--ink-muted)] mt-0.5 leading-relaxed">
                  {slot.layer} · {slot.protocol}
                </div>
              </div>
              <div className="shrink-0 pt-0.5">
                <IntegrationStatusText status={slot.status} label={slot.statusLabel} />
              </div>
            </button>
          </li>
        ))}
      </ul>
      <div className="px-5 py-3 border-t border-[var(--border-subtle)] bg-[var(--surface-hover)] text-xs text-[var(--ink-muted)]">
        0 of {INTEGRATION_SLOTS.length} external services connected. No API keys are stored in the client bundle.
      </div>
    </SectionPanel>
  );
}
