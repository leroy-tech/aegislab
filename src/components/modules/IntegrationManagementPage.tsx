import { useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowUpRight, Code2, RefreshCw, Shield } from 'lucide-react';
import { INTEGRATION_SLOTS } from '../../data/demoData';
import { ENGINE_DESCRIPTORS, EXTERNAL_V1_ENGINES } from '../../data/engines';
import { apiClient, ApiError } from '../../services/api/client';
import type { EngineDescriptor, EngineId, IntegrationSlot } from '../../types/domain';
import { Button } from '../ui/Button';
import { FilterTabs } from '../ui/FilterTabs';
import { SectionPanel } from '../ui/SectionPanel';
import { IntegrationStatusText } from '../ui/StatusLabel';

export interface IntegrationManagementPageProps {
  onInspectContract: (contractName: string) => void;
  onSelectEngine: (engineId: Exclude<EngineId, 'native'>) => void;
}

type LayerFilter = 'all' | IntegrationSlot['layer'];

export function IntegrationManagementPage({
  onInspectContract,
  onSelectEngine,
}: IntegrationManagementPageProps) {
  const [layer, setLayer] = useState<LayerFilter>('all');
  const [engines, setEngines] = useState<EngineDescriptor[]>(ENGINE_DESCRIPTORS);
  const [loading, setLoading] = useState(true);
  const [statusSource, setStatusSource] = useState<'loading' | 'live' | 'fallback'>('loading');
  const [gatewayState, setGatewayState] = useState<{ configured: boolean; reachable: boolean } | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const loadEngines = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const res = await apiClient.getEngines();
      setEngines(res.engines);
      setGatewayState({ configured: res.gatewayConfigured, reachable: res.gatewayReachable });
      setStatusSource('live');
    } catch (error) {
      setStatusSource('fallback');
      setLoadError(
        error instanceof ApiError
          ? error.message
          : 'Unable to reach /api/engines; displaying static descriptor baseline.',
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadEngines();
  }, [loadEngines]);

  const filteredSlots = useMemo(() => {
    if (layer === 'all') {
      return INTEGRATION_SLOTS;
    }
    return INTEGRATION_SLOTS.filter((slot) => slot.layer === layer);
  }, [layer]);

  const v1Engines = engines.filter((e) =>
    EXTERNAL_V1_ENGINES.includes(e.id as Exclude<EngineId, 'native'>),
  );

  return (
    <div className="space-y-6">
      <div className="max-w-3xl">
        <p className="text-xs font-medium text-[var(--ink-muted)]">
          Governance &amp; Platform · Version 1 Engines &amp; Service Boundaries
        </p>
        <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
          Integration Management
        </h1>
        <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
          Dedicated adapter registry for all five Version 1 external integrations (Promptfoo, garak,
          PyRIT, DeepEval, and Giskard) plus platform API and storage boundaries. All external
          engines honestly report unavailable status until deployed outside this container.
        </p>
      </div>

      <div
        role="note"
        className="flex items-start gap-3 px-4 py-3 rounded-lg bg-[var(--surface-well)] border border-[var(--border)] text-xs text-[var(--ink-secondary)] leading-relaxed"
      >
        <Shield className="w-4 h-4 text-[var(--accent)] shrink-0 mt-0.5" aria-hidden="true" />
        <div>
          <span className="font-semibold text-[var(--ink)]">Credential Safety Policy: </span>
          API keys, gateway tokens, and provider secrets live strictly in server-side environment
          variables (`PYTHON_GATEWAY_URL`, `PYTHON_GATEWAY_TOKEN`). Zero secrets enter the browser.
        </div>
      </div>

      {loadError ? (
        <div
          role="alert"
          className="px-4 py-2.5 rounded-lg border border-red-500/30 bg-red-500/10 text-xs text-[var(--status-critical)]"
        >
          {loadError}
        </div>
      ) : null}

      <SectionPanel
        title="Version 1 External Assessment Engines"
        subtitle={
          statusSource === 'live'
            ? `Live from /api/engines · Python gateway ${gatewayState?.reachable ? 'reachable (unverified)' : gatewayState?.configured ? 'configured (unreachable)' : 'not configured'}.`
            : statusSource === 'loading'
              ? 'Querying backend engine_registry via /api/engines...'
              : 'Showing static descriptor baseline (backend unreachable).'
        }
        bodyClassName="p-0"
        action={
          <Button
            variant="ghost"
            size="sm"
            onClick={() => void loadEngines()}
            disabled={loading}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{loading ? 'Refreshing...' : 'Refresh Status'}</span>
          </Button>
        }
      >
        <div className="divide-y divide-[var(--border-subtle)]">
          {v1Engines.map((engine) => (
            <div
              key={engine.id}
              className="px-5 py-4 flex flex-col md:flex-row md:items-center md:justify-between gap-3 hover:bg-[var(--surface-hover)] transition-colors"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-[var(--ink)]">{engine.name}</span>
                  <span className="text-xs text-[var(--ink-muted)] font-mono">{engine.runtime}</span>
                  <span className="text-xs text-[var(--status-high)]">{engine.availabilityLabel}</span>
                </div>
                <p className="mt-1 text-xs text-[var(--ink-muted)] leading-relaxed">
                  {engine.localStatusDetail}
                </p>
              </div>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => onSelectEngine(engine.id as Exclude<EngineId, 'native'>)}
              >
                <span>Open Workspace</span>
                <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Button>
            </div>
          ))}
        </div>
      </SectionPanel>

      <div className="overflow-x-auto">
        <FilterTabs
          ariaLabel="Filter integration slots by architectural layer"
          value={layer}
          onChange={setLayer}
          options={[
            { value: 'all', label: 'All Platform Layers', count: INTEGRATION_SLOTS.length },
            { value: 'Backend API', label: 'Backend API' },
            { value: 'Python Security Engine', label: 'Python Engine' },
            { value: 'Storage & Audit', label: 'Storage & Audit' },
          ]}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {filteredSlots.map((slot) => (
          <SectionPanel
            key={slot.id}
            title={slot.name}
            subtitle={`${slot.layer} · ${slot.protocol}`}
            action={<IntegrationStatusText status={slot.status} label={slot.statusLabel} />}
          >
            <div className="space-y-4">
              <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">
                {slot.description}
              </p>

              <div className="space-y-1.5 text-xs">
                <div className="text-[var(--ink-muted)] font-medium">
                  Server-side environment reference
                </div>
                <div className="font-mono text-[var(--ink)] bg-[var(--surface-well)] border border-[var(--border-subtle)] rounded-md px-3 py-2">
                  {slot.envKeyHint}
                </div>
              </div>

              <div className="pt-3 border-t border-[var(--border-subtle)] flex items-center justify-between gap-3">
                <span className="font-mono text-xs text-[var(--ink-muted)] truncate">
                  {slot.contractName}
                </span>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => onInspectContract(slot.contractName)}
                >
                  <Code2 className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>View Interface</span>
                </Button>
              </div>
            </div>
          </SectionPanel>
        ))}
      </div>
    </div>
  );
}
