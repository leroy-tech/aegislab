import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Download, Play, Plus, RefreshCw, ShieldAlert } from 'lucide-react';
import { ENGINE_IDS } from '../../data/engines';
import { apiClient, ApiError } from '../../services/api/client';
import type {
  CicdExportFormat,
  CicdGateEvaluationResult,
  CicdPolicyRecord,
  CicdTriggerType,
  CicdWebhookEventRecord,
  EngineId,
  RiskSeverity,
} from '../../types/domain';
import { formatShortTime, triggerFileDownload } from '../../utils/formatters';
import {
  CICD_DECISION_LABELS,
  CICD_EXPORT_FORMATS,
  CICD_SUPPORTED_EVENT_TYPES,
  CICD_TRIGGER_TYPES,
} from '../../utils/operationsLifecycle';
import { SEVERITY_ORDER } from '../../utils/triageLifecycle';
import { Button } from '../ui/Button';
import { DataTable, type DataTableColumn } from '../ui/DataTable';
import { Drawer } from '../ui/Drawer';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';
import { SeverityText } from '../ui/StatusLabel';

export function CicdDevSecOpsPage() {
  const [policies, setPolicies] = useState<CicdPolicyRecord[]>([]);
  const [events, setEvents] = useState<CicdWebhookEventRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Create policy form
  const [showCreate, setShowCreate] = useState(false);
  const [newName, setNewName] = useState('');
  const [newTrigger, setNewTrigger] = useState<CicdTriggerType>('pull_request');
  const [newThreshold, setNewThreshold] = useState<RiskSeverity>('high');
  const [newFormat, setNewFormat] = useState<CicdExportFormat>('sarif');
  const [newEngines, setNewEngines] = useState<EngineId[]>(['promptfoo', 'deepeval']);
  const [newNotes, setNewNotes] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  // Policy detail drawer
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedPolicy, setSelectedPolicy] = useState<CicdPolicyRecord | null>(null);
  const [editName, setEditName] = useState('');
  const [editTrigger, setEditTrigger] = useState<CicdTriggerType>('pull_request');
  const [editThreshold, setEditThreshold] = useState<RiskSeverity>('high');
  const [editFormat, setEditFormat] = useState<CicdExportFormat>('sarif');
  const [editEngines, setEditEngines] = useState<EngineId[]>([]);
  const [editEnabled, setEditEnabled] = useState(false);
  const [editNotes, setEditNotes] = useState('');
  const [lastEvaluation, setLastEvaluation] = useState<CicdGateEvaluationResult | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [detailFeedback, setDetailFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(
    null,
  );

  // Local demo event simulator
  const [simPolicyId, setSimPolicyId] = useState('');
  const [simEventType, setSimEventType] =
    useState<(typeof CICD_SUPPORTED_EVENT_TYPES)[number]>('pull_request');
  const [simIdempotencyKey, setSimIdempotencyKey] = useState('');
  const [simCommitSha, setSimCommitSha] = useState('');
  const [simBranch, setSimBranch] = useState('main');
  const [simFeedback, setSimFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);
  const [simulating, setSimulating] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [polRes, evtRes] = await Promise.all([
        apiClient.getCicdPolicies(),
        apiClient.getCicdEvents(),
      ]);
      setPolicies(polRes.policies);
      setEvents(evtRes.events);
      setSimPolicyId((prev) =>
        prev && polRes.policies.some((p) => p.id === prev) ? prev : polRes.policies[0]?.id ?? '',
      );
    } catch (error) {
      setLoadError(
        error instanceof ApiError
          ? error.message
          : 'Unable to load CI/CD policies and events from backend APIs.',
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!selectedId) {
      setSelectedPolicy(null);
      return;
    }
    const found = policies.find((p) => p.id === selectedId) ?? null;
    setSelectedPolicy(found);
    setDetailFeedback(null);
    setLastEvaluation(null);
    if (found) {
      setEditName(found.name);
      setEditTrigger(found.triggerType);
      setEditThreshold(found.failSeverityThreshold);
      setEditFormat(found.exportFormat);
      setEditEngines(found.requiredEngines);
      setEditEnabled(found.enabled);
      setEditNotes(found.notes);
    }
  }, [selectedId, policies]);

  const toggleNewEngine = (id: EngineId) => {
    setNewEngines((prev) => (prev.includes(id) ? prev.filter((e) => e !== id) : [...prev, id]));
  };

  const toggleEditEngine = (id: EngineId) => {
    setEditEngines((prev) => (prev.includes(id) ? prev.filter((e) => e !== id) : [...prev, id]));
  };

  const handleExportSarif = async () => {
    try {
      const sarif = await apiClient.getCicdSarif();
      triggerFileDownload(
        'aegislab-persisted-findings.sarif.json',
        JSON.stringify(sarif, null, 2),
        'application/json',
      );
    } catch (error) {
      setLoadError(
        error instanceof ApiError ? error.message : 'Unable to export SARIF from /api/cicd/sarif.',
      );
    }
  };

  const handleCreatePolicy = async (event: FormEvent) => {
    event.preventDefault();
    setCreateError(null);
    if (newName.trim().length < 3 || newEngines.length === 0) {
      setCreateError('Provide a policy name (3+ chars) and select at least one required engine.');
      return;
    }
    setCreating(true);
    try {
      const { policy } = await apiClient.createCicdPolicy({
        name: newName.trim(),
        triggerType: newTrigger,
        failSeverityThreshold: newThreshold,
        requiredEngines: newEngines,
        exportFormat: newFormat,
        enabled: false,
        notes: newNotes.trim(),
      });
      setPolicies((prev) => [policy, ...prev]);
      setSimPolicyId((prev) => prev || policy.id);
      setNewName('');
      setNewNotes('');
      setShowCreate(false);
      setSelectedId(policy.id);
    } catch (error) {
      setCreateError(error instanceof ApiError ? error.message : 'Unable to create policy.');
    } finally {
      setCreating(false);
    }
  };

  const handleSavePolicy = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedPolicy) return;
    setBusyAction('save');
    setDetailFeedback(null);
    try {
      const { policy } = await apiClient.updateCicdPolicy(selectedPolicy.id, {
        name: editName.trim(),
        triggerType: editTrigger,
        failSeverityThreshold: editThreshold,
        exportFormat: editFormat,
        requiredEngines: editEngines.length > 0 ? editEngines : ['native'],
        enabled: editEnabled,
        notes: editNotes.trim(),
      });
      setSelectedPolicy(policy);
      setPolicies((prev) => prev.map((p) => (p.id === policy.id ? policy : p)));
      setDetailFeedback({ kind: 'ok', text: 'Policy updated in SQLite cicd_policies.' });
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to update policy.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleEvaluatePolicy = async () => {
    if (!selectedPolicy) return;
    setBusyAction('eval');
    setDetailFeedback(null);
    try {
      const { evaluation, event } = await apiClient.evaluateCicdPolicy(selectedPolicy.id);
      setLastEvaluation(evaluation);
      setEvents((prev) => [event, ...prev]);
      setDetailFeedback({
        kind: 'ok',
        text: `Local evaluation completed: ${CICD_DECISION_LABELS[evaluation.decision]}. Recorded event ${event.id}.`,
      });
    } catch (error) {
      setDetailFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to evaluate policy.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleSimulateLocalEvent = async (event: FormEvent) => {
    event.preventDefault();
    setSimFeedback(null);
    if (!simPolicyId || simIdempotencyKey.trim().length < 4) {
      setSimFeedback({
        kind: 'error',
        text: 'Select a policy and provide an idempotency key (4+ chars).',
      });
      return;
    }
    setSimulating(true);
    try {
      const { event: created, evaluation } = await apiClient.recordLocalCicdEvent({
        policyId: simPolicyId,
        eventType: simEventType,
        idempotencyKey: simIdempotencyKey.trim(),
        commitSha: simCommitSha.trim() || undefined,
        branch: simBranch.trim() || undefined,
        summary: 'Local demonstration evaluation (external webhook auth unconfigured).',
      });
      setEvents((prev) => [created, ...prev]);
      setSimFeedback({
        kind: 'ok',
        text: `Recorded ${created.id} with decision "${CICD_DECISION_LABELS[evaluation.decision]}". ${evaluation.reason}`,
      });
      setSimIdempotencyKey('');
    } catch (error) {
      setSimFeedback({
        kind: 'error',
        text: error instanceof ApiError ? error.message : 'Unable to record local event.',
      });
    } finally {
      setSimulating(false);
    }
  };

  const policyColumns: DataTableColumn<CicdPolicyRecord>[] = [
    {
      key: 'policy',
      header: 'Policy Gate',
      render: (row) => (
        <div>
          <div className="text-sm font-medium text-[var(--ink)]">{row.name}</div>
          <div className="text-xs text-[var(--ink-muted)] mt-0.5 line-clamp-1">{row.notes || row.id}</div>
        </div>
      ),
    },
    {
      key: 'trigger',
      header: 'Trigger',
      render: (row) => (
        <span className="font-mono text-xs text-[var(--ink-secondary)] whitespace-nowrap">
          {row.triggerType}
        </span>
      ),
    },
    {
      key: 'threshold',
      header: 'Fail At',
      render: (row) => <SeverityText severity={row.failSeverityThreshold} />,
    },
    {
      key: 'engines',
      header: 'Required Engines',
      render: (row) => (
        <span className="font-mono text-xs text-[var(--ink-muted)]">
          {row.requiredEngines.join(', ')}
        </span>
      ),
    },
    {
      key: 'state',
      header: 'State',
      align: 'right',
      render: (row) => (
        <span className="text-xs text-[var(--ink-muted)] whitespace-nowrap">
          {row.enabled ? 'Enabled (Local eval)' : 'Disabled'}
        </span>
      ),
    },
  ];

  const eventColumns: DataTableColumn<CicdWebhookEventRecord>[] = [
    {
      key: 'id',
      header: 'Event',
      render: (row) => (
        <div>
          <div className="font-mono text-xs text-[var(--ink)]">{row.id}</div>
          <div className="text-[11px] text-[var(--ink-muted)]">{row.policyName ?? row.policyId ?? '—'}</div>
        </div>
      ),
    },
    {
      key: 'type',
      header: 'Type',
      render: (row) => <span className="font-mono text-xs text-[var(--ink-secondary)]">{row.eventType}</span>,
    },
    {
      key: 'key',
      header: 'Idempotency Key',
      render: (row) => (
        <span className="font-mono text-[11px] text-[var(--ink-muted)] break-all">{row.idempotencyKey}</span>
      ),
    },
    {
      key: 'decision',
      header: 'Decision',
      render: (row) => (
        <span className="text-xs font-medium text-[var(--ink)]">
          {CICD_DECISION_LABELS[row.decision]}
        </span>
      ),
    },
    {
      key: 'time',
      header: 'Recorded',
      align: 'right',
      render: (row) => (
        <span className="font-mono text-[11px] text-[var(--ink-muted)] whitespace-nowrap">
          {formatShortTime(row.createdAt)}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4">
        <div className="max-w-3xl">
          <p className="text-xs font-medium text-[var(--ink-muted)]">
            Remediation &amp; Assurance · Pipeline Contracts &amp; Local Gate Evaluation
          </p>
          <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
            CI/CD &amp; DevSecOps
          </h1>
          <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
            Manage release-gate policies, test idempotent local event evaluation, and export SARIF
            2.1.0 generated from persisted SQLite findings. External unauthenticated webhooks stay
            blocked until identity and signature verification are configured.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <Button variant="secondary" size="sm" onClick={() => void loadData()}>
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </Button>
          <Button variant="secondary" size="sm" onClick={() => void handleExportSarif()}>
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Export SARIF 2.1.0</span>
          </Button>
          <Button variant="primary" size="sm" onClick={() => setShowCreate((prev) => !prev)}>
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{showCreate ? 'Cancel' : 'New Policy'}</span>
          </Button>
        </div>
      </div>

      <div className="px-4 py-3 rounded-lg border border-[var(--border)] bg-[var(--surface-well)] flex items-start gap-3 text-xs text-[var(--ink-secondary)]">
        <ShieldAlert className="w-4 h-4 text-[var(--status-high)] shrink-0 mt-0.5" aria-hidden="true" />
        <div>
          <strong className="text-[var(--ink)]">External Webhook Receiver Blocked:</strong>{' '}
          <span className="font-mono">POST /api/cicd/webhooks</span> returns{' '}
          <span className="font-mono">403 EXTERNAL_WEBHOOK_BLOCKED</span> while{' '}
          <span className="font-mono">auth.configured=false</span>. Use the explicit local
          evaluation path (<span className="font-mono">POST /api/cicd/events/local</span>) below.
          Gates never return Pass when required engines have not completed a live run.
        </div>
      </div>

      {loadError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-lg border border-red-500/30 bg-red-500/10 text-xs text-[var(--status-critical)]"
        >
          <span>{loadError}</span>
          <Button variant="secondary" size="sm" onClick={() => void loadData()}>
            Retry
          </Button>
        </div>
      ) : null}

      {showCreate ? (
        <SectionPanel
          title="Create Release Gate Policy"
          subtitle="Created disabled by default in SQLite cicd_policies"
        >
          <form onSubmit={handleCreatePolicy} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="space-y-1.5 md:col-span-2">
                <label htmlFor="pol-name" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Policy Name
                </label>
                <input
                  id="pol-name"
                  type="text"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="e.g. PR High-Severity Promptfoo Gate"
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="pol-trigger" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Trigger Type
                </label>
                <select
                  id="pol-trigger"
                  value={newTrigger}
                  onChange={(e) => setNewTrigger(e.target.value as CicdTriggerType)}
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {CICD_TRIGGER_TYPES.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1.5">
                <label htmlFor="pol-threshold" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Fail Threshold
                </label>
                <select
                  id="pol-threshold"
                  value={newThreshold}
                  onChange={(e) => setNewThreshold(e.target.value as RiskSeverity)}
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {SEVERITY_ORDER.map((sev) => (
                    <option key={sev} value={sev}>
                      {sev}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-[var(--ink-secondary)]">Required Engines</div>
                <div className="flex flex-wrap gap-1.5">
                  {ENGINE_IDS.map((id) => {
                    const active = newEngines.includes(id);
                    return (
                      <button
                        key={id}
                        type="button"
                        onClick={() => toggleNewEngine(id)}
                        className={`px-2.5 py-1 text-xs rounded-md border cursor-pointer ${
                          active
                            ? 'bg-[var(--accent-subtle)] text-[var(--accent)] border-[var(--accent)]/40 font-medium'
                            : 'bg-[var(--surface-well)] text-[var(--ink-muted)] border-[var(--border)]'
                        }`}
                      >
                        {id}
                      </button>
                    );
                  })}
                </div>
              </div>
              <div className="space-y-1.5">
                <label htmlFor="pol-format" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Export Format
                </label>
                <select
                  id="pol-format"
                  value={newFormat}
                  onChange={(e) => setNewFormat(e.target.value as CicdExportFormat)}
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {CICD_EXPORT_FORMATS.map((fmt) => (
                    <option key={fmt} value={fmt}>
                      {fmt}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="pol-notes" className="text-xs font-medium text-[var(--ink-secondary)] block">
                Notes
              </label>
              <input
                id="pol-notes"
                type="text"
                value={newNotes}
                onChange={(e) => setNewNotes(e.target.value)}
                placeholder="Explain intended release gating scope..."
                className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
              />
            </div>

            {createError ? (
              <div role="alert" className="text-xs text-[var(--status-critical)]">
                {createError}
              </div>
            ) : null}

            <div className="flex justify-end gap-2 pt-2 border-t border-[var(--border-subtle)]">
              <Button type="button" variant="ghost" size="sm" onClick={() => setShowCreate(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" size="sm" disabled={creating}>
                {creating ? 'Creating...' : 'Save Policy'}
              </Button>
            </div>
          </form>
        </SectionPanel>
      ) : null}

      <SectionPanel
        title="Release Gate Policies"
        subtitle="SQLite cicd_policies · Click any row to edit, enable/disable, or run a local gate evaluation."
        bodyClassName="p-0"
      >
        {loading ? (
          <div className="p-6 text-xs text-[var(--ink-muted)]">Loading policies...</div>
        ) : (
          <DataTable
            ariaLabel="CI/CD release gate policies"
            columns={policyColumns}
            rows={policies}
            rowKey={(row) => row.id}
            onRowClick={(row) => setSelectedId(row.id)}
            emptyState={
              <EmptyState
                title="No CI/CD policies configured"
                description="Create your first release gate policy above."
              />
            }
          />
        )}
      </SectionPanel>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-5">
          <SectionPanel
            title="Local Event Evaluation (Demo Only)"
            subtitle="Explicit local intake via POST /api/cicd/events/local — enforces SHA-256 hashing & unique idempotency keys."
          >
            <form onSubmit={handleSimulateLocalEvent} className="space-y-3">
              <div className="space-y-1">
                <label htmlFor="sim-policy" className="text-xs font-medium text-[var(--ink-secondary)] block">
                  Policy
                </label>
                <select
                  id="sim-policy"
                  value={simPolicyId}
                  onChange={(e) => setSimPolicyId(e.target.value)}
                  className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {policies.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.id})
                    </option>
                  ))}
                </select>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label htmlFor="sim-type" className="text-xs font-medium text-[var(--ink-secondary)] block">
                    Event Type
                  </label>
                  <select
                    id="sim-type"
                    value={simEventType}
                    onChange={(e) =>
                      setSimEventType(e.target.value as (typeof CICD_SUPPORTED_EVENT_TYPES)[number])
                    }
                    className="w-full h-9 px-3 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  >
                    {CICD_SUPPORTED_EVENT_TYPES.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1">
                  <label htmlFor="sim-branch" className="text-xs font-medium text-[var(--ink-secondary)] block">
                    Branch (optional)
                  </label>
                  <input
                    id="sim-branch"
                    type="text"
                    value={simBranch}
                    onChange={(e) => setSimBranch(e.target.value)}
                    className="w-full h-9 px-3 text-xs font-mono rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label htmlFor="sim-key" className="text-xs font-medium text-[var(--ink-secondary)] block">
                    Idempotency Key
                  </label>
                  <input
                    id="sim-key"
                    type="text"
                    value={simIdempotencyKey}
                    onChange={(e) => setSimIdempotencyKey(e.target.value)}
                    placeholder="local-pr-101"
                    className="w-full h-9 px-3 text-xs font-mono rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="sim-sha" className="text-xs font-medium text-[var(--ink-secondary)] block">
                    Commit SHA (optional)
                  </label>
                  <input
                    id="sim-sha"
                    type="text"
                    value={simCommitSha}
                    onChange={(e) => setSimCommitSha(e.target.value)}
                    placeholder="abc1234"
                    className="w-full h-9 px-3 text-xs font-mono rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  />
                </div>
              </div>
              {simFeedback ? (
                <div
                  role="status"
                  className={`px-3 py-2 rounded-md border text-xs ${
                    simFeedback.kind === 'error'
                      ? 'bg-red-500/10 border-red-500/30 text-[var(--status-critical)]'
                      : 'bg-[var(--surface-well)] border-[var(--border)] text-[var(--ink-secondary)]'
                  }`}
                >
                  {simFeedback.text}
                </div>
              ) : null}
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={simulating || !simPolicyId}
                className="w-full"
              >
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{simulating ? 'Evaluating...' : 'Record & Evaluate Local Event'}</span>
              </Button>
            </form>
          </SectionPanel>
        </div>

        <div className="xl:col-span-7">
          <SectionPanel
            title="Recorded Event & Evaluation History"
            subtitle="SQLite cicd_webhook_events (local evaluations only until external webhook auth is configured)"
            bodyClassName="p-0"
          >
            <DataTable
              ariaLabel="CI/CD webhook and local evaluation events"
              columns={eventColumns}
              rows={events}
              rowKey={(row) => row.id}
              emptyState={
                <EmptyState
                  title="No events recorded yet"
                  description="Evaluate any policy or submit a local demo event to record an auditable decision."
                />
              }
            />
          </SectionPanel>
        </div>
      </div>

      <Drawer
        open={Boolean(selectedId)}
        onClose={() => setSelectedId(null)}
        title={selectedPolicy?.name ?? 'Policy Details'}
        subtitle={
          selectedPolicy
            ? `${selectedPolicy.id} · ${selectedPolicy.triggerType} · ${
                selectedPolicy.enabled ? 'Enabled' : 'Disabled'
              }`
            : ''
        }
      >
        {!selectedPolicy ? null : (
          <div className="space-y-6">
            {detailFeedback ? (
              <div
                role="status"
                className={`px-3.5 py-2.5 rounded-md border text-xs ${
                  detailFeedback.kind === 'error'
                    ? 'bg-red-500/10 border-red-500/30 text-[var(--status-critical)]'
                    : 'bg-[var(--surface-well)] border-[var(--border)] text-[var(--ink-secondary)]'
                }`}
              >
                {detailFeedback.text}
              </div>
            ) : null}

            <div className="space-y-2">
              <div className="text-xs font-semibold text-[var(--ink)]">Run Local Gate Evaluation</div>
              <p className="text-xs text-[var(--ink-muted)]">
                Evaluates persisted SQLite findings and completed live jobs only. Never reports Pass
                when required engines are unavailable.
              </p>
              <Button
                variant="primary"
                size="sm"
                disabled={busyAction !== null}
                onClick={() => void handleEvaluatePolicy()}
              >
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{busyAction === 'eval' ? 'Evaluating...' : 'Evaluate Gate Locally'}</span>
              </Button>
              {lastEvaluation ? (
                <div className="p-3 rounded-md border border-[var(--border)] bg-[var(--surface-well)] text-xs space-y-1">
                  <div className="font-semibold text-[var(--ink)]">
                    Decision: {CICD_DECISION_LABELS[lastEvaluation.decision]}
                  </div>
                  <div className="text-[var(--ink-secondary)]">{lastEvaluation.reason}</div>
                  <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                    mode={lastEvaluation.executionMode} · unavailable=
                    {lastEvaluation.unavailableEngines.join(',') || 'none'}
                  </div>
                </div>
              ) : null}
            </div>

            <form onSubmit={handleSavePolicy} className="space-y-3 pt-4 border-t border-[var(--border-subtle)]">
              <div className="text-xs font-semibold text-[var(--ink)]">Edit Policy Configuration</div>
              <div className="space-y-1">
                <label htmlFor="pol-edit-name" className="text-xs text-[var(--ink-muted)] block">
                  Policy Name
                </label>
                <input
                  id="pol-edit-name"
                  type="text"
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label htmlFor="pol-edit-trigger" className="text-xs text-[var(--ink-muted)] block">
                    Trigger
                  </label>
                  <select
                    id="pol-edit-trigger"
                    value={editTrigger}
                    onChange={(e) => setEditTrigger(e.target.value as CicdTriggerType)}
                    className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  >
                    {CICD_TRIGGER_TYPES.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1">
                  <label htmlFor="pol-edit-threshold" className="text-xs text-[var(--ink-muted)] block">
                    Fail Threshold
                  </label>
                  <select
                    id="pol-edit-threshold"
                    value={editThreshold}
                    onChange={(e) => setEditThreshold(e.target.value as RiskSeverity)}
                    className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                  >
                    {SEVERITY_ORDER.map((sev) => (
                      <option key={sev} value={sev}>
                        {sev}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="space-y-1">
                <label htmlFor="pol-edit-format" className="text-xs text-[var(--ink-muted)] block">
                  Export Format
                </label>
                <select
                  id="pol-edit-format"
                  value={editFormat}
                  onChange={(e) => setEditFormat(e.target.value as CicdExportFormat)}
                  className="w-full h-8 px-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                >
                  {CICD_EXPORT_FORMATS.map((fmt) => (
                    <option key={fmt} value={fmt}>
                      {fmt}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1.5">
                <div className="text-xs text-[var(--ink-muted)]">Required Engines</div>
                <div className="flex flex-wrap gap-1.5">
                  {ENGINE_IDS.map((id) => {
                    const active = editEngines.includes(id);
                    return (
                      <button
                        key={id}
                        type="button"
                        onClick={() => toggleEditEngine(id)}
                        className={`px-2 py-1 text-xs rounded-md border cursor-pointer ${
                          active
                            ? 'bg-[var(--accent-subtle)] text-[var(--accent)] border-[var(--accent)]/40 font-medium'
                            : 'bg-[var(--surface-well)] text-[var(--ink-muted)] border-[var(--border)]'
                        }`}
                      >
                        {id}
                      </button>
                    );
                  })}
                </div>
              </div>
              <label className="flex items-center gap-2 text-xs text-[var(--ink-secondary)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={editEnabled}
                  onChange={(e) => setEditEnabled(e.target.checked)}
                />
                <span>Enable policy for local evaluations (does not activate external webhooks)</span>
              </label>
              <div className="space-y-1">
                <label htmlFor="pol-edit-notes" className="text-xs text-[var(--ink-muted)] block">
                  Notes
                </label>
                <textarea
                  id="pol-edit-notes"
                  rows={2}
                  value={editNotes}
                  onChange={(e) => setEditNotes(e.target.value)}
                  className="w-full p-2.5 text-xs rounded-md bg-[var(--surface-well)] border border-[var(--border)] text-[var(--ink)]"
                />
              </div>
              <div className="flex justify-end">
                <Button type="submit" variant="secondary" size="sm" disabled={busyAction !== null}>
                  {busyAction === 'save' ? 'Saving...' : 'Save Policy Changes'}
                </Button>
              </div>
            </form>
          </div>
        )}
      </Drawer>
    </div>
  );
}
