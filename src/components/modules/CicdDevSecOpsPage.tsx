import { useEffect, useState } from 'react';
import { Download } from 'lucide-react';
import { apiClient } from '../../services/api/client';
import type { CicdPolicyRecord } from '../../types/domain';
import { triggerFileDownload } from '../../utils/formatters';
import { Button } from '../ui/Button';
import { DataTable, type DataTableColumn } from '../ui/DataTable';
import { EmptyState } from '../ui/EmptyState';
import { SectionPanel } from '../ui/SectionPanel';
import { SeverityText } from '../ui/StatusLabel';

export function CicdDevSecOpsPage() {
  const [policies, setPolicies] = useState<CicdPolicyRecord[]>([]);

  useEffect(() => {
    let active = true;
    apiClient
      .getCicdPolicies()
      .then((res) => {
        if (active) setPolicies(res.policies);
      })
      .catch(() => {
        // Offline fallback leaves table cleanly empty.
      });
    return () => {
      active = false;
    };
  }, []);

  const handleExportSarifTemplate = () => {
    const sarif = {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'AegisLab Unified',
              informationUri: 'https://aegislab.local',
              rules: [],
            },
          },
          results: [],
          properties: {
            note: 'Template SARIF 2.1.0 export — no live scan results attached.',
          },
        },
      ],
    };
    triggerFileDownload(
      'aegislab-template.sarif.json',
      JSON.stringify(sarif, null, 2),
      'application/json',
    );
  };

  const columns: DataTableColumn<CicdPolicyRecord>[] = [
    {
      key: 'policy',
      header: 'Policy Gate',
      render: (row) => (
        <div>
          <div className="text-sm font-medium text-[var(--ink)]">{row.name}</div>
          <div className="text-xs text-[var(--ink-muted)] mt-0.5">{row.notes}</div>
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
          {row.enabled ? 'Enabled' : 'Disabled (Awaiting workers)'}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4">
        <div className="max-w-3xl">
          <p className="text-xs font-medium text-[var(--ink-muted)]">
            Remediation &amp; Assurance · Pipeline Contracts
          </p>
          <h1 className="mt-1 text-2xl sm:text-[28px] font-semibold tracking-tight text-[var(--ink)] leading-tight">
            CI/CD &amp; DevSecOps
          </h1>
          <p className="mt-2 text-sm text-[var(--ink-secondary)] leading-relaxed">
            Configure pull-request release gates, scheduled regression sweeps, and SARIF 2.1.0
            exports across Promptfoo, garak, PyRIT, DeepEval, and Giskard. Gates remain disabled
            until external workers and authentication are configured.
          </p>
        </div>

        <Button variant="secondary" size="sm" onClick={handleExportSarifTemplate}>
          <Download className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Export SARIF Template</span>
        </Button>
      </div>

      <SectionPanel
        title="Release Gate Policies"
        subtitle="Loaded from SQLite cicd_policies table. Disabled by default to avoid blocking builds on unconfigured workers."
        bodyClassName="p-0"
      >
        <DataTable
          ariaLabel="CI/CD release gate policies"
          columns={columns}
          rows={policies}
          rowKey={(row) => row.id}
          emptyState={
            <EmptyState
              title="No CI/CD policies loaded"
              description="Ensure the Express backend is running to inspect SQLite-backed policy templates."
            />
          }
        />
      </SectionPanel>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <SectionPanel
          title="Planned Webhook Contract"
          subtitle="Idempotent event intake schema (cicd_webhook_events)"
        >
          <pre className="p-4 text-xs font-mono text-[var(--ink-secondary)] bg-[var(--surface-well)] border border-[var(--border-subtle)] rounded-md overflow-x-auto leading-relaxed">
            <code>{`POST /api/cicd/webhooks
Headers: X-Aegis-Signature, X-Idempotency-Key
Body: {
  "policyId": "POL-PR-CORE",
  "commitSha": "<git-sha>",
  "targetId": "<authorised-target-id>",
  "requestedEngines": ["promptfoo", "deepeval"]
}`}</code>
          </pre>
        </SectionPanel>

        <SectionPanel
          title="Gate Decision Semantics"
          subtitle="No false green checks when engines are unavailable"
        >
          <ul className="space-y-2 text-xs text-[var(--ink-secondary)] leading-relaxed list-disc list-inside">
            <li><strong>Pass</strong>: Every required engine ran cleanly with zero findings at or above the threshold.</li>
            <li><strong>Block</strong>: One or more verified findings meet or exceed the configured severity threshold.</li>
            <li><strong>Inconclusive</strong>: Any required engine failed, was unavailable, or did not cover the requested category.</li>
          </ul>
        </SectionPanel>
      </div>
    </div>
  );
}
