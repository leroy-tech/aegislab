import { Check, Copy } from 'lucide-react';
import { useState } from 'react';
import { SERVICE_BOUNDARY_DESCRIPTORS } from '../../services/contracts';
import { Button } from '../ui/Button';
import { Drawer } from '../ui/Drawer';
import { IntegrationStatusText } from '../ui/StatusLabel';

export interface ContractInspectorDrawerProps {
  open: boolean;
  contractName: string | null;
  onClose: () => void;
}

export function ContractInspectorDrawer({
  open,
  contractName,
  onClose,
}: ContractInspectorDrawerProps) {
  const [copied, setCopied] = useState(false);

  const descriptor =
    (contractName && SERVICE_BOUNDARY_DESCRIPTORS[contractName]) ||
    SERVICE_BOUNDARY_DESCRIPTORS.PythonSecurityEngineContract;

  const contractNames = Object.keys(SERVICE_BOUNDARY_DESCRIPTORS);
  const [selectedName, setSelectedName] = useState<string | null>(null);

  const activeDescriptor =
    (selectedName && SERVICE_BOUNDARY_DESCRIPTORS[selectedName]) || descriptor;

  const handleClose = () => {
    setSelectedName(null);
    setCopied(false);
    onClose();
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeDescriptor.interfaceSnippet);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API may be blocked in restricted frames.
    }
  };

  return (
    <Drawer
      open={open}
      onClose={handleClose}
      title="Service Boundary Contracts"
      subtitle="Frontend-to-backend TypeScript interfaces reserved for future API and Python security-engine services."
    >
      <div className="space-y-6">
        <div className="space-y-2">
          <div className="text-xs font-medium text-[var(--ink-muted)]">Select interface</div>
          <div className="flex flex-wrap gap-1.5">
            {contractNames.map((name) => {
              const isSelected = name === activeDescriptor.contractName;
              return (
                <button
                  key={name}
                  type="button"
                  onClick={() => {
                    setSelectedName(name);
                    setCopied(false);
                  }}
                  className={`px-2.5 py-1.5 text-xs font-mono rounded-md border transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-[var(--accent-subtle)] text-[var(--accent)] border-[var(--accent)]/40 font-medium'
                      : 'bg-[var(--surface-subtle)] text-[var(--ink-secondary)] border-[var(--border)] hover:text-[var(--ink)]'
                  }`}
                >
                  {name.replace('Contract', '')}
                </button>
              );
            })}
          </div>
        </div>

        <div className="border-t border-[var(--border-subtle)] pt-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="font-mono text-sm font-medium text-[var(--ink)]">
                {activeDescriptor.contractName}
              </h3>
              <p className="mt-0.5 text-xs text-[var(--ink-muted)]">
                {activeDescriptor.layer} · src/services/contracts/index.ts
              </p>
            </div>
            <IntegrationStatusText
              status={activeDescriptor.availability}
              label={
                activeDescriptor.availability === 'contract_defined'
                  ? 'Interface Ready'
                  : activeDescriptor.availability === 'planned'
                    ? 'Planned'
                    : 'Not Connected'
              }
            />
          </div>

          <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">
            {activeDescriptor.description}
          </p>

          <div className="border border-[var(--border)] rounded-md overflow-hidden">
            <div className="px-3 py-2 bg-[var(--surface-subtle)] border-b border-[var(--border-subtle)] flex items-center justify-between">
              <span className="text-xs text-[var(--ink-muted)] font-mono">
                TypeScript Interface
              </span>
              <Button variant="ghost" size="sm" onClick={handleCopy} className="!py-1 !px-2">
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </Button>
            </div>
            <pre className="p-4 text-xs font-mono text-[var(--ink)] bg-[var(--surface-hover)] overflow-x-auto leading-relaxed">
              <code>{activeDescriptor.interfaceSnippet}</code>
            </pre>
          </div>

          <div className="space-y-2">
            <h4 className="text-xs font-semibold text-[var(--ink)]">
              Security &amp; Separation Constraints
            </h4>
            <ul className="space-y-1.5 text-xs text-[var(--ink-secondary)] list-disc list-inside leading-relaxed">
              {activeDescriptor.securityNotes.map((note) => (
                <li key={note}>{note}</li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    </Drawer>
  );
}
