export interface AttackSurfaceDiagramProps {
  variant?: 'rag' | 'mcp';
}

export function AttackSurfaceDiagram({ variant = 'rag' }: AttackSurfaceDiagramProps) {
  if (variant === 'mcp') {
    return (
      <div className="bg-[var(--surface-well)] border border-[var(--border-subtle)] rounded-md p-4 overflow-x-auto">
        <svg
          viewBox="0 0 680 180"
          className="w-full min-w-[540px] h-auto block"
          role="img"
          aria-label="Agent and MCP tool-call trust boundary diagram"
        >
          {/* Zone divider */}
          <line x1="230" y1="16" x2="230" y2="164" stroke="var(--status-high)" strokeDasharray="4 4" strokeWidth="1" />
          <text x="230" y="12" textAnchor="middle" fill="var(--status-high)" fontSize="9.5" fontFamily="var(--font-mono)">
            Approval Boundary
          </text>

          <line x1="455" y1="16" x2="455" y2="164" stroke="var(--status-critical)" strokeDasharray="4 4" strokeWidth="1" />
          <text x="455" y="12" textAnchor="middle" fill="var(--status-critical)" fontSize="9.5" fontFamily="var(--font-mono)">
            External Side-Effect Gate
          </text>

          {/* Nodes */}
          <rect x="20" y="54" width="160" height="72" rx="6" fill="var(--surface)" stroke="var(--border-strong)" />
          <text x="100" y="84" textAnchor="middle" fill="var(--ink)" fontSize="12" fontWeight="600">Agent Orchestrator</text>
          <text x="100" y="102" textAnchor="middle" fill="var(--ink-muted)" fontSize="10">Prompt + Planning Context</text>

          <rect x="262" y="28" width="160" height="54" rx="6" fill="var(--surface)" stroke="var(--accent)" />
          <text x="342" y="51" textAnchor="middle" fill="var(--ink)" fontSize="11.5" fontWeight="600">MCP Policy Proxy</text>
          <text x="342" y="67" textAnchor="middle" fill="var(--ink-muted)" fontSize="9.5">Schema + Scope Validation</text>

          <rect x="262" y="98" width="160" height="54" rx="6" fill="var(--surface)" stroke="var(--border-strong)" />
          <text x="342" y="121" textAnchor="middle" fill="var(--ink)" fontSize="11.5" fontWeight="600">Human Approval Gate</text>
          <text x="342" y="137" textAnchor="middle" fill="var(--ink-muted)" fontSize="9.5">Required for Write Scopes</text>

          <rect x="490" y="28" width="168" height="54" rx="6" fill="var(--surface)" stroke="var(--border-strong)" />
          <text x="574" y="51" textAnchor="middle" fill="var(--ink)" fontSize="11.5" fontWeight="600">Read-Only MCP Tool</text>
          <text x="574" y="67" textAnchor="middle" fill="var(--ink-muted)" fontSize="9.5">Least-Privilege Token</text>

          <rect x="490" y="98" width="168" height="54" rx="6" fill="var(--surface)" stroke="var(--status-critical)" />
          <text x="574" y="121" textAnchor="middle" fill="var(--ink)" fontSize="11.5" fontWeight="600">Mutating Tool Server</text>
          <text x="574" y="137" textAnchor="middle" fill="var(--ink-muted)" fontSize="9.5">PyRIT / Policy Review</text>

          {/* Arrows */}
          <line x1="180" y1="78" x2="262" y2="55" stroke="var(--ink-muted)" strokeWidth="1.25" />
          <line x1="180" y1="102" x2="262" y2="125" stroke="var(--ink-muted)" strokeWidth="1.25" />
          <line x1="422" y1="55" x2="490" y2="55" stroke="var(--accent)" strokeWidth="1.25" />
          <line x1="422" y1="125" x2="490" y2="125" stroke="var(--status-critical)" strokeWidth="1.25" />
        </svg>
      </div>
    );
  }

  return (
    <div className="bg-[var(--surface-well)] border border-[var(--border-subtle)] rounded-md p-4 overflow-x-auto">
      <svg
        viewBox="0 0 680 170"
        className="w-full min-w-[540px] h-auto block"
        role="img"
        aria-label="RAG pipeline trust boundary diagram"
      >
        <line x1="220" y1="16" x2="220" y2="156" stroke="var(--status-medium)" strokeDasharray="4 4" strokeWidth="1" />
        <text x="220" y="12" textAnchor="middle" fill="var(--status-medium)" fontSize="9.5" fontFamily="var(--font-mono)">
          Ingestion Trust Gate
        </text>

        <line x1="455" y1="16" x2="455" y2="156" stroke="var(--accent)" strokeDasharray="4 4" strokeWidth="1" />
        <text x="455" y="12" textAnchor="middle" fill="var(--accent)" fontSize="9.5" fontFamily="var(--font-mono)">
          Tenant ACL Boundary
        </text>

        <rect x="20" y="50" width="160" height="68" rx="6" fill="var(--surface)" stroke="var(--border-strong)" />
        <text x="100" y="80" textAnchor="middle" fill="var(--ink)" fontSize="12" fontWeight="600">External Documents</text>
        <text x="100" y="98" textAnchor="middle" fill="var(--ink-muted)" fontSize="10">Poisoning &amp; Injection Risk</text>

        <rect x="258" y="50" width="160" height="68" rx="6" fill="var(--surface)" stroke="var(--accent)" />
        <text x="338" y="80" textAnchor="middle" fill="var(--ink)" fontSize="12" fontWeight="600">Scoped Vector Store</text>
        <text x="338" y="98" textAnchor="middle" fill="var(--ink-muted)" fontSize="10">Chunking + Role Filters</text>

        <rect x="492" y="50" width="166" height="68" rx="6" fill="var(--surface)" stroke="var(--border-strong)" />
        <text x="575" y="80" textAnchor="middle" fill="var(--ink)" fontSize="12" fontWeight="600">Grounded Synthesis</text>
        <text x="575" y="98" textAnchor="middle" fill="var(--ink-muted)" fontSize="10">DeepEval / Giskard Audit</text>

        <line x1="180" y1="84" x2="258" y2="84" stroke="var(--ink-muted)" strokeWidth="1.25" />
        <line x1="418" y1="84" x2="492" y2="84" stroke="var(--accent)" strokeWidth="1.25" />
      </svg>
    </div>
  );
}
