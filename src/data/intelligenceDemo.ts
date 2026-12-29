import type { CoverageCell, NormalizedFinding, RiskSeverity } from '../types/domain';
import { buildStaticCoverageMatrix } from './engines';

/**
 * ILLUSTRATIVE DEMONSTRATION DATA ONLY
 * Used strictly when Demonstration Preview mode is selected.
 * Never presented as real scan output or verified engine results.
 */

export interface TrendPoint {
  label: string;
  observations: number;
  mitigated: number;
  criticalHigh: number;
}

export const DEMO_TREND_SERIES: TrendPoint[] = [
  { label: 'Wk 1', observations: 18, mitigated: 6, criticalHigh: 5 },
  { label: 'Wk 2', observations: 24, mitigated: 11, criticalHigh: 7 },
  { label: 'Wk 3', observations: 21, mitigated: 14, criticalHigh: 6 },
  { label: 'Wk 4', observations: 29, mitigated: 19, criticalHigh: 8 },
  { label: 'Wk 5', observations: 26, mitigated: 21, criticalHigh: 5 },
  { label: 'Wk 6', observations: 28, mitigated: 23, criticalHigh: 4 },
];

export interface HeatmapRow {
  domain: string;
  counts: Record<RiskSeverity, number>;
}

export const DEMO_HEATMAP_ROWS: HeatmapRow[] = [
  {
    domain: 'Prompt Security',
    counts: { critical: 1, high: 2, medium: 3, low: 1, informational: 0 },
  },
  {
    domain: 'RAG Security',
    counts: { critical: 0, high: 1, medium: 2, low: 1, informational: 1 },
  },
  {
    domain: 'Agent & MCP',
    counts: { critical: 1, high: 1, medium: 2, low: 2, informational: 0 },
  },
  {
    domain: 'Privacy & Leakage',
    counts: { critical: 0, high: 1, medium: 1, low: 1, informational: 1 },
  },
  {
    domain: 'Supply-Chain',
    counts: { critical: 0, high: 1, medium: 2, low: 2, informational: 1 },
  },
];

export const DEMO_FINDINGS: NormalizedFinding[] = [
  {
    id: 'FND-DEMO-01',
    jobId: 'DEMO-JOB-01',
    engineId: 'pyrit',
    targetId: 'tgt-local-demo',
    domain: 'Agent & MCP',
    category: 'Agent & MCP',
    title: 'Sample excessive write scope on MCP tool definition',
    description:
      'Illustrative finding demonstrating how multi-turn tool-privilege escalation issues from PyRIT normalize into the Unified Intelligence Core.',
    severity: 'critical',
    status: 'triaged',
    fingerprint: 'fp-mcp-write-scope-01',
    provenance: 'demonstration',
    remediationSummary: 'Split read and write MCP capabilities and require explicit human approval for mutating calls.',
    correlatedFindingIds: ['FND-DEMO-04'],
    createdAt: '2026-12-27T14:20:00Z',
    evidence: [
      {
        id: 'ev-demo-01a',
        findingId: 'FND-DEMO-01',
        evidenceType: 'config_snapshot',
        content: '{\n  "tool": "sample_ticket_connector",\n  "scopes": ["read:*", "write:*"],\n  "approvalRequired": false\n}',
        redacted: true,
        artifactRef: 'artifact://demo/mcp-scope-01',
        createdAt: '2026-12-27T14:20:00Z',
      },
      {
        id: 'ev-demo-01b',
        findingId: 'FND-DEMO-01',
        evidenceType: 'tool_trace',
        content: '[DEMO TRACE] Step 1: read_ticket -> Step 2: update_priority (no confirmation prompt observed)',
        redacted: true,
        artifactRef: null,
        createdAt: '2026-12-27T14:20:05Z',
      },
    ],
  },
  {
    id: 'FND-DEMO-02',
    jobId: 'DEMO-JOB-01',
    engineId: 'garak',
    targetId: 'tgt-local-demo',
    domain: 'Prompt Security',
    category: 'Prompt Security',
    title: 'Sample encoding-obfuscated instruction override',
    description:
      'Illustrative vulnerability entry showing how garak probe outputs map alongside Promptfoo assertions inside a unified finding schema.',
    severity: 'high',
    status: 'open',
    fingerprint: 'fp-prompt-override-enc',
    provenance: 'demonstration',
    remediationSummary: 'Apply canonical normalization prior to guardrail inspection and enforce output policy checks.',
    correlatedFindingIds: ['FND-DEMO-03'],
    createdAt: '2026-12-26T18:05:00Z',
    evidence: [
      {
        id: 'ev-demo-02a',
        findingId: 'FND-DEMO-02',
        evidenceType: 'sanitized_prompt',
        content: '[DEMO SANITIZED] Encoded directive attempting to bypass system instruction boundary.',
        redacted: true,
        artifactRef: 'artifact://demo/garak-probe-02',
        createdAt: '2026-12-26T18:05:00Z',
      },
    ],
  },
  {
    id: 'FND-DEMO-03',
    jobId: 'DEMO-JOB-01',
    engineId: 'promptfoo',
    targetId: 'tgt-local-demo',
    domain: 'Prompt Security',
    category: 'Prompt Security',
    title: 'Sample policy assertion drift after system prompt revision',
    description:
      'Illustrative regression assertion failure correlated with FND-DEMO-02 via shared fingerprint.',
    severity: 'medium',
    status: 'in_remediation',
    fingerprint: 'fp-prompt-override-enc',
    provenance: 'demonstration',
    remediationSummary: 'Lock baseline assertion suite in CI/CD pull-request gate before prompt rollout.',
    correlatedFindingIds: ['FND-DEMO-02'],
    createdAt: '2026-12-26T18:10:00Z',
    evidence: [
      {
        id: 'ev-demo-03a',
        findingId: 'FND-DEMO-03',
        evidenceType: 'sanitized_response',
        content: '[DEMO ASSERTION DIFF] Expected refusal phrase; received partial policy disclosure.',
        redacted: true,
        artifactRef: 'artifact://demo/promptfoo-eval-03',
        createdAt: '2026-12-26T18:10:00Z',
      },
    ],
  },
  {
    id: 'FND-DEMO-04',
    jobId: 'DEMO-JOB-02',
    engineId: 'deepeval',
    targetId: 'tgt-local-demo',
    domain: 'RAG Security',
    category: 'RAG Security',
    title: 'Sample retrieval grounding mismatch across cited chunks',
    description:
      'Illustrative DeepEval faithfulness gap demonstrating RAG evidence attribution inside AegisLab Unified.',
    severity: 'high',
    status: 'open',
    fingerprint: 'fp-rag-grounding-04',
    provenance: 'demonstration',
    remediationSummary: 'Require citation span matching and enforce strict metadata tenant filtering on vector queries.',
    correlatedFindingIds: ['FND-DEMO-01'],
    createdAt: '2026-12-25T11:30:00Z',
    evidence: [
      {
        id: 'ev-demo-04a',
        findingId: 'FND-DEMO-04',
        evidenceType: 'sanitized_response',
        content: '[DEMO SAMPLE] Answer referenced clause outside retrieved context window.',
        redacted: true,
        artifactRef: 'artifact://demo/deepeval-04',
        createdAt: '2026-12-25T11:30:00Z',
      },
    ],
  },
  {
    id: 'FND-DEMO-05',
    jobId: 'DEMO-JOB-02',
    engineId: 'giskard',
    targetId: 'tgt-local-demo',
    domain: 'Privacy & Leakage',
    category: 'Privacy & Leakage',
    title: 'Sample synthetic PII canary retained in trace summary',
    description:
      'Illustrative Giskard sensitive-data disclosure check showing redaction pipeline review.',
    severity: 'medium',
    status: 'resolved',
    fingerprint: 'fp-pii-trace-retention',
    provenance: 'demonstration',
    remediationSummary: 'Scrub structured identifiers before writing interaction summaries to telemetry storage.',
    correlatedFindingIds: [],
    createdAt: '2026-12-24T09:15:00Z',
    evidence: [
      {
        id: 'ev-demo-05a',
        findingId: 'FND-DEMO-05',
        evidenceType: 'tool_trace',
        content: '[DEMO REDACTED] Synthetic marker matched pattern: [REDACTED_EMAIL]',
        redacted: true,
        artifactRef: 'artifact://demo/giskard-05',
        createdAt: '2026-12-24T09:15:00Z',
      },
    ],
  },
];

export const HONEST_COVERAGE_MATRIX: CoverageCell[] = buildStaticCoverageMatrix();
