import type { NavGroup, NavItem } from '../types/navigation';

export const NAV_GROUPS: NavGroup[] = [
  { id: 'core', label: 'Command Centre' },
  { id: 'adversarial', label: 'Adversarial Testing' },
  { id: 'domains', label: 'Security Domains' },
  { id: 'intelligence', label: 'Investigation & Research' },
  { id: 'verification', label: 'Remediation & Assurance' },
  { id: 'platform', label: 'Governance & Platform' },
];

export const NAV_ITEMS: NavItem[] = [
  {
    id: 'overview',
    label: 'Overview',
    groupId: 'core',
    iconName: 'LayoutDashboard',
    summary: 'Central command view for assessment summaries, integration health, recent activity, and risk overview.',
  },
  {
    id: 'unified-intelligence-core',
    label: 'Unified Intelligence Core',
    groupId: 'core',
    iconName: 'Cpu',
    summary: 'Cross-engine normalization, finding correlation, coverage matrix, and unified security posture across all engines.',
  },
  {
    id: 'ai-security-testing',
    label: 'AI Security Testing',
    groupId: 'adversarial',
    iconName: 'ShieldAlert',
    summary: 'Structured evaluation suites for model endpoints, prompt handling, and policy compliance.',
  },
  {
    id: 'red-team-campaigns',
    label: 'Red-Team Campaigns',
    groupId: 'adversarial',
    iconName: 'Crosshair',
    summary: 'Coordinated adversarial campaign planning, scope tracking, and multi-turn objective reviews.',
  },
  {
    id: 'defence-validation',
    label: 'Defence Validation',
    groupId: 'adversarial',
    iconName: 'ShieldCheck',
    summary: 'Verification of guardrails, classifiers, output filters, and runtime safety controls.',
  },
  {
    id: 'rag-security',
    label: 'RAG Security',
    groupId: 'domains',
    iconName: 'Database',
    summary: 'Retrieval boundary analysis, document poisoning checks, and citation integrity verification.',
  },
  {
    id: 'agent-mcp-security',
    label: 'Agent and MCP Security',
    groupId: 'domains',
    iconName: 'Network',
    summary: 'Tool-call permission boundaries, Model Context Protocol server reviews, and autonomy controls.',
  },
  {
    id: 'privacy-data-leakage',
    label: 'Privacy and Data Leakage',
    groupId: 'domains',
    iconName: 'EyeOff',
    summary: 'Sensitive data exposure evaluations, memorization checks, and redaction policy reviews.',
  },
  {
    id: 'supply-chain-security',
    label: 'Supply-Chain Security',
    groupId: 'domains',
    iconName: 'PackageCheck',
    summary: 'Model artifact provenance, dependency integrity, dataset lineage, and signing posture.',
  },
  {
    id: 'sentinel-investigation',
    label: 'Sentinel Investigation Centre',
    groupId: 'intelligence',
    iconName: 'Radar',
    summary: 'Incident triage workspace for reviewing anomalous AI interactions and escalation timelines.',
  },
  {
    id: 'research-lab',
    label: 'Research Lab',
    groupId: 'intelligence',
    iconName: 'FlaskConical',
    summary: 'Controlled workspace for hypothesis tracking, probe authoring, and experimental evaluations.',
  },
  {
    id: 'attack-surface-intel',
    label: 'Attack Surface Intelligence',
    groupId: 'intelligence',
    iconName: 'Globe',
    summary: 'Inventory of exposed AI endpoints, third-party model routes, and connected knowledge sources.',
  },
  {
    id: 'remediation',
    label: 'Remediation',
    groupId: 'verification',
    iconName: 'Wrench',
    summary: 'Issue ownership, mitigation guidance, fix verification workflows, and SLA tracking.',
  },
  {
    id: 'regression-testing',
    label: 'Regression Testing',
    groupId: 'verification',
    iconName: 'GitCompare',
    summary: 'Automated re-evaluation hooks across model upgrades, prompt revisions, and guardrail updates.',
  },
  {
    id: 'benchmarking',
    label: 'Benchmarking',
    groupId: 'verification',
    iconName: 'BarChart3',
    summary: 'Comparative evaluation baselines across model versions and internal safety thresholds.',
  },
  {
    id: 'cicd-devsecops',
    label: 'CI/CD & DevSecOps',
    groupId: 'verification',
    iconName: 'Workflow',
    summary: 'Pipeline security gates, pull-request policy thresholds, webhook event contracts, and SARIF export schemas.',
  },
  {
    id: 'governance',
    label: 'Governance',
    groupId: 'platform',
    iconName: 'Scale',
    summary: 'Policy alignment, regulatory control mapping, approval gates, and risk acceptance logs.',
  },
  {
    id: 'integration-management',
    label: 'Integration Management',
    groupId: 'platform',
    iconName: 'Plug',
    summary: 'Configuration boundaries and health status for Promptfoo, garak, PyRIT, DeepEval, Giskard, and platform services.',
  },
  {
    id: 'reports',
    label: 'Reports',
    groupId: 'platform',
    iconName: 'FileText',
    summary: 'Executive summaries, technical evidence packages, and structured export templates.',
  },
  {
    id: 'learning-centre',
    label: 'Learning Centre',
    groupId: 'platform',
    iconName: 'BookOpen',
    summary: 'Reference taxonomy, methodology guides, and secure AI engineering playbooks.',
  },
  {
    id: 'settings-audit-logs',
    label: 'Settings and Audit Logs',
    groupId: 'platform',
    iconName: 'Settings',
    summary: 'Local workspace preferences, operating mode defaults, architecture overview, and audit logs.',
  },
];

export function getNavItemById(id: string): NavItem {
  return NAV_ITEMS.find((item) => item.id === id) ?? NAV_ITEMS[0];
}
