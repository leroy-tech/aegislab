export type NavSectionId =
  | 'overview'
  | 'unified-intelligence-core'
  | 'ai-security-testing'
  | 'red-team-campaigns'
  | 'defence-validation'
  | 'rag-security'
  | 'agent-mcp-security'
  | 'privacy-data-leakage'
  | 'supply-chain-security'
  | 'sentinel-investigation'
  | 'research-lab'
  | 'attack-surface-intel'
  | 'remediation'
  | 'regression-testing'
  | 'benchmarking'
  | 'cicd-devsecops'
  | 'governance'
  | 'integration-management'
  | 'reports'
  | 'learning-centre'
  | 'settings-audit-logs';

export type NavGroupId =
  | 'core'
  | 'adversarial'
  | 'domains'
  | 'intelligence'
  | 'verification'
  | 'platform';

export interface NavItem {
  id: NavSectionId;
  label: string;
  groupId: NavGroupId;
  iconName: string;
  summary: string;
}

export interface NavGroup {
  id: NavGroupId;
  label: string;
}
