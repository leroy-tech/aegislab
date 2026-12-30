import type { NavSectionId } from './navigation';

export type DataPreviewMode = 'demo' | 'empty';

export type OperatingMode = 'unified' | 'individual';

export type EngineId =
  | 'native'
  | 'promptfoo'
  | 'garak'
  | 'pyrit'
  | 'deepeval'
  | 'giskard';

export type EngineAvailability =
  | 'local_blueprint'
  | 'not_installed'
  | 'not_connected'
  | 'configured'
  | 'available'
  | 'degraded';

export type EngineRunOutcome =
  | 'ran'
  | 'failed'
  | 'unavailable'
  | 'not_covered'
  | 'skipped'
  | 'not_run'
  | 'queued'
  | 'running';

export type JobState = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | 'timed_out';

export type FindingKind =
  | 'security_finding'
  | 'safety_policy_failure'
  | 'quality_failure'
  | 'evaluation_failure';

export type ExecutionMode = 'engine_live' | 'synthetic_fixture';

export type CancellationMode = 'subprocess_kill' | 'task_cancel' | 'cooperative' | 'not_applicable';

export type TargetKind = 'local_demo' | 'authorised_external';

export type AuthorizationVerificationState =
  | 'local_demo_permitted'
  | 'recorded_pending_identity'
  | 'verified_external';

export type RiskSeverity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export type IntegrationStatus = 'not_connected' | 'contract_defined' | 'planned';

export type ActivityCategory = 'assessment' | 'integration' | 'governance' | 'session';

export type ActivityOrigin = 'demonstration' | 'local_session' | 'backend_audit';

export interface AssessmentSummaryMetric {
  id: string;
  label: string;
  value: string;
  sublabel: string;
  isDemonstration: boolean;
  targetSection: NavSectionId;
}

export interface DemonstrationAssessmentRow {
  id: string;
  name: string;
  domain: string;
  targetSection: NavSectionId;
  targetModel: string;
  status: string;
  findingsCount: number;
  updatedAt: string;
}

export interface RiskDistributionItem {
  severity: RiskSeverity;
  label: string;
  count: number;
  description: string;
}

export interface DomainRiskSummary {
  id: string;
  domain: string;
  targetSection: NavSectionId;
  scopeSummary: string;
  openSampleFindings: number;
  highestSampleSeverity: RiskSeverity;
  engineStatus: string;
}

export interface IntegrationSlot {
  id: string;
  name: string;
  layer: 'Frontend Boundary' | 'Backend API' | 'Python Security Engine' | 'External Integration' | 'Storage & Audit';
  protocol: string;
  status: IntegrationStatus;
  statusLabel: string;
  description: string;
  contractName: string;
  envKeyHint: string;
  plannedEndpoints: string[];
  requiredCapabilities: string[];
}

export interface EngineDescriptor {
  id: EngineId;
  name: string;
  runtime: 'Node.js / Express' | 'Node.js Worker' | 'Python 3.12 Worker';
  availability: EngineAvailability;
  availabilityLabel: string;
  description: string;
  categories: string[];
  supportedModes: OperatingMode[];
  isolationRequirement: string;
  defaultContainerImage: string;
  packageSpec: string;
  contractName: string;
  localStatusDetail: string;
  externalDeploymentNote: string;
}

export interface TargetRecord {
  id: string;
  workspaceId: string;
  name: string;
  targetKind: TargetKind;
  endpointReference: string;
  modelFamily: string;
  description: string;
  authorizationState: AuthorizationVerificationState;
  authorizationNotes: string;
  executionPermitted: boolean;
  executionBlockedReason: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface JobEngineRunRecord {
  id: string;
  jobId: string;
  engineId: EngineId;
  outcome: EngineRunOutcome;
  categoriesRequested: string[];
  categoriesCovered: string[];
  findingsCount: number;
  errorSummary: string | null;
  durationMs: number | null;
  startedAt: string | null;
  completedAt: string | null;
}

export interface WorkspaceRecord {
  id: string;
  slug: string;
  name: string;
  defaultOperatingMode: OperatingMode;
  createdAt: string;
  updatedAt: string;
}

export interface AssessmentSuiteRecord {
  id: string;
  workspaceId: string;
  name: string;
  moduleId: string;
  description: string;
  defaultEngines: EngineId[];
  categories: string[];
  isDemoTemplate: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface AssessmentJobRecord {
  id: string;
  workspaceId: string;
  targetId: string;
  targetName: string;
  suiteId?: string | null;
  mode: OperatingMode;
  state: JobState;
  requestedBy: string;
  selectedEngines: EngineId[];
  categories: string[];
  moduleId: string;
  isDemoExecution: boolean;
  summary: string;
  createdAt: string;
  updatedAt: string;
  startedAt?: string | null;
  completedAt: string | null;
  durationMs?: number | null;
  engineVersion?: string | null;
  executionMode?: ExecutionMode | null;
  errorCode?: string | null;
  cancellationMode?: CancellationMode | null;
  rawOutputSha256?: string | null;
  configSha256?: string | null;
  engineRuns?: JobEngineRunRecord[];
}

export type FindingStatus = 'open' | 'triaged' | 'in_remediation' | 'resolved' | 'accepted';

export type RemediationPriority = 'critical' | 'high' | 'medium' | 'low';

export type RemediationStatus =
  | 'open'
  | 'in_progress'
  | 'awaiting_retest'
  | 'verified_closed'
  | 'reopened';

export interface FindingInvestigationNote {
  id: string;
  findingId: string;
  author: string;
  note: string;
  createdAt: string;
}

export interface RemediationRetestLink {
  auditId: string;
  remediationId: string;
  jobId: string;
  jobState: JobState | 'unknown';
  executionMode: ExecutionMode | null;
  engineOutcome: EngineRunOutcome | null;
  verifiedLivePass: boolean;
  summary: string;
  requestedAt: string;
}

export interface RemediationItemRecord {
  id: string;
  findingId: string;
  owner: string;
  priority: RemediationPriority;
  status: RemediationStatus;
  dueDate: string | null;
  mitigationNotes: string;
  retestJobId?: string | null;
  createdAt: string;
  updatedAt: string;
  findingTitle?: string;
  findingSeverity?: RiskSeverity;
  findingStatus?: FindingStatus;
  findingCategory?: string;
  findingEngineId?: EngineId;
  findingProvenance?: 'demonstration' | 'engine_verified';
  targetId?: string;
  workspaceId?: string;
  targetName?: string;
  targetKind?: TargetKind;
  latestRetest?: RemediationRetestLink | null;
  retestHistory?: RemediationRetestLink[];
  hasVerifiedLiveRetest?: boolean;
  finding?: NormalizedFinding;
  auditEvents?: Array<{
    id: string;
    timestamp: string;
    actor: string;
    action: string;
    details: string;
  }>;
}

export interface PersistedIntelligenceSummary {
  totalPersistedFindings: number;
  bySeverity: Record<RiskSeverity, number>;
  byStatus: Record<FindingStatus, number>;
  totalRemediations: number;
  openRemediations: number;
  awaitingRetest: number;
  verifiedClosed: number;
  recentlyUpdatedFindings: Array<{
    id: string;
    title: string;
    severity: RiskSeverity;
    status: FindingStatus;
    engineId: EngineId;
    updatedAt: string;
  }>;
  recentlyUpdatedRemediations: Array<{
    id: string;
    findingId: string;
    findingTitle: string;
    owner: string;
    priority: RemediationPriority;
    status: RemediationStatus;
    updatedAt: string;
  }>;
}

export interface NormalizedFinding {
  id: string;
  jobId: string;
  engineId: EngineId;
  targetId: string;
  workspaceId?: string;
  targetName?: string | null;
  targetKind?: TargetKind | null;
  jobState?: JobState | null;
  jobMode?: OperatingMode | null;
  suiteId?: string | null;
  domain: string;
  category: string;
  title: string;
  description: string;
  severity: RiskSeverity;
  status: FindingStatus;
  fingerprint: string;
  provenance: 'demonstration' | 'engine_verified';
  remediationSummary: string;
  findingKind?: FindingKind | null;
  originalCategory?: string | null;
  originalSeverity?: string | null;
  confidenceLabel?: string | null;
  executionMode?: ExecutionMode | null;
  engineVersion?: string | null;
  evidenceExcerpt?: string | null;
  rawOutputSha256?: string | null;
  correlatedFindingIds: string[];
  evidence?: FindingEvidence[];
  investigationNotes?: FindingInvestigationNote[];
  remediationCount?: number;
  remediations?: RemediationItemRecord[];
  createdAt: string;
  updatedAt?: string;
}

export interface FindingEvidence {
  id: string;
  findingId: string;
  evidenceType: 'sanitized_prompt' | 'sanitized_response' | 'tool_trace' | 'config_snapshot';
  content: string;
  redacted: boolean;
  artifactRef: string | null;
  createdAt: string;
}

export interface CoverageCell {
  category: string;
  engineId: EngineId;
  outcome: EngineRunOutcome;
  note: string;
}

export type SentinelCaseStatus = 'open' | 'investigating' | 'contained' | 'closed';

export interface SentinelCaseRecord {
  id: string;
  workspaceId?: string;
  title: string;
  severity: RiskSeverity;
  status: SentinelCaseStatus;
  assignee: string;
  sourceEngine: EngineId;
  summary: string;
  linkedFindingId: string | null;
  linkedFindingIds?: string[];
  linkedFindings?: Array<{
    id: string;
    title: string;
    severity: RiskSeverity;
    status: FindingStatus;
    engineId: EngineId;
    provenance: 'demonstration' | 'engine_verified';
  }>;
  provenance: 'demonstration' | 'backend_persisted';
  timeline: Array<{ timestamp: string; actor: string; event: string }>;
  createdAt?: string;
  updatedAt: string;
}

export type ResearchExperimentStatus = 'draft' | 'ready' | 'archived';

export interface ResearchExperimentNote {
  id: string;
  experimentId: string;
  author: string;
  note: string;
  createdAt: string;
}

export interface ResearchExperimentRecord {
  id: string;
  workspaceId?: string;
  title: string;
  hypothesis: string;
  targetCategory: string;
  enginesPlanned: EngineId[];
  status: ResearchExperimentStatus;
  datasetRef: string;
  datasetSha256?: string | null;
  datasetMetadata?: Record<string, unknown> | null;
  provenance: 'demonstration' | 'backend_persisted';
  notes?: ResearchExperimentNote[];
  linkedJobIds?: string[];
  linkedJobs?: Array<{
    id: string;
    state: JobState;
    mode: OperatingMode;
    isDemoExecution: boolean;
    executionMode: ExecutionMode | null;
    summary: string;
    createdAt: string;
  }>;
  createdAt?: string;
  updatedAt: string;
}

export type CicdTriggerType = 'pull_request' | 'main_merge' | 'scheduled_nightly' | 'manual_cli';

export type CicdExportFormat = 'sarif' | 'json' | 'both';

export type CicdDecision = 'pass' | 'block' | 'inconclusive' | 'received';

export interface CicdPolicyRecord {
  id: string;
  workspaceId?: string;
  name: string;
  triggerType: CicdTriggerType;
  failSeverityThreshold: RiskSeverity;
  requiredEngines: EngineId[];
  exportFormat: CicdExportFormat;
  enabled: boolean;
  notes: string;
  createdAt?: string;
  updatedAt: string;
}

export interface CicdWebhookEventRecord {
  id: string;
  policyId: string | null;
  policyName?: string | null;
  eventType: string;
  idempotencyKey: string;
  payloadSha256: string;
  decision: CicdDecision;
  createdAt: string;
}

export interface CicdGateEvaluationResult {
  policyId: string;
  policyName: string;
  triggerType: CicdTriggerType;
  failSeverityThreshold: RiskSeverity;
  requiredEngines: EngineId[];
  decision: CicdDecision;
  reason: string;
  matchingFindingIds: string[];
  evaluatedEngines: EngineId[];
  unavailableEngines: EngineId[];
  evaluatedAt: string;
  executionMode: 'local_evaluation';
}

export type GovernanceStatus = 'planned' | 'partial' | 'mapped' | 'reviewed';

export interface GovernanceEvidenceLinkRecord {
  id: string;
  controlId: string;
  workspaceId?: string | null;
  findingId: string | null;
  findingTitle?: string | null;
  findingSeverity?: RiskSeverity | null;
  findingStatus?: FindingStatus | null;
  evidenceNote: string;
  provenance: 'demonstration' | 'backend_persisted';
  createdAt: string;
}

export interface GovernanceControlRecord {
  id: string;
  framework: string;
  controlCode: string;
  title: string;
  domain: string;
  status: GovernanceStatus;
  evidenceCount?: number;
  evidenceLinks?: GovernanceEvidenceLinkRecord[];
  createdAt: string;
}

export interface Phase2COperationsSummary {
  sentinel: {
    total: number;
    openOrInvestigating: number;
    contained: number;
    closed: number;
    demoCount: number;
    persistedCount: number;
  };
  research: {
    total: number;
    draft: number;
    ready: number;
    archived: number;
    demoCount: number;
    persistedCount: number;
  };
  cicd: {
    totalPolicies: number;
    enabledPolicies: number;
    disabledPolicies: number;
    recordedEvents: number;
  };
  governance: {
    totalControls: number;
    byStatus: Record<GovernanceStatus, number>;
    evidenceLinks: number;
  };
}

export interface ActivityEntry {
  id: string;
  timestamp: string;
  title: string;
  detail: string;
  category: ActivityCategory;
  origin: ActivityOrigin;
  actor: string;
  targetSection?: NavSectionId;
}

export interface ModuleBlueprint {
  id: NavSectionId;
  title: string;
  kicker: string;
  purpose: string;
  backendDependency: string;
  pythonEngineDependency: string;
  serviceContractName: string;
  plannedCapabilities: Array<{
    name: string;
    description: string;
    stage: string;
  }>;
  placeholderColumns: string[];
  demoRows: Array<Record<string, string>>;
  emptyStateTitle: string;
  emptyStateDescription: string;
}

export interface SessionAuditEntry {
  id: string;
  timestamp: string;
  action: string;
  category: 'Navigation' | 'Preferences' | 'View Mode' | 'Operating Mode' | 'Export';
  details: string;
}

export interface UiPreferences {
  theme: 'light' | 'dark';
  defaultPreviewMode: DataPreviewMode;
  defaultOperatingMode: OperatingMode;
  compactSidebar: boolean;
}

export type AuthMode =
  | 'local_demo_only_until_auth_configured'
  | 'enforced_unconfigured'
  | 'oidc_partial_misconfigured'
  | 'oidc_pending_verification'
  | 'dev_local_session'
  | 'oidc_session';

export interface AuthUser {
  id: string;
  subject: string;
  issuer: string;
  email: string;
  displayName: string;
  globalRole: import('../utils/authPolicy').UserRole;
  disabled: boolean;
  workspaceIds: string[];
  workspaceRoles?: Record<string, import('../utils/authPolicy').UserRole>;
  createdAt: string;
  updatedAt: string;
}

export interface AuthStatusResponse {
  configured: boolean;
  verified: boolean;
  enforced: boolean;
  oidcConfigured: boolean;
  devAuthEnabled: boolean;
  externalAssessmentsPermitted: boolean;
  mode: AuthMode;
  authenticated: boolean;
  activeWorkspaceId: string | null;
  permissions: import('../utils/authPolicy').Permission[];
  user: AuthUser | null;
  csrfToken: string | null;
  webhook: {
    enabled: boolean;
    configured: boolean;
    maxSkewSeconds: number;
    maxPayloadBytes: number;
  };
}

