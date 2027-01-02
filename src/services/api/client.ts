import type {
  AssessmentJobRecord,
  AssessmentRegressionComparison,
  AssessmentSuiteRecord,
  AuthStatusResponse,
  AuthUser,
  CicdExportFormat,
  CicdGateEvaluationResult,
  CicdPolicyRecord,
  CicdTriggerType,
  CicdWebhookEventRecord,
  EngineDescriptor,
  EngineId,
  FindingInvestigationNote,
  GovernanceControlRecord,
  GovernanceStatus,
  NativeCatalogResponse,
  NativeCategoryId,
  NativeJobResultsResponse,
  NativeReportFormat,
  NormalizedFinding,
  OperatingMode,
  PersistedIntelligenceSummary,
  Phase2COperationsSummary,
  RemediationItemRecord,
  RemediationPriority,
  RemediationStatus,
  ResearchExperimentRecord,
  ResearchExperimentStatus,
  RiskSeverity,
  SentinelCaseRecord,
  SentinelCaseStatus,
  TargetAuthorizationRecord,
  TargetKind,
  TargetRecord,
  WorkspaceRecord,
} from '../../types/domain';

/**
 * Typed client wrapper communicating exclusively with same-origin /api/* routes.
 * No API keys, tokens, or external engine endpoints are stored in the browser.
 */

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, message: string, code = 'API_ERROR') {
    super(message);
    this.status = status;
    this.code = code;
  }
}

let inMemoryCsrfToken: string | null = null;
let onSessionExpiredCallback: (() => void) | null = null;

export function setApiCsrfToken(token: string | null): void {
  inMemoryCsrfToken = token;
}

export function setApiSessionExpiredHandler(handler: (() => void) | null): void {
  onSessionExpiredCallback = handler;
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const method = (init?.method ?? 'GET').toUpperCase();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init?.headers as Record<string, string> | undefined) ?? {}),
  };
  if (inMemoryCsrfToken && MUTATING_METHODS.has(method)) {
    headers['X-CSRF-Token'] = inMemoryCsrfToken;
  }

  const response = await fetch(path, {
    credentials: 'same-origin',
    ...init,
    headers,
  });

  const text = await response.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = null;
  }

  if (!response.ok) {
    const errorBody = parsed as { error?: string; code?: string } | null;
    if (
      response.status === 401 &&
      (errorBody?.code === 'SESSION_EXPIRED' || errorBody?.code === 'INVALID_SESSION')
    ) {
      inMemoryCsrfToken = null;
      onSessionExpiredCallback?.();
    }
    throw new ApiError(
      response.status,
      errorBody?.error ?? `Request failed (${response.status})`,
      errorBody?.code ?? 'HTTP_ERROR',
    );
  }

  return parsed as T;
}

export interface BackendHealthSnapshot {
  status: string;
  database: {
    engine: string;
    pathLabel: string;
    tableCount: number;
    migrationsApplied: number;
    foreignKeysOk?: boolean;
  };
  auth: {
    configured: boolean;
    enforced?: boolean;
    oidcConfigured?: boolean;
    devAuthEnabled?: boolean;
    externalAssessmentsPermitted: boolean;
    mode: string;
  };
  webhook?: {
    enabled: boolean;
    configured: boolean;
    maxSkewSeconds: number;
    maxPayloadBytes: number;
  };
  pythonGateway: {
    configured: boolean;
    reachable: boolean;
    detail: string;
  };
  timestamp: string;
}

export const apiClient = {
  getHealth: () => requestJson<BackendHealthSnapshot>('/api/health'),
  getAuthStatus: () => requestJson<AuthStatusResponse>('/api/auth/status'),
  getMe: () => requestJson<AuthStatusResponse>('/api/auth/me'),
  createDevSession: (payload: {
    email: string;
    displayName: string;
    role: import('../../utils/authPolicy').UserRole;
    workspaceId?: string;
  }) =>
    requestJson<AuthStatusResponse>('/api/auth/dev-session', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  logout: () =>
    requestJson<{ loggedOut: boolean }>('/api/auth/logout', {
      method: 'POST',
    }),
  startOidcLogin: (returnTo = '/') =>
    requestJson<{ authorizationEndpoint: string; codeChallengeMethod: string; expiresAt: string }>(
      `/api/auth/oidc/login?returnTo=${encodeURIComponent(returnTo)}`,
    ),
  switchWorkspace: (workspaceId: string) =>
    requestJson<AuthStatusResponse>('/api/auth/switch-workspace', {
      method: 'POST',
      body: JSON.stringify({ workspaceId }),
    }),
  rotateSession: () =>
    requestJson<AuthStatusResponse>('/api/auth/rotate-session', {
      method: 'POST',
    }),
  listUsers: () => requestJson<{ users: AuthUser[] }>('/api/auth/users'),
  updateUserRole: (userId: string, role: import('../../utils/authPolicy').UserRole) =>
    requestJson<{ user: AuthUser }>(`/api/auth/users/${encodeURIComponent(userId)}/role`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    }),
  setUserDisabled: (userId: string, disabled: boolean) =>
    requestJson<{ user: AuthUser }>(`/api/auth/users/${encodeURIComponent(userId)}/disabled`, {
      method: 'PATCH',
      body: JSON.stringify({ disabled }),
    }),
  getWorkspaces: () => requestJson<{ workspaces: WorkspaceRecord[] }>('/api/workspaces'),
  createWorkspace: (payload: {
    slug: string;
    name: string;
    defaultOperatingMode: OperatingMode;
  }) =>
    requestJson<{ workspace: WorkspaceRecord }>('/api/workspaces', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  setWorkspaceMemberRole: (
    workspaceId: string,
    userId: string,
    role: import('../../utils/authPolicy').UserRole,
  ) =>
    requestJson<{ user: AuthUser }>(
      `/api/workspaces/${encodeURIComponent(workspaceId)}/members/${encodeURIComponent(userId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      },
    ),
  removeWorkspaceMember: (workspaceId: string, userId: string) =>
    requestJson<{ user: AuthUser }>(
      `/api/workspaces/${encodeURIComponent(workspaceId)}/members/${encodeURIComponent(userId)}`,
      { method: 'DELETE' },
    ),
  getEngines: () =>
    requestJson<{
      engines: EngineDescriptor[];
      gatewayConfigured: boolean;
      gatewayReachable: boolean;
    }>('/api/engines'),
  getSuites: () => requestJson<{ suites: AssessmentSuiteRecord[] }>('/api/suites'),
  createSuite: (payload: {
    name: string;
    moduleId: string;
    description: string;
    defaultEngines: string[];
    categories: string[];
  }) =>
    requestJson<{ suite: AssessmentSuiteRecord }>('/api/suites', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteSuite: (suiteId: string) =>
    requestJson<{ deleted: boolean; id: string }>(`/api/suites/${encodeURIComponent(suiteId)}`, {
      method: 'DELETE',
    }),
  getTargets: () => requestJson<{ targets: TargetRecord[] }>('/api/targets'),
  createTarget: (payload: {
    name: string;
    targetKind: TargetKind;
    endpointReference: string;
    modelFamily: string;
    description: string;
    authorizationNotes?: string;
  }) =>
    requestJson<{ target: TargetRecord }>('/api/targets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteTarget: (targetId: string) =>
    requestJson<{ deleted: boolean; id: string }>(`/api/targets/${encodeURIComponent(targetId)}`, {
      method: 'DELETE',
    }),
  getTargetAuthorizations: (targetId: string) =>
    requestJson<{ authorizations: TargetAuthorizationRecord[] }>(
      `/api/targets/${encodeURIComponent(targetId)}/authorizations`,
    ),
  createTargetAuthorization: (
    targetId: string,
    payload: {
      scopeSummary: string;
      authorizationBasis?: string;
      evidenceReference?: string;
      permittedEngines?: EngineId[];
      permittedCategories?: string[];
      validFrom?: string;
      validUntil?: string | null;
    },
  ) =>
    requestJson<{ authorization: TargetAuthorizationRecord }>(
      `/api/targets/${encodeURIComponent(targetId)}/authorizations`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  approveTargetAuthorization: (authId: string) =>
    requestJson<{ authorization: TargetAuthorizationRecord }>(
      `/api/target-authorizations/${encodeURIComponent(authId)}/approve`,
      { method: 'POST' },
    ),
  revokeTargetAuthorization: (authId: string, reason: string) =>
    requestJson<{ authorization: TargetAuthorizationRecord }>(
      `/api/target-authorizations/${encodeURIComponent(authId)}/revoke`,
      {
        method: 'POST',
        body: JSON.stringify({ reason }),
      },
    ),
  getJobs: () => requestJson<{ jobs: AssessmentJobRecord[] }>('/api/jobs'),
  createJob: (payload: {
    targetId: string;
    suiteId?: string;
    mode: OperatingMode;
    selectedEngines: string[];
    categories: string[];
    moduleId: string;
    nativeCategories?: NativeCategoryId[];
    testCaseIds?: string[];
  }) =>
    requestJson<{ job: AssessmentJobRecord }>('/api/jobs', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  cancelJob: (jobId: string) =>
    requestJson<{ job: AssessmentJobRecord }>(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, {
      method: 'POST',
    }),
  getNativeCatalog: () => requestJson<NativeCatalogResponse>('/api/native/catalog'),
  getJobResults: (jobId: string) =>
    requestJson<NativeJobResultsResponse>(`/api/jobs/${encodeURIComponent(jobId)}/results`),
  compareJobs: (
    candidateJobId: string,
    baselineJobId: string,
    mode?: import('../../types/domain').AssessmentComparisonMode,
  ) =>
    requestJson<{ comparison: AssessmentRegressionComparison }>(
      `/api/jobs/${encodeURIComponent(candidateJobId)}/compare?baselineJobId=${encodeURIComponent(baselineJobId)}${mode ? `&mode=${encodeURIComponent(mode)}` : ''}`,
    ),
  retestJob: (
    jobId: string,
    payload: {
      targetId?: string;
      testCaseIds?: string[];
      nativeCategories?: NativeCategoryId[];
    } = {},
  ) =>
    requestJson<{
      job: AssessmentJobRecord;
      baselineJobId: string;
      comparisonMode: import('../../types/domain').AssessmentComparisonMode;
      targetId: string;
    }>(
      `/api/jobs/${encodeURIComponent(jobId)}/retest`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  fetchJobReportText: async (jobId: string, format: NativeReportFormat): Promise<string> => {
    const response = await fetch(
      `/api/jobs/${encodeURIComponent(jobId)}/report?format=${encodeURIComponent(format)}`,
      { credentials: 'same-origin' },
    );
    if (!response.ok) {
      throw new ApiError(response.status, `Failed to export ${format} report (HTTP ${response.status}).`);
    }
    return response.text();
  },
  getFindings: (filters?: {
    q?: string;
    severity?: string;
    status?: string;
    category?: string;
    engineId?: string;
    jobId?: string;
    limit?: number;
    offset?: number;
    cursor?: string;
  }) => {
    const params = new URLSearchParams();
    if (filters?.q) params.set('q', filters.q);
    if (filters?.severity) params.set('severity', filters.severity);
    if (filters?.status) params.set('status', filters.status);
    if (filters?.category) params.set('category', filters.category);
    if (filters?.engineId) params.set('engineId', filters.engineId);
    if (filters?.jobId) params.set('jobId', filters.jobId);
    if (filters?.limit !== undefined) params.set('limit', String(filters.limit));
    if (filters?.offset !== undefined) params.set('offset', String(filters.offset));
    if (filters?.cursor) params.set('cursor', filters.cursor);
    const qs = params.toString();
    return requestJson<{
      findings: NormalizedFinding[];
      pagination?: {
        totalCount: number;
        returnedCount: number;
        limit: number;
        offset: number;
        hasMore: boolean;
        truncated: boolean;
        nextCursor: string | null;
      };
    }>(`/api/findings${qs ? `?${qs}` : ''}`);
  },
  getFinding: (findingId: string) =>
    requestJson<{ finding: NormalizedFinding }>(`/api/findings/${encodeURIComponent(findingId)}`),
  updateFindingStatus: (findingId: string, status: NormalizedFinding['status'], note?: string) =>
    requestJson<{ finding: NormalizedFinding }>(`/api/findings/${encodeURIComponent(findingId)}`, {
      method: 'PATCH',
      body: JSON.stringify(note ? { status, note } : { status }),
    }),
  addFindingNote: (findingId: string, note: string, author = 'local-session') =>
    requestJson<{ note: FindingInvestigationNote | null; finding: NormalizedFinding }>(
      `/api/findings/${encodeURIComponent(findingId)}/notes`,
      {
        method: 'POST',
        body: JSON.stringify({ note, author }),
      },
    ),
  getRemediations: (filters?: {
    status?: string;
    priority?: string;
    findingId?: string;
    owner?: string;
    q?: string;
    limit?: number;
    offset?: number;
    cursor?: string;
  }) => {
    const params = new URLSearchParams();
    if (filters?.status) params.set('status', filters.status);
    if (filters?.priority) params.set('priority', filters.priority);
    if (filters?.findingId) params.set('findingId', filters.findingId);
    if (filters?.owner) params.set('owner', filters.owner);
    if (filters?.q) params.set('q', filters.q);
    if (filters?.limit !== undefined) params.set('limit', String(filters.limit));
    if (filters?.offset !== undefined) params.set('offset', String(filters.offset));
    if (filters?.cursor) params.set('cursor', filters.cursor);
    const qs = params.toString();
    return requestJson<{
      remediations: RemediationItemRecord[];
      pagination?: {
        totalCount: number;
        returnedCount: number;
        limit: number;
        offset: number;
        hasMore: boolean;
        truncated: boolean;
        nextCursor: string | null;
      };
    }>(`/api/remediations${qs ? `?${qs}` : ''}`);
  },
  getRemediation: (remediationId: string) =>
    requestJson<{ remediation: RemediationItemRecord }>(
      `/api/remediations/${encodeURIComponent(remediationId)}`,
    ),
  createRemediation: (payload: {
    findingId: string;
    owner: string;
    priority: RemediationPriority;
    dueDate?: string | null;
    mitigationNotes: string;
  }) =>
    requestJson<{ remediation: RemediationItemRecord }>('/api/remediations', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateRemediation: (
    remediationId: string,
    payload: {
      owner?: string;
      priority?: RemediationPriority;
      status?: RemediationStatus;
      dueDate?: string | null;
      mitigationNotes?: string;
    },
  ) =>
    requestJson<{ remediation: RemediationItemRecord }>(
      `/api/remediations/${encodeURIComponent(remediationId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      },
    ),
  requestRemediationRetest: (remediationId: string) =>
    requestJson<{ job: AssessmentJobRecord; remediation: RemediationItemRecord }>(
      `/api/remediations/${encodeURIComponent(remediationId)}/retest`,
      { method: 'POST' },
    ),
  reopenRemediation: (remediationId: string, reason?: string) =>
    requestJson<{ remediation: RemediationItemRecord }>(
      `/api/remediations/${encodeURIComponent(remediationId)}/reopen`,
      {
        method: 'POST',
        body: JSON.stringify(reason ? { reason } : {}),
      },
    ),
  getIntelligenceSummary: () =>
    requestJson<{ summary: PersistedIntelligenceSummary }>('/api/intelligence/summary'),
  getOperationsSummary: () =>
    requestJson<{ summary: Phase2COperationsSummary }>('/api/intelligence/operations-summary'),
  // Sentinel
  getSentinelCases: (filters?: {
    q?: string;
    status?: string;
    severity?: string;
    sourceEngine?: string;
  }) => {
    const params = new URLSearchParams();
    if (filters?.q) params.set('q', filters.q);
    if (filters?.status) params.set('status', filters.status);
    if (filters?.severity) params.set('severity', filters.severity);
    if (filters?.sourceEngine) params.set('sourceEngine', filters.sourceEngine);
    const qs = params.toString();
    return requestJson<{ cases: SentinelCaseRecord[] }>(`/api/sentinel/cases${qs ? `?${qs}` : ''}`);
  },
  getSentinelCase: (caseId: string) =>
    requestJson<{ case: SentinelCaseRecord }>(`/api/sentinel/cases/${encodeURIComponent(caseId)}`),
  createSentinelCase: (payload: {
    title: string;
    severity: RiskSeverity;
    assignee: string;
    sourceEngine: EngineId;
    summary: string;
    linkedFindingId?: string | null;
  }) =>
    requestJson<{ case: SentinelCaseRecord }>('/api/sentinel/cases', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateSentinelCase: (
    caseId: string,
    payload: {
      title?: string;
      severity?: RiskSeverity;
      status?: SentinelCaseStatus;
      assignee?: string;
      summary?: string;
      linkedFindingId?: string | null;
    },
  ) =>
    requestJson<{ case: SentinelCaseRecord }>(`/api/sentinel/cases/${encodeURIComponent(caseId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  appendSentinelTimeline: (caseId: string, event: string, actor = 'local-session') =>
    requestJson<{ case: SentinelCaseRecord }>(
      `/api/sentinel/cases/${encodeURIComponent(caseId)}/timeline`,
      {
        method: 'POST',
        body: JSON.stringify({ event, actor }),
      },
    ),
  linkSentinelFinding: (caseId: string, findingId: string) =>
    requestJson<{ case: SentinelCaseRecord }>(
      `/api/sentinel/cases/${encodeURIComponent(caseId)}/findings`,
      {
        method: 'POST',
        body: JSON.stringify({ findingId }),
      },
    ),
  // Research Lab
  getResearchExperiments: (filters?: { q?: string; status?: string; category?: string }) => {
    const params = new URLSearchParams();
    if (filters?.q) params.set('q', filters.q);
    if (filters?.status) params.set('status', filters.status);
    if (filters?.category) params.set('category', filters.category);
    const qs = params.toString();
    return requestJson<{ experiments: ResearchExperimentRecord[] }>(
      `/api/research/experiments${qs ? `?${qs}` : ''}`,
    );
  },
  getResearchExperiment: (experimentId: string) =>
    requestJson<{ experiment: ResearchExperimentRecord }>(
      `/api/research/experiments/${encodeURIComponent(experimentId)}`,
    ),
  createResearchExperiment: (payload: {
    title: string;
    hypothesis: string;
    targetCategory: string;
    enginesPlanned: string[];
    datasetRef: string;
  }) =>
    requestJson<{ experiment: ResearchExperimentRecord }>('/api/research/experiments', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateResearchExperiment: (
    experimentId: string,
    payload: {
      title?: string;
      hypothesis?: string;
      targetCategory?: string;
      enginesPlanned?: EngineId[];
      datasetRef?: string;
      status?: ResearchExperimentStatus;
    },
  ) =>
    requestJson<{ experiment: ResearchExperimentRecord }>(
      `/api/research/experiments/${encodeURIComponent(experimentId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      },
    ),
  addExperimentNote: (experimentId: string, note: string, author = 'local-session') =>
    requestJson<{ experiment: ResearchExperimentRecord }>(
      `/api/research/experiments/${encodeURIComponent(experimentId)}/notes`,
      {
        method: 'POST',
        body: JSON.stringify({ note, author }),
      },
    ),
  linkExperimentJob: (experimentId: string, jobId: string) =>
    requestJson<{ experiment: ResearchExperimentRecord }>(
      `/api/research/experiments/${encodeURIComponent(experimentId)}/jobs`,
      {
        method: 'POST',
        body: JSON.stringify({ jobId }),
      },
    ),
  // CI/CD & DevSecOps
  getCicdPolicies: () => requestJson<{ policies: CicdPolicyRecord[] }>('/api/cicd/policies'),
  getCicdPolicy: (policyId: string) =>
    requestJson<{ policy: CicdPolicyRecord; events: CicdWebhookEventRecord[] }>(
      `/api/cicd/policies/${encodeURIComponent(policyId)}`,
    ),
  createCicdPolicy: (payload: {
    name: string;
    triggerType: CicdTriggerType;
    failSeverityThreshold: RiskSeverity;
    requiredEngines: EngineId[];
    exportFormat: CicdExportFormat;
    enabled: boolean;
    notes: string;
  }) =>
    requestJson<{ policy: CicdPolicyRecord }>('/api/cicd/policies', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateCicdPolicy: (
    policyId: string,
    payload: {
      name?: string;
      triggerType?: CicdTriggerType;
      failSeverityThreshold?: RiskSeverity;
      requiredEngines?: EngineId[];
      exportFormat?: CicdExportFormat;
      enabled?: boolean;
      notes?: string;
    },
  ) =>
    requestJson<{ policy: CicdPolicyRecord }>(
      `/api/cicd/policies/${encodeURIComponent(policyId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      },
    ),
  evaluateCicdPolicy: (policyId: string) =>
    requestJson<{ evaluation: CicdGateEvaluationResult; event: CicdWebhookEventRecord }>(
      `/api/cicd/policies/${encodeURIComponent(policyId)}/evaluate`,
      { method: 'POST' },
    ),
  getCicdEvents: (policyId?: string) => {
    const qs = policyId ? `?policyId=${encodeURIComponent(policyId)}` : '';
    return requestJson<{ events: CicdWebhookEventRecord[] }>(`/api/cicd/events${qs}`);
  },
  recordLocalCicdEvent: (payload: {
    policyId: string;
    eventType: 'pull_request' | 'main_merge' | 'scheduled_nightly' | 'manual_cli' | 'local_evaluation';
    idempotencyKey: string;
    commitSha?: string;
    branch?: string;
    summary?: string;
  }) =>
    requestJson<{ event: CicdWebhookEventRecord; evaluation: CicdGateEvaluationResult }>(
      '/api/cicd/events/local',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  getCicdSarif: () => requestJson<Record<string, unknown>>('/api/cicd/sarif'),
  // Governance
  getGovernanceControls: (filters?: {
    q?: string;
    framework?: string;
    domain?: string;
    status?: string;
  }) => {
    const params = new URLSearchParams();
    if (filters?.q) params.set('q', filters.q);
    if (filters?.framework) params.set('framework', filters.framework);
    if (filters?.domain) params.set('domain', filters.domain);
    if (filters?.status) params.set('status', filters.status);
    const qs = params.toString();
    return requestJson<{ controls: GovernanceControlRecord[] }>(
      `/api/governance/controls${qs ? `?${qs}` : ''}`,
    );
  },
  getGovernanceControl: (controlId: string) =>
    requestJson<{ control: GovernanceControlRecord }>(
      `/api/governance/controls/${encodeURIComponent(controlId)}`,
    ),
  createGovernanceControl: (payload: {
    framework: string;
    controlCode: string;
    title: string;
    domain: string;
    status?: GovernanceStatus;
  }) =>
    requestJson<{ control: GovernanceControlRecord }>('/api/governance/controls', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateGovernanceControl: (
    controlId: string,
    payload: {
      framework?: string;
      controlCode?: string;
      title?: string;
      domain?: string;
      status?: GovernanceStatus;
      reviewNote?: string;
    },
  ) =>
    requestJson<{ control: GovernanceControlRecord }>(
      `/api/governance/controls/${encodeURIComponent(controlId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      },
    ),
  addGovernanceEvidence: (
    controlId: string,
    payload: { findingId?: string | null; evidenceNote: string },
  ) =>
    requestJson<{ control: GovernanceControlRecord; linkId: string }>(
      `/api/governance/controls/${encodeURIComponent(controlId)}/evidence`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  deleteGovernanceEvidence: (linkId: string) =>
    requestJson<{ deleted: boolean; id: string; control: GovernanceControlRecord | null }>(
      `/api/governance/evidence/${encodeURIComponent(linkId)}`,
      { method: 'DELETE' },
    ),
  getAuditLogs: () =>
    requestJson<{
      logs: Array<{
        id: string;
        timestamp: string;
        actor: string;
        action: string;
        resourceType: string;
        resourceId: string;
        details: string;
      }>;
    }>('/api/audit'),
};
