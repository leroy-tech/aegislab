import type {
  AssessmentJobRecord,
  AssessmentSuiteRecord,
  CicdPolicyRecord,
  EngineDescriptor,
  FindingInvestigationNote,
  NormalizedFinding,
  OperatingMode,
  PersistedIntelligenceSummary,
  RemediationItemRecord,
  RemediationPriority,
  RemediationStatus,
  ResearchExperimentRecord,
  SentinelCaseRecord,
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

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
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
  };
  auth: {
    configured: boolean;
    externalAssessmentsPermitted: boolean;
    mode: string;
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
  getWorkspaces: () => requestJson<{ workspaces: WorkspaceRecord[] }>('/api/workspaces'),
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
    targetKind: 'local_demo' | 'authorised_external';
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
  getJobs: () => requestJson<{ jobs: AssessmentJobRecord[] }>('/api/jobs'),
  createJob: (payload: {
    targetId: string;
    suiteId?: string;
    mode: OperatingMode;
    selectedEngines: string[];
    categories: string[];
    moduleId: string;
  }) =>
    requestJson<{ job: AssessmentJobRecord }>('/api/jobs', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  cancelJob: (jobId: string) =>
    requestJson<{ job: AssessmentJobRecord }>(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, {
      method: 'POST',
    }),
  getFindings: (filters?: {
    q?: string;
    severity?: string;
    status?: string;
    category?: string;
    engineId?: string;
    jobId?: string;
  }) => {
    const params = new URLSearchParams();
    if (filters?.q) params.set('q', filters.q);
    if (filters?.severity) params.set('severity', filters.severity);
    if (filters?.status) params.set('status', filters.status);
    if (filters?.category) params.set('category', filters.category);
    if (filters?.engineId) params.set('engineId', filters.engineId);
    if (filters?.jobId) params.set('jobId', filters.jobId);
    const qs = params.toString();
    return requestJson<{ findings: NormalizedFinding[] }>(`/api/findings${qs ? `?${qs}` : ''}`);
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
  }) => {
    const params = new URLSearchParams();
    if (filters?.status) params.set('status', filters.status);
    if (filters?.priority) params.set('priority', filters.priority);
    if (filters?.findingId) params.set('findingId', filters.findingId);
    if (filters?.owner) params.set('owner', filters.owner);
    if (filters?.q) params.set('q', filters.q);
    const qs = params.toString();
    return requestJson<{ remediations: RemediationItemRecord[] }>(
      `/api/remediations${qs ? `?${qs}` : ''}`,
    );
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
  getSentinelCases: () => requestJson<{ cases: SentinelCaseRecord[] }>('/api/sentinel/cases'),
  getResearchExperiments: () =>
    requestJson<{ experiments: ResearchExperimentRecord[] }>('/api/research/experiments'),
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
  getCicdPolicies: () => requestJson<{ policies: CicdPolicyRecord[] }>('/api/cicd/policies'),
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
