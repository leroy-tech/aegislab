/**
 * Service Boundary Contracts — AegisLab Unified
 *
 * This module defines the TypeScript interfaces separating the React frontend
 * from future backend API services and Python security-engine workers.
 *
 * No network calls, API keys, credentials, or simulated backend engines live
 * in this layer. Implementations will be injected once backend infrastructure
 * is provisioned.
 */

export type ServiceAvailability = 'not_connected' | 'contract_defined' | 'planned';

export interface ServiceBoundaryDescriptor {
  contractName: string;
  layer: 'Backend API' | 'Python Security Engine' | 'Storage & Audit';
  description: string;
  availability: ServiceAvailability;
  interfaceSnippet: string;
  securityNotes: string[];
}

export interface AssessmentExecutionContract {
  submitSuite(request: {
    suiteId: string;
    targetProfileId: string;
    requestedBy: string;
  }): Promise<{ jobId: string; acceptedAt: string }>;
  getSuiteStatus(jobId: string): Promise<{
    jobId: string;
    state: 'queued' | 'running' | 'completed' | 'cancelled' | 'failed';
  }>;
}

export interface PythonSecurityEngineContract {
  evaluatePromptSuite(payload: {
    campaignId: string;
    probesetRef: string;
  }): Promise<{ runId: string; engineVersion: string }>;
  validateRagPipeline(payload: {
    indexRef: string;
    policyBundleRef: string;
  }): Promise<{ runId: string }>;
  inspectAgentToolGraph(payload: {
    manifestRef: string;
  }): Promise<{ runId: string }>;
}

export interface IntegrationRegistryContract {
  listConnectors(): Promise<Array<{ id: string; configured: boolean }>>;
  verifyConnectorHealth(connectorId: string): Promise<{
    connectorId: string;
    reachable: boolean;
    checkedAt: string;
  }>;
}

export interface AuditLedgerContract {
  appendEvent(event: {
    actorId: string;
    action: string;
    resourceType: string;
    resourceId: string;
  }): Promise<{ eventId: string; recordedAt: string }>;
  exportArchive(range: { fromIso: string; toIso: string }): Promise<{ downloadUrl: string }>;
}

export interface ReportGeneratorContract {
  buildExecutiveReport(params: {
    assessmentIds: string[];
    format: 'pdf' | 'json' | 'csv';
  }): Promise<{ reportId: string; generatedAt: string }>;
}

export const SERVICE_BOUNDARY_DESCRIPTORS: Record<string, ServiceBoundaryDescriptor> = {
  AssessmentExecutionContract: {
    contractName: 'AssessmentExecutionContract',
    layer: 'Backend API',
    description:
      'Coordinates assessment scheduling, role authorization, and lifecycle tracking between the UI and future backend orchestration.',
    availability: 'contract_defined',
    interfaceSnippet: `export interface AssessmentExecutionContract {
  submitSuite(request: {
    suiteId: string;
    targetProfileId: string;
    requestedBy: string;
  }): Promise<{ jobId: string; acceptedAt: string }>;

  getSuiteStatus(jobId: string): Promise<{
    jobId: string;
    state: 'queued' | 'running' | 'completed' | 'cancelled' | 'failed';
  }>;
}`,
    securityNotes: [
      'Credentials and model provider keys remain strictly server-side.',
      'All job requests require server-side authentication and RBAC checks.',
      'Frontend never invokes security probes directly from the browser.',
    ],
  },
  PythonSecurityEngineContract: {
    contractName: 'PythonSecurityEngineContract',
    layer: 'Python Security Engine',
    description:
      'Dedicated boundary for future isolated Python evaluation workers handling adversarial probes, RAG retrieval checks, and agent tool-graph analysis.',
    availability: 'not_connected',
    interfaceSnippet: `export interface PythonSecurityEngineContract {
  evaluatePromptSuite(payload: {
    campaignId: string;
    probesetRef: string;
  }): Promise<{ runId: string; engineVersion: string }>;

  validateRagPipeline(payload: {
    indexRef: string;
    policyBundleRef: string;
  }): Promise<{ runId: string }>;

  inspectAgentToolGraph(payload: {
    manifestRef: string;
  }): Promise<{ runId: string }>;
}`,
    securityNotes: [
      'Worker runs in an isolated backend network segment with explicit egress policies.',
      'Payloads pass immutable references rather than raw sensitive documents.',
      'Zero local mock execution is performed in the frontend foundation.',
    ],
  },
  IntegrationRegistryContract: {
    contractName: 'IntegrationRegistryContract',
    layer: 'Backend API',
    description:
      'Enumerates and validates server-managed connectors for model gateways, vector stores, and issue trackers without returning secret values.',
    availability: 'not_connected',
    interfaceSnippet: `export interface IntegrationRegistryContract {
  listConnectors(): Promise<Array<{
    id: string;
    configured: boolean;
  }>>;

  verifyConnectorHealth(connectorId: string): Promise<{
    connectorId: string;
    reachable: boolean;
    checkedAt: string;
  }>;
}`,
    securityNotes: [
      'API keys are injected solely via server environment or secret manager.',
      'Only boolean configuration state and health timestamps reach the browser.',
    ],
  },
  AuditLedgerContract: {
    contractName: 'AuditLedgerContract',
    layer: 'Storage & Audit',
    description:
      'Reserved interface for append-only backend audit records, compliance exports, and forensic event chaining.',
    availability: 'planned',
    interfaceSnippet: `export interface AuditLedgerContract {
  appendEvent(event: {
    actorId: string;
    action: string;
    resourceType: string;
    resourceId: string;
  }): Promise<{ eventId: string; recordedAt: string }>;

  exportArchive(range: {
    fromIso: string;
    toIso: string;
  }): Promise<{ downloadUrl: string }>;
}`,
    securityNotes: [
      'Current frontend session logs are stored only in browser memory/localStorage.',
      'Production audit logs must be written server-side to tamper-evident storage.',
    ],
  },
  ReportGeneratorContract: {
    contractName: 'ReportGeneratorContract',
    layer: 'Backend API',
    description:
      'Handles deterministic generation of executive summaries, technical evidence packets, and governance exports.',
    availability: 'planned',
    interfaceSnippet: `export interface ReportGeneratorContract {
  buildExecutiveReport(params: {
    assessmentIds: string[];
    format: 'pdf' | 'json' | 'csv';
  }): Promise<{ reportId: string; generatedAt: string }>;
}`,
    securityNotes: [
      'Server-side rendering prevents client-side tampering with evidence figures.',
      'Exported files should carry provenance metadata distinguishing demo vs. verified runs.',
    ],
  },
};
