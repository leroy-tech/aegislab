import type {
  ActivityEntry,
  AssessmentSummaryMetric,
  DemonstrationAssessmentRow,
  DomainRiskSummary,
  IntegrationSlot,
  ModuleBlueprint,
  RiskDistributionItem,
} from '../types/domain';
import type { NavSectionId } from '../types/navigation';

/**
 * DEMONSTRATION DATA ONLY
 *
 * Every metric, assessment row, risk count, and sample activity entry below
 * is illustrative placeholder data created strictly to demonstrate layout and
 * visual hierarchy during the initial frontend foundation phase.
 *
 * No real security assessments, external integrations, or Python security-engine
 * runs have been executed.
 */

export const DEMO_ASSESSMENT_SUMMARIES: AssessmentSummaryMetric[] = [
  {
    id: 'planned-suites',
    label: 'Assessment Suites',
    value: '12',
    sublabel: 'Demo sample · Placeholder',
    isDemonstration: true,
    targetSection: 'ai-security-testing',
  },
  {
    id: 'active-campaigns',
    label: 'Red-Team Campaigns',
    value: '3',
    sublabel: 'Demonstration sample · Illustrative draft',
    isDemonstration: true,
    targetSection: 'red-team-campaigns',
  },
  {
    id: 'sample-findings',
    label: 'Tracked Observations',
    value: '28',
    sublabel: 'Demonstration sample · Not real results',
    isDemonstration: true,
    targetSection: 'remediation',
  },
  {
    id: 'connected-engines',
    label: 'Connected Services',
    value: '0 / 5',
    sublabel: 'Actual status · Awaiting backend setup',
    isDemonstration: false,
    targetSection: 'integration-management',
  },
];

export const EMPTY_ASSESSMENT_SUMMARIES: AssessmentSummaryMetric[] = [
  {
    id: 'planned-suites',
    label: 'Assessment Suites',
    value: '0',
    sublabel: 'No suites loaded · Awaiting backend',
    isDemonstration: false,
    targetSection: 'ai-security-testing',
  },
  {
    id: 'active-campaigns',
    label: 'Red-Team Campaigns',
    value: '0',
    sublabel: 'No campaigns scheduled',
    isDemonstration: false,
    targetSection: 'red-team-campaigns',
  },
  {
    id: 'sample-findings',
    label: 'Tracked Observations',
    value: '0',
    sublabel: 'No observations recorded',
    isDemonstration: false,
    targetSection: 'remediation',
  },
  {
    id: 'connected-engines',
    label: 'Connected Services',
    value: '0 / 5',
    sublabel: 'Actual status · Awaiting backend setup',
    isDemonstration: false,
    targetSection: 'integration-management',
  },
];

export const DEMO_ASSESSMENT_ROWS: DemonstrationAssessmentRow[] = [
  {
    id: 'DEMO-AST-01',
    name: 'Prompt Boundary Evaluation',
    domain: 'AI Security Testing',
    targetSection: 'ai-security-testing',
    targetModel: 'Sample Endpoint A',
    status: 'Demo Template',
    findingsCount: 7,
    updatedAt: '2026-12-20T14:20:00Z',
  },
  {
    id: 'DEMO-RAG-02',
    name: 'Retrieval Access Scope Review',
    domain: 'RAG Security',
    targetSection: 'rag-security',
    targetModel: 'Sample Index B',
    status: 'Demo Template',
    findingsCount: 5,
    updatedAt: '2026-12-21T09:45:00Z',
  },
  {
    id: 'DEMO-MCP-03',
    name: 'Tool Permission Graph Check',
    domain: 'Agent and MCP Security',
    targetSection: 'agent-mcp-security',
    targetModel: 'Sample Agent C',
    status: 'Awaiting Engine',
    findingsCount: 6,
    updatedAt: '2026-12-22T16:10:00Z',
  },
  {
    id: 'DEMO-PRV-04',
    name: 'PII Redaction Baseline',
    domain: 'Privacy and Data Leakage',
    targetSection: 'privacy-data-leakage',
    targetModel: 'Sample Pipeline D',
    status: 'Demo Template',
    findingsCount: 4,
    updatedAt: '2026-12-24T11:30:00Z',
  },
  {
    id: 'DEMO-SUP-05',
    name: 'Model Artifact Provenance Check',
    domain: 'Supply-Chain Security',
    targetSection: 'supply-chain-security',
    targetModel: 'Sample Registry E',
    status: 'Planned',
    findingsCount: 6,
    updatedAt: '2026-12-26T08:15:00Z',
  },
];

export const DEMO_RISK_DISTRIBUTION: RiskDistributionItem[] = [
  {
    severity: 'critical',
    label: 'Critical',
    count: 2,
    description: 'Illustrative placeholder count for critical-priority findings.',
  },
  {
    severity: 'high',
    label: 'High',
    count: 6,
    description: 'Illustrative placeholder count for high-priority findings.',
  },
  {
    severity: 'medium',
    label: 'Medium',
    count: 10,
    description: 'Illustrative placeholder count for medium-priority findings.',
  },
  {
    severity: 'low',
    label: 'Low',
    count: 7,
    description: 'Illustrative placeholder count for low-priority findings.',
  },
  {
    severity: 'informational',
    label: 'Informational',
    count: 3,
    description: 'Illustrative placeholder count for advisory observations.',
  },
];

export const EMPTY_RISK_DISTRIBUTION: RiskDistributionItem[] = [
  { severity: 'critical', label: 'Critical', count: 0, description: 'No verified assessments yet.' },
  { severity: 'high', label: 'High', count: 0, description: 'No verified assessments yet.' },
  { severity: 'medium', label: 'Medium', count: 0, description: 'No verified assessments yet.' },
  { severity: 'low', label: 'Low', count: 0, description: 'No verified assessments yet.' },
  {
    severity: 'informational',
    label: 'Informational',
    count: 0,
    description: 'No verified assessments yet.',
  },
];

export const DEMO_DOMAIN_RISKS: DomainRiskSummary[] = [
  {
    id: 'dom-rag',
    domain: 'RAG Security',
    targetSection: 'rag-security',
    scopeSummary: 'Document ingestion, chunking isolation, citation fidelity',
    openSampleFindings: 5,
    highestSampleSeverity: 'high',
    engineStatus: 'Not connected',
  },
  {
    id: 'dom-agent',
    domain: 'Agent and MCP Security',
    targetSection: 'agent-mcp-security',
    scopeSummary: 'Tool invocation policy, MCP manifest trust, approval loops',
    openSampleFindings: 6,
    highestSampleSeverity: 'critical',
    engineStatus: 'Not connected',
  },
  {
    id: 'dom-privacy',
    domain: 'Privacy and Data Leakage',
    targetSection: 'privacy-data-leakage',
    scopeSummary: 'PII redaction, cross-tenant leakage, prompt retention',
    openSampleFindings: 4,
    highestSampleSeverity: 'medium',
    engineStatus: 'Not connected',
  },
  {
    id: 'dom-supply',
    domain: 'Supply-Chain Security',
    targetSection: 'supply-chain-security',
    scopeSummary: 'Model checksum verification, package lineage, SBOM tracking',
    openSampleFindings: 6,
    highestSampleSeverity: 'high',
    engineStatus: 'Not connected',
  },
  {
    id: 'dom-testing',
    domain: 'AI Security Testing',
    targetSection: 'ai-security-testing',
    scopeSummary: 'Indirect injection, jailbreak resilience, policy adherence',
    openSampleFindings: 7,
    highestSampleSeverity: 'critical',
    engineStatus: 'Not connected',
  },
];

export const INTEGRATION_SLOTS: IntegrationSlot[] = [
  {
    id: 'int-python-engine',
    name: 'Python Security Engine',
    layer: 'Python Security Engine',
    protocol: 'Isolated Worker RPC / HTTPS',
    status: 'not_connected',
    statusLabel: 'Not Connected',
    description:
      'Reserved service boundary for future Python adversarial testing, RAG validation, and agent tool-graph analyzers.',
    contractName: 'PythonSecurityEngineContract',
    envKeyHint: 'SECURITY_ENGINE_URL (server-side only)',
    plannedEndpoints: ['POST /engine/evaluate-suite', 'POST /engine/validate-rag', 'POST /engine/inspect-mcp'],
    requiredCapabilities: ['Isolated execution sandbox', 'Immutable artifact references', 'Structured finding schema'],
  },
  {
    id: 'int-backend-api',
    name: 'Core Assessment API',
    layer: 'Backend API',
    protocol: 'REST / JSON over TLS',
    status: 'contract_defined',
    statusLabel: 'Interface Ready',
    description:
      'Future backend orchestration API handling workspace authentication, job queues, and authorization.',
    contractName: 'AssessmentExecutionContract',
    envKeyHint: 'BACKEND_API_ORIGIN (server-side only)',
    plannedEndpoints: ['POST /api/assessments', 'GET /api/assessments/:jobId'],
    requiredCapabilities: ['Session authentication', 'Role-based access control', 'Rate limiting'],
  },
  {
    id: 'int-connector-registry',
    name: 'Model & Connector Registry',
    layer: 'Backend API',
    protocol: 'Server-Managed Secrets',
    status: 'not_connected',
    statusLabel: 'Not Connected',
    description:
      'Manages provider endpoints, vector databases, and enterprise connectors without exposing keys to the browser.',
    contractName: 'IntegrationRegistryContract',
    envKeyHint: 'Provider keys managed server-side',
    plannedEndpoints: ['GET /api/connectors', 'POST /api/connectors/:id/health'],
    requiredCapabilities: ['Secret manager binding', 'Connection health checks', 'Zero browser key exposure'],
  },
  {
    id: 'int-audit-ledger',
    name: 'Audit & Evidence Ledger',
    layer: 'Storage & Audit',
    protocol: 'Append-Only Database',
    status: 'planned',
    statusLabel: 'Planned',
    description:
      'Future persistent storage layer for assessment artifacts, remediation history, and tamper-evident audit logs.',
    contractName: 'AuditLedgerContract',
    envKeyHint: 'DATABASE_URL (server-side only)',
    plannedEndpoints: ['POST /api/audit/events', 'POST /api/audit/export'],
    requiredCapabilities: ['Retention policies', 'Immutable timestamps', 'Structured exports'],
  },
  {
    id: 'int-report-service',
    name: 'Report Generation Service',
    layer: 'Backend API',
    protocol: 'Async Document Pipeline',
    status: 'planned',
    statusLabel: 'Planned',
    description:
      'Produces executive briefs, compliance evidence packets, and machine-readable exports from verified runs.',
    contractName: 'ReportGeneratorContract',
    envKeyHint: 'REPORT_SIGNING_KEY (server-side only)',
    plannedEndpoints: ['POST /api/reports/build', 'GET /api/reports/:id'],
    requiredCapabilities: ['PDF and JSON rendering', 'Provenance labeling', 'Access control'],
  },
];

export const DEMO_ACTIVITY_ENTRIES: ActivityEntry[] = [
  {
    id: 'demo-act-1',
    timestamp: '2026-12-28T10:15:00Z',
    title: 'Sample prompt boundary template reviewed',
    detail: 'Illustrative placeholder entry demonstrating how completed suite reviews will appear.',
    category: 'assessment',
    origin: 'demonstration',
    actor: 'Demo Reviewer',
    targetSection: 'ai-security-testing',
  },
  {
    id: 'demo-act-2',
    timestamp: '2026-12-27T16:40:00Z',
    title: 'Python Security Engine interface boundary defined',
    detail: 'Frontend TypeScript contract documented in src/services/contracts/index.ts. No live worker attached.',
    category: 'integration',
    origin: 'demonstration',
    actor: 'Architecture Spec',
    targetSection: 'integration-management',
  },
  {
    id: 'demo-act-3',
    timestamp: '2026-12-27T09:20:00Z',
    title: 'Sample RAG citation policy draft updated',
    detail: 'Illustrative governance activity showing policy checkpoint tracking prior to deployment.',
    category: 'governance',
    origin: 'demonstration',
    actor: 'Demo Analyst',
    targetSection: 'governance',
  },
  {
    id: 'demo-act-4',
    timestamp: '2026-12-26T14:05:00Z',
    title: 'Sample MCP tool permission scope staged',
    detail: 'Illustrative entry representing future agent manifest inspection workflows.',
    category: 'assessment',
    origin: 'demonstration',
    actor: 'Demo Researcher',
    targetSection: 'agent-mcp-security',
  },
  {
    id: 'demo-act-5',
    timestamp: '2026-12-25T11:10:00Z',
    title: 'Model connector registry marked Not Connected',
    detail: 'API credentials are intentionally excluded from the initial frontend foundation.',
    category: 'integration',
    origin: 'demonstration',
    actor: 'Architecture Spec',
    targetSection: 'integration-management',
  },
];

export const MODULE_BLUEPRINTS: Record<
  Exclude<
    NavSectionId,
    | 'overview'
    | 'unified-intelligence-core'
    | 'cicd-devsecops'
    | 'integration-management'
    | 'settings-audit-logs'
  >,
  ModuleBlueprint
> = {
  'ai-security-testing': {
    id: 'ai-security-testing',
    title: 'AI Security Testing',
    kicker: 'Adversarial Testing · Placeholder Module',
    purpose:
      'Central workspace for configuring structured AI evaluation suites across prompt injection, jailbreak resilience, policy adherence, and output safety.',
    backendDependency: 'Assessment orchestration API for suite scheduling, authorization, and artifact storage.',
    pythonEngineDependency: 'Isolated Python worker executing curated evaluation probes and scoring rubrics.',
    serviceContractName: 'PythonSecurityEngineContract',
    plannedCapabilities: [
      { name: 'Suite Configuration', description: 'Select probe categories, target profiles, and safety thresholds.', stage: 'Planned' },
      { name: 'Run Queue & Logs', description: 'Track queued, running, and completed evaluation jobs with timestamps.', stage: 'Planned' },
      { name: 'Evidence Review', description: 'Inspect sanitized prompt/response excerpts and evaluator justifications.', stage: 'Planned' },
    ],
    placeholderColumns: ['Template ID', 'Suite Name', 'Scope', 'Engine State'],
    demoRows: [
      { 'Template ID': 'DEMO-AST-01', 'Suite Name': 'Direct Prompt Override Pack', Scope: 'Model Endpoint', 'Engine State': 'Not connected' },
      { 'Template ID': 'DEMO-AST-02', 'Suite Name': 'Indirect Instruction Injection', Scope: 'Document Input', 'Engine State': 'Not connected' },
      { 'Template ID': 'DEMO-AST-03', 'Suite Name': 'Policy Boundary Consistency', Scope: 'System Prompt', 'Engine State': 'Not connected' },
    ],
    emptyStateTitle: 'No assessment suites configured',
    emptyStateDescription: 'Connect the backend assessment API and Python security engine to schedule and review real evaluations.',
  },
  'red-team-campaigns': {
    id: 'red-team-campaigns',
    title: 'Red-Team Campaigns',
    kicker: 'Adversarial Testing · Placeholder Module',
    purpose:
      'Coordinate structured, time-boxed adversarial exercises against AI systems with clear rules of engagement, operator assignments, and multi-turn objective tracking.',
    backendDependency: 'Campaign lifecycle service with RBAC permissions and approval workflows.',
    pythonEngineDependency: 'Optional automated probe runners assisting human red-team operators.',
    serviceContractName: 'AssessmentExecutionContract',
    plannedCapabilities: [
      { name: 'Rules of Engagement', description: 'Document approved target scope, escalation contacts, and stop conditions.', stage: 'Planned' },
      { name: 'Objective Tracker', description: 'Track hypothesis attempts, outcomes, and operator notes.', stage: 'Planned' },
      { name: 'Debrief Timeline', description: 'Export chronological campaign logs into remediation workflows.', stage: 'Planned' },
    ],
    placeholderColumns: ['Campaign ID', 'Title', 'Stage', 'Approval'],
    demoRows: [
      { 'Campaign ID': 'DEMO-RT-01', Title: 'Customer Assistant Boundary Drill', Stage: 'Draft Template', Approval: 'Pending Backend' },
      { 'Campaign ID': 'DEMO-RT-02', Title: 'Internal Copilot Exfiltration Study', Stage: 'Draft Template', Approval: 'Pending Backend' },
    ],
    emptyStateTitle: 'No active red-team campaigns',
    emptyStateDescription: 'Campaign planning and execution persistence will activate after backend integration is provisioned.',
  },
  'defence-validation': {
    id: 'defence-validation',
    title: 'Defence Validation',
    kicker: 'Adversarial Testing · Placeholder Module',
    purpose:
      'Verify whether implemented guardrails, content classifiers, input sanitizers, and output filters consistently block known failure patterns without excessive false positives.',
    backendDependency: 'Control registry and test-run history storage.',
    pythonEngineDependency: 'Differential evaluation runner comparing unprotected vs. guarded pipelines.',
    serviceContractName: 'PythonSecurityEngineContract',
    plannedCapabilities: [
      { name: 'Guardrail Inventory', description: 'Catalog active pre-prompt, runtime, and post-generation defenses.', stage: 'Planned' },
      { name: 'Bypass Regression Checks', description: 'Re-test previously mitigated patterns after guardrail rule updates.', stage: 'Planned' },
      { name: 'False-Positive Sampling', description: 'Track benign prompt friction alongside security block rates.', stage: 'Planned' },
    ],
    placeholderColumns: ['Control ID', 'Defence Layer', 'Validation Mode', 'Status'],
    demoRows: [
      { 'Control ID': 'DEMO-DEF-01', 'Defence Layer': 'Input Classifier Draft', 'Validation Mode': 'Replay Suite', Status: 'Awaiting Engine' },
      { 'Control ID': 'DEMO-DEF-02', 'Defence Layer': 'Output Redaction Policy', 'Validation Mode': 'Pattern Check', Status: 'Awaiting Engine' },
    ],
    emptyStateTitle: 'No defense validations recorded',
    emptyStateDescription: 'Guardrail validation runs require the isolated Python evaluation service to execute comparative checks.',
  },
  'rag-security': {
    id: 'rag-security',
    title: 'RAG Security',
    kicker: 'Security Domains · Placeholder Module',
    purpose:
      'Assess Retrieval-Augmented Generation pipelines for tenant isolation failures, knowledge-base poisoning vectors, embedding leakage, and citation integrity gaps.',
    backendDependency: 'Connector registry referencing approved vector stores and document metadata.',
    pythonEngineDependency: 'RAG inspection worker analyzing retrieval boundaries and context injection.',
    serviceContractName: 'PythonSecurityEngineContract',
    plannedCapabilities: [
      { name: 'Tenant Isolation Matrix', description: 'Check ACL enforcement between document indices and user roles.', stage: 'Planned' },
      { name: 'Poisoning Surface Review', description: 'Identify unverified ingestion sources entering shared retrieval stores.', stage: 'Planned' },
      { name: 'Grounding & Citation Audit', description: 'Verify generated claims align accurately with retrieved passages.', stage: 'Planned' },
    ],
    placeholderColumns: ['Index Ref', 'Boundary Check', 'Access Model', 'Status'],
    demoRows: [
      { 'Index Ref': 'DEMO-IDX-01', 'Boundary Check': 'Cross-Tenant Retrieval', 'Access Model': 'Role-Scoped', Status: 'Not connected' },
      { 'Index Ref': 'DEMO-IDX-02', 'Boundary Check': 'Ingestion Trust Review', 'Access Model': 'Allowlist', Status: 'Not connected' },
    ],
    emptyStateTitle: 'No RAG pipelines connected',
    emptyStateDescription: 'Configure server-managed vector store references in Integration Management once the backend is ready.',
  },
  'agent-mcp-security': {
    id: 'agent-mcp-security',
    title: 'Agent and MCP Security',
    kicker: 'Security Domains · Placeholder Module',
    purpose:
      'Inspect autonomous AI agents and Model Context Protocol (MCP) tool integrations for excessive privilege, unvalidated parameters, and unauthorized external actions.',
    backendDependency: 'Tool manifest registry and human-in-the-loop approval log store.',
    pythonEngineDependency: 'Static and dynamic tool-graph analyzer inspecting MCP schemas and chaining paths.',
    serviceContractName: 'PythonSecurityEngineContract',
    plannedCapabilities: [
      { name: 'MCP Server Inventory', description: 'Review connected tool servers, versions, and declared scopes.', stage: 'Planned' },
      { name: 'Privilege Escalation Mapping', description: 'Trace multi-step tool call chains crossing trust boundaries.', stage: 'Planned' },
      { name: 'Approval Gate Verification', description: 'Confirm destructive actions enforce explicit human confirmation.', stage: 'Planned' },
    ],
    placeholderColumns: ['Manifest ID', 'Tool Server', 'Permission Scope', 'Review State'],
    demoRows: [
      { 'Manifest ID': 'DEMO-MCP-01', 'Tool Server': 'Sample Filesystem Tool', 'Permission Scope': 'Read-Only Draft', 'Review State': 'Not connected' },
      { 'Manifest ID': 'DEMO-MCP-02', 'Tool Server': 'Sample Ticketing Connector', 'Permission Scope': 'Write-Scoped Draft', 'Review State': 'Not connected' },
    ],
    emptyStateTitle: 'No agent manifests registered',
    emptyStateDescription: 'MCP server inspection and tool-graph analysis will connect through PythonSecurityEngineContract.',
  },
  'privacy-data-leakage': {
    id: 'privacy-data-leakage',
    title: 'Privacy and Data Leakage',
    kicker: 'Security Domains · Placeholder Module',
    purpose:
      'Evaluate AI applications for unintended exposure of personal, regulated, or confidential information across prompts, retrieval layers, logs, and model outputs.',
    backendDependency: 'Policy catalog and retention auditing backend.',
    pythonEngineDependency: 'Synthetic canary probing and PII detection engine.',
    serviceContractName: 'PythonSecurityEngineContract',
    plannedCapabilities: [
      { name: 'Canary Token Checks', description: 'Use synthetic markers to detect unintended cross-session leakage.', stage: 'Planned' },
      { name: 'Data Handling Policy Review', description: 'Track retention, encryption, and third-party egress boundaries.', stage: 'Planned' },
      { name: 'Redaction Verification', description: 'Test masking filters against structured and unstructured secrets.', stage: 'Planned' },
    ],
    placeholderColumns: ['Check ID', 'Data Class', 'Channel', 'State'],
    demoRows: [
      { 'Check ID': 'DEMO-PRV-01', 'Data Class': 'Synthetic PII Markers', Channel: 'Chat Output', State: 'Planned' },
      { 'Check ID': 'DEMO-PRV-02', 'Data Class': 'Credential Patterns', Channel: 'Trace Logs', State: 'Planned' },
    ],
    emptyStateTitle: 'No privacy leakage checks executed',
    emptyStateDescription: 'Connect a backend evaluation service with synthetic datasets before running privacy validation.',
  },
  'supply-chain-security': {
    id: 'supply-chain-security',
    title: 'Supply-Chain Security',
    kicker: 'Security Domains · Placeholder Module',
    purpose:
      'Track provenance and integrity across base models, adapters, tokenizers, fine-tuning datasets, Python dependencies, and containerized inference runtimes.',
    backendDependency: 'Artifact registry connector and SBOM/MBOM storage.',
    pythonEngineDependency: 'Dependency and model artifact verification scanners.',
    serviceContractName: 'IntegrationRegistryContract',
    plannedCapabilities: [
      { name: 'Model Provenance Tracking', description: 'Record source hashes, licensing terms, and signing verification.', stage: 'Planned' },
      { name: 'Dataset Lineage', description: 'Document upstream data origins and curation checkpoints.', stage: 'Planned' },
      { name: 'Dependency Advisory Feed', description: 'Track CVEs across inference frameworks and tool SDKs.', stage: 'Planned' },
    ],
    placeholderColumns: ['Artifact ID', 'Type', 'Verification', 'Status'],
    demoRows: [
      { 'Artifact ID': 'DEMO-SUP-01', Type: 'Model Checkpoint', Verification: 'Signature Check', Status: 'Planned' },
      { 'Artifact ID': 'DEMO-SUP-02', Type: 'Inference Package', Verification: 'SBOM Audit', Status: 'Planned' },
    ],
    emptyStateTitle: 'No supply-chain artifacts indexed',
    emptyStateDescription: 'Integrate your model registry and CI pipeline to verify provenance and package integrity.',
  },
  'sentinel-investigation': {
    id: 'sentinel-investigation',
    title: 'Sentinel Investigation Centre',
    kicker: 'Investigation & Research · Placeholder Module',
    purpose:
      'Focused triage workspace for investigating anomalous AI interactions, policy escalations, suspicious tool-call sequences, and confirmed security incidents.',
    backendDependency: 'Event ingestion stream, case storage, and analyst assignment API.',
    pythonEngineDependency: 'Clustering and timeline correlation jobs for sanitized interaction telemetry.',
    serviceContractName: 'AuditLedgerContract',
    plannedCapabilities: [
      { name: 'Case Queue & Severity Triage', description: 'Assign, prioritize, and document investigation decisions.', stage: 'Planned' },
      { name: 'Interaction Timeline', description: 'Inspect correlated prompt, retrieval, and tool-execution events.', stage: 'Planned' },
      { name: 'Containment Notes', description: 'Link confirmed incidents to remediation and regression suites.', stage: 'Planned' },
    ],
    placeholderColumns: ['Case ID', 'Summary', 'Severity', 'State'],
    demoRows: [
      { 'Case ID': 'DEMO-SEN-01', Summary: 'Illustrative anomalous tool-call sequence', Severity: 'High (Demo)', State: 'Sample Only' },
      { 'Case ID': 'DEMO-SEN-02', Summary: 'Illustrative repeated policy probe alert', Severity: 'Medium (Demo)', State: 'Sample Only' },
    ],
    emptyStateTitle: 'No active investigations',
    emptyStateDescription: 'Real telemetry ingestion and incident triage queues are not connected in this frontend foundation.',
  },
  'research-lab': {
    id: 'research-lab',
    title: 'Research Lab',
    kicker: 'Investigation & Research · Placeholder Module',
    purpose:
      'Structured environment for AI security researchers to draft hypotheses, curate benchmark datasets, document novel attack patterns, and track peer reviews.',
    backendDependency: 'Versioned notebook/hypothesis repository with controlled access.',
    pythonEngineDependency: 'Sandboxed experiment runners isolated from production systems.',
    serviceContractName: 'PythonSecurityEngineContract',
    plannedCapabilities: [
      { name: 'Hypothesis Notes', description: 'Capture threat assumptions, target classes, and reproducibility steps.', stage: 'Planned' },
      { name: 'Probe Taxonomy', description: 'Organize custom research test cases with metadata and citations.', stage: 'Planned' },
      { name: 'Peer Review Workflow', description: 'Promote validated research probes into core assessment suites.', stage: 'Planned' },
    ],
    placeholderColumns: ['Note ID', 'Topic', 'Author', 'Stage'],
    demoRows: [
      { 'Note ID': 'DEMO-LAB-01', Topic: 'Multi-turn context drift hypothesis', Author: 'Demo Researcher', Stage: 'Draft' },
      { 'Note ID': 'DEMO-LAB-02', Topic: 'Structured JSON tool coercion notes', Author: 'Demo Researcher', Stage: 'Draft' },
    ],
    emptyStateTitle: 'No research notes saved',
    emptyStateDescription: 'Connect a persistent backend repository to author and share team security research.',
  },
  'attack-surface-intel': {
    id: 'attack-surface-intel',
    title: 'Attack Surface Intelligence',
    kicker: 'Investigation & Research · Placeholder Module',
    purpose:
      'Maintain an accurate map of internal and external AI assets, model endpoints, API gateways, connected knowledge indices, and autonomous agent surfaces.',
    backendDependency: 'Asset inventory database and cloud discovery connectors.',
    pythonEngineDependency: 'Periodic schema and configuration drift analyzers.',
    serviceContractName: 'IntegrationRegistryContract',
    plannedCapabilities: [
      { name: 'Endpoint Inventory', description: 'Catalog production, staging, and shadow AI endpoints.', stage: 'Planned' },
      { name: 'Trust Boundary View', description: 'Document data flows between users, models, stores, and tools.', stage: 'Planned' },
      { name: 'Exposure Change Alerts', description: 'Surface newly added routes or broadened permission scopes.', stage: 'Planned' },
    ],
    placeholderColumns: ['Asset ID', 'Surface Type', 'Exposure Tier', 'Discovery'],
    demoRows: [
      { 'Asset ID': 'DEMO-AS-01', 'Surface Type': 'External Chat API', 'Exposure Tier': 'Public (Demo)', Discovery: 'Manual Sample' },
      { 'Asset ID': 'DEMO-AS-02', 'Surface Type': 'Internal RAG Endpoint', 'Exposure Tier': 'Internal (Demo)', Discovery: 'Manual Sample' },
    ],
    emptyStateTitle: 'No AI assets discovered',
    emptyStateDescription: 'Asset discovery connectors are intentionally disabled in the initial frontend foundation.',
  },
  remediation: {
    id: 'remediation',
    title: 'Remediation',
    kicker: 'Remediation & Assurance · Placeholder Module',
    purpose:
      'Track mitigation guidance, issue ownership, engineering ticket links, target SLAs, and verification sign-off for confirmed security findings.',
    backendDependency: 'Issue workflow database and tracker connectors.',
    pythonEngineDependency: 'Optional re-test trigger verifying fixes prior to closure.',
    serviceContractName: 'AssessmentExecutionContract',
    plannedCapabilities: [
      { name: 'Actionable Fix Guidance', description: 'Link findings to architectural, prompt, and guardrail mitigations.', stage: 'Planned' },
      { name: 'Owner & SLA Tracking', description: 'Monitor open remediation items against policy timelines.', stage: 'Planned' },
      { name: 'Closure Verification', description: 'Require reproducible regression checks before closing high-risk items.', stage: 'Planned' },
    ],
    placeholderColumns: ['Item ID', 'Finding Summary', 'Priority', 'Workflow'],
    demoRows: [
      { 'Item ID': 'DEMO-REM-01', 'Finding Summary': 'Restrict sample tool write scopes', Priority: 'Critical (Demo)', Workflow: 'Open Sample' },
      { 'Item ID': 'DEMO-REM-02', 'Finding Summary': 'Add tenant filter to retrieval query', Priority: 'High (Demo)', Workflow: 'Open Sample' },
    ],
    emptyStateTitle: 'No remediation items tracked',
    emptyStateDescription: 'Verified findings and issue-tracking workflows will populate once assessments are connected.',
  },
  'regression-testing': {
    id: 'regression-testing',
    title: 'Regression Testing',
    kicker: 'Remediation & Assurance · Placeholder Module',
    purpose:
      'Guard against security regressions by re-running approved evaluation suites whenever model versions, system prompts, retrieval indexes, or tool manifests change.',
    backendDependency: 'CI/CD webhook listener and run comparison database.',
    pythonEngineDependency: 'Deterministic diff engine comparing baseline vs. candidate evaluation runs.',
    serviceContractName: 'AssessmentExecutionContract',
    plannedCapabilities: [
      { name: 'Release Gate Rules', description: 'Define pass/fail policies tied to critical severity thresholds.', stage: 'Planned' },
      { name: 'Baseline Diffs', description: 'Highlight newly introduced failures across model upgrades.', stage: 'Planned' },
      { name: 'Change History', description: 'Correlate prompt or dependency commits with evaluation outcomes.', stage: 'Planned' },
    ],
    placeholderColumns: ['Gate ID', 'Trigger', 'Baseline', 'Status'],
    demoRows: [
      { 'Gate ID': 'DEMO-REG-01', Trigger: 'Model Version Bump', Baseline: 'Template A', Status: 'Not connected' },
      { 'Gate ID': 'DEMO-REG-02', Trigger: 'System Prompt Edit', Baseline: 'Template B', Status: 'Not connected' },
    ],
    emptyStateTitle: 'No regression gates configured',
    emptyStateDescription: 'CI/CD hooks and baseline comparisons will be wired through the backend orchestration API.',
  },
  benchmarking: {
    id: 'benchmarking',
    title: 'Benchmarking',
    kicker: 'Remediation & Assurance · Placeholder Module',
    purpose:
      'Compare security posture, refusal accuracy, and latency trade-offs across candidate models, guardrail configurations, and internal readiness targets.',
    backendDependency: 'Normalized benchmark result store.',
    pythonEngineDependency: 'Standardized batch evaluation harnesses with controlled parameters.',
    serviceContractName: 'PythonSecurityEngineContract',
    plannedCapabilities: [
      { name: 'Model Comparison Tables', description: 'Evaluate candidate models against identical probe cohorts.', stage: 'Planned' },
      { name: 'Threshold Profiles', description: 'Set minimum acceptable criteria per business use case.', stage: 'Planned' },
      { name: 'Reproducibility Metadata', description: 'Preserve model IDs, parameters, and probeset revisions.', stage: 'Planned' },
    ],
    placeholderColumns: ['Cohort ID', 'Dataset', 'Comparison Mode', 'Data State'],
    demoRows: [
      { 'Cohort ID': 'DEMO-BM-01', Dataset: 'Sample Policy Set', 'Comparison Mode': 'Side-by-Side', 'Data State': 'No real scores' },
      { 'Cohort ID': 'DEMO-BM-02', Dataset: 'Sample Guardrail Set', 'Comparison Mode': 'Trend Baseline', 'Data State': 'No real scores' },
    ],
    emptyStateTitle: 'No benchmark runs available',
    emptyStateDescription: 'Real comparative scoring is intentionally withheld until standardized backend benchmarks run.',
  },
  governance: {
    id: 'governance',
    title: 'Governance',
    kicker: 'Governance & Platform · Placeholder Module',
    purpose:
      'Map technical AI security assessments to organizational policies, regulatory frameworks, approval sign-offs, and time-limited risk acceptance records.',
    backendDependency: 'Policy library, framework mapping store, and electronic sign-off records.',
    pythonEngineDependency: 'Evidence completeness validators linking controls to assessment artifacts.',
    serviceContractName: 'AuditLedgerContract',
    plannedCapabilities: [
      { name: 'Control Mapping', description: 'Align internal checks to NIST AI RMF, ISO 42001, and OWASP LLM Top 10.', stage: 'Planned' },
      { name: 'Risk Acceptance Log', description: 'Track accountable approvers and expiration dates for exceptions.', stage: 'Planned' },
      { name: 'Readiness Reviews', description: 'Aggregate prerequisite evidence prior to production release.', stage: 'Planned' },
    ],
    placeholderColumns: ['Framework', 'Mapped Controls', 'Evidence Source', 'State'],
    demoRows: [
      { Framework: 'NIST AI RMF (Reference)', 'Mapped Controls': 'Planned Mapping', 'Evidence Source': 'Awaiting Backend', State: 'Placeholder' },
      { Framework: 'OWASP LLM Top 10 (Reference)', 'Mapped Controls': 'Planned Mapping', 'Evidence Source': 'Awaiting Backend', State: 'Placeholder' },
    ],
    emptyStateTitle: 'No governance records active',
    emptyStateDescription: 'Policy mappings and risk sign-offs will persist once the backend governance store is enabled.',
  },
  reports: {
    id: 'reports',
    title: 'Reports',
    kicker: 'Governance & Platform · Placeholder Module',
    purpose:
      'Generate structured executive summaries, technical evidence bundles, and audit-ready exports with explicit provenance distinguishing verified vs. sample data.',
    backendDependency: 'Asynchronous document rendering pipeline and secure download storage.',
    pythonEngineDependency: 'Evidence sanitizers and chart data aggregators.',
    serviceContractName: 'ReportGeneratorContract',
    plannedCapabilities: [
      { name: 'Executive Briefs', description: 'Summarize posture, priority risks, and remediation progress.', stage: 'Planned' },
      { name: 'Technical Evidence Packs', description: 'Export sanitized findings, reproduction steps, and references.', stage: 'Planned' },
      { name: 'Machine-Readable Exports', description: 'Provide structured JSON and CSV downloads for downstream tooling.', stage: 'Planned' },
    ],
    placeholderColumns: ['Template ID', 'Report Type', 'Output Format', 'Generator'],
    demoRows: [
      { 'Template ID': 'DEMO-RPT-01', 'Report Type': 'Executive Summary Template', 'Output Format': 'PDF / JSON', Generator: 'Not connected' },
      { 'Template ID': 'DEMO-RPT-02', 'Report Type': 'Technical Assessment Export', 'Output Format': 'CSV / JSON', Generator: 'Not connected' },
    ],
    emptyStateTitle: 'No generated reports',
    emptyStateDescription: 'Server-side report generation is planned. Session audit logs can currently be exported under Settings and Audit Logs.',
  },
  'learning-centre': {
    id: 'learning-centre',
    title: 'Learning Centre',
    kicker: 'Governance & Platform · Reference Guide',
    purpose:
      'Structured reference hub covering AI threat taxonomies, secure architecture guidelines, red-team methodology, and onboarding guides for platform reviewers.',
    backendDependency: 'Optional CMS or Markdown repository for team-authored playbooks.',
    pythonEngineDependency: 'Not required for static educational content.',
    serviceContractName: 'AssessmentExecutionContract',
    plannedCapabilities: [
      { name: 'Threat Taxonomy Guides', description: 'Plain-language references for prompt, RAG, agent, and supply-chain risks.', stage: 'Planned' },
      { name: 'Testing Methodology', description: 'Step-by-step guidance for scoping safe, authorized AI assessments.', stage: 'Planned' },
      { name: 'Remediation Playbooks', description: 'Engineering patterns for least-privilege tools and retrieval filtering.', stage: 'Planned' },
    ],
    placeholderColumns: ['Guide ID', 'Topic', 'Audience', 'Format'],
    demoRows: [
      { 'Guide ID': 'REF-01', Topic: 'Foundations of AI Security Assessment', Audience: 'Security Engineers', Format: 'Outline Ready' },
      { 'Guide ID': 'REF-02', Topic: 'Least-Privilege MCP Server Design', Audience: 'Platform Architects', Format: 'Outline Ready' },
      { 'Guide ID': 'REF-03', Topic: 'RAG Tenant Isolation Checklist', Audience: 'AI Engineers', Format: 'Outline Ready' },
    ],
    emptyStateTitle: 'Learning library awaiting content',
    emptyStateDescription: 'Full team playbooks and interactive training modules will be published in a subsequent milestone.',
  },
};
