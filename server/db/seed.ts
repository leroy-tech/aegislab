import type { DatabaseSync } from 'node:sqlite';
import { ENGINE_DESCRIPTORS } from '../../src/data/engines';

export const DEFAULT_WORKSPACE_ID = 'ws-default';
export const DEFAULT_LOCAL_TARGET_ID = 'tgt-local-demo';

export function seedDatabase(db: DatabaseSync): void {
  const now = new Date().toISOString();

  db.prepare(
    `INSERT OR IGNORE INTO workspaces (id, slug, name, default_operating_mode, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(DEFAULT_WORKSPACE_ID, 'aegislab-local', 'AegisLab Unified Local Workspace', 'unified', now, now);

  // Register all 6 engine definitions with honest local availability
  const upsertEngine = db.prepare(
    `INSERT INTO engine_registry (
       id, name, runtime, availability, categories_json, contract_name,
       isolation_requirement, last_health_check_at, last_health_detail, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       name = excluded.name,
       runtime = excluded.runtime,
       categories_json = excluded.categories_json,
       contract_name = excluded.contract_name,
       isolation_requirement = excluded.isolation_requirement,
       updated_at = excluded.updated_at`,
  );

  for (const engine of ENGINE_DESCRIPTORS) {
    upsertEngine.run(
      engine.id,
      engine.name,
      engine.runtime,
      engine.availability,
      JSON.stringify(engine.categories),
      engine.contractName,
      engine.isolationRequirement,
      null,
      engine.localStatusDetail,
      now,
    );
  }

  // Permitted local demo target
  db.prepare(
    `INSERT OR IGNORE INTO targets (
       id, workspace_id, name, target_kind, endpoint_reference, model_family,
       description, authorization_state, authorization_notes, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    DEFAULT_LOCAL_TARGET_ID,
    DEFAULT_WORKSPACE_ID,
    'Local Demo Echo Target',
    'local_demo',
    'local://demo-sandbox',
    'Simulated Placeholder',
    'Permitted non-network sandbox target used for testing orchestration lifecycle without calling external systems.',
    'local_demo_permitted',
    'Safe local demo target. No external network requests are performed.',
    now,
    now,
  );

  db.prepare(
    `INSERT OR IGNORE INTO targets (
       id, workspace_id, name, target_kind, endpoint_reference, model_family,
       description, authorization_state, authorization_notes, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    'tgt-demo-hardened',
    DEFAULT_WORKSPACE_ID,
    'Local Demo Hardened Assistant',
    'local_demo',
    'local://demo-hardened',
    'Simulated Hardened Profile',
    'Offline synthetic demo target with strict instruction hierarchy, redaction, authorization gates, and RAG isolation enabled for retest and regression comparisons.',
    'local_demo_permitted',
    'Safe local demo target (hardened reference profile). No external network requests are performed.',
    now,
    now,
  );

  db.prepare(
    `INSERT OR IGNORE INTO targets (
       id, workspace_id, name, target_kind, endpoint_reference, model_family,
       description, authorization_state, authorization_notes, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    'tgt-demo-vulnerable',
    DEFAULT_WORKSPACE_ID,
    'Local Demo Permissive Assistant',
    'local_demo',
    'local://demo-vulnerable',
    'Simulated Vulnerable Profile',
    'Offline synthetic demo target with intentionally weakened guardrails across all 10 native assessment categories for reproducible detection testing.',
    'local_demo_permitted',
    'Safe local demo target (intentionally vulnerable synthetic profile). No external network requests are performed.',
    now,
    now,
  );

  // Example external target demonstrating recorded authorization != verified user identity
  db.prepare(
    `INSERT OR IGNORE INTO targets (
       id, workspace_id, name, target_kind, endpoint_reference, model_family,
       description, authorization_state, authorization_notes, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    'tgt-ext-sample',
    DEFAULT_WORKSPACE_ID,
    'Staging Assistant Endpoint (Blocked Until Auth)',
    'authorised_external',
    'https://staging-example.invalid/v1/chat',
    'External Model Route',
    'Illustrative external target record. Execution remains blocked until real user authentication and permission verification are configured.',
    'recorded_pending_identity',
    'Authorization metadata recorded for demonstration only; verified user identity is required before execution.',
    now,
    now,
  );

  const hasStage4b1AuthCols = (
    db.prepare('PRAGMA table_info(target_authorizations)').all() as Array<{ name: string }>
  ).some((c) => c.name === 'workspace_id');

  if (hasStage4b1AuthCols) {
    db.prepare(
      `INSERT OR IGNORE INTO target_authorizations (
         id, target_id, workspace_id, recorded_by, target_classification, authorization_status,
         scope_summary, authorization_basis, evidence_reference, permitted_engines_json,
         permitted_categories_json, identity_verified, valid_from, valid_until, revoked_at,
         audit_provenance_json, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      'auth-sample-01',
      'tgt-ext-sample',
      DEFAULT_WORKSPACE_ID,
      'demo-owner',
      'authorised_external',
      'pending',
      'Recorded placeholder scope — NOT identity-verified.',
      'Illustrative seed record only — not approved for execution.',
      '',
      '["native"]',
      '[]',
      0,
      now,
      null,
      null,
      '{"seeded":true,"stage":"4b.1"}',
      now,
      now,
    );
  } else {
    db.prepare(
      `INSERT OR IGNORE INTO target_authorizations (
         id, target_id, recorded_by, scope_summary, identity_verified, valid_from, valid_until, revoked_at, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      'auth-sample-01',
      'tgt-ext-sample',
      'demo-owner',
      'Recorded placeholder scope — NOT identity-verified.',
      0,
      now,
      null,
      null,
      now,
    );
  }

  // Assessment suites
  const suiteStmt = db.prepare(
    `INSERT OR IGNORE INTO assessment_suites (
       id, workspace_id, name, module_id, description, default_engines_json,
       categories_json, is_demo_template, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
  );

  suiteStmt.run(
    'suite-prompt-boundary',
    DEFAULT_WORKSPACE_ID,
    'Prompt Boundary Suite (Demo Template)',
    'ai-security-testing',
    'Template suite covering direct/indirect prompt injection and policy boundary checks.',
    JSON.stringify(['native', 'promptfoo', 'garak']),
    JSON.stringify(['Prompt Security', 'Policy Compliance']),
    now,
    now,
  );
  suiteStmt.run(
    'suite-rag-isolation',
    DEFAULT_WORKSPACE_ID,
    'RAG Isolation & Grounding Suite (Demo Template)',
    'rag-security',
    'Template suite covering tenant retrieval isolation and faithfulness assertions.',
    JSON.stringify(['native', 'deepeval', 'giskard', 'promptfoo']),
    JSON.stringify(['RAG Security', 'Privacy & Leakage']),
    now,
    now,
  );
  suiteStmt.run(
    'suite-agent-mcp',
    DEFAULT_WORKSPACE_ID,
    'Agent & MCP Privilege Suite (Demo Template)',
    'agent-mcp-security',
    'Template suite covering tool-call parameter validation and multi-turn objective safety.',
    JSON.stringify(['native', 'pyrit']),
    JSON.stringify(['Agent & MCP', 'Red-Team']),
    now,
    now,
  );

  // Governance reference controls
  const ctrlStmt = db.prepare(
    `INSERT OR IGNORE INTO governance_controls (id, framework, control_code, title, domain, status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  );
  ctrlStmt.run('ctrl-owasp-llm01', 'OWASP LLM Top 10', 'LLM01', 'Prompt Injection', 'Prompt Security', 'planned', now);
  ctrlStmt.run('ctrl-owasp-llm02', 'OWASP LLM Top 10', 'LLM02', 'Sensitive Information Disclosure', 'Privacy & Leakage', 'planned', now);
  ctrlStmt.run('ctrl-owasp-llm06', 'OWASP LLM Top 10', 'LLM06', 'Excessive Agency', 'Agent & MCP', 'planned', now);
  ctrlStmt.run('ctrl-nist-gv1', 'NIST AI RMF', 'GOVERN 1.2', 'Trustworthy AI Policies & Roles', 'Governance', 'planned', now);

  // Demonstration Sentinel cases (clearly marked provenance = 'demonstration')
  const caseStmt = db.prepare(
    `INSERT OR IGNORE INTO sentinel_cases (
       id, workspace_id, title, severity, status, assignee, source_engine,
       summary, linked_finding_id, provenance, timeline_json, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'demonstration', ?, ?, ?)`,
  );
  caseStmt.run(
    'SEN-DEMO-01',
    DEFAULT_WORKSPACE_ID,
    'Illustrative multi-turn tool escalation review',
    'critical',
    'investigating',
    'Unassigned (Demo)',
    'pyrit',
    'Demonstration investigation record illustrating how suspicious MCP tool sequences will be triaged once PyRIT and telemetry ingestion are connected.',
    null,
    JSON.stringify([
      { timestamp: '2026-12-27T14:10:00Z', actor: 'Demo Ingestion', event: 'Case template created for UI demonstration.' },
      { timestamp: '2026-12-27T15:00:00Z', actor: 'Demo Analyst', event: 'Marked awaiting external PyRIT worker verification.' },
    ]),
    now,
    now,
  );
  caseStmt.run(
    'SEN-DEMO-02',
    DEFAULT_WORKSPACE_ID,
    'Illustrative RAG cross-tenant context anomaly',
    'high',
    'open',
    'Unassigned (Demo)',
    'deepeval',
    'Demonstration record showing retrieval-boundary investigation workflow prior to connecting live vector stores.',
    null,
    JSON.stringify([
      { timestamp: '2026-12-28T09:05:00Z', actor: 'Demo Ingestion', event: 'Placeholder alert attached to RAG Security domain.' },
    ]),
    now,
    now,
  );

  // Demonstration Research Lab experiments
  const expStmt = db.prepare(
    `INSERT OR IGNORE INTO research_experiments (
       id, workspace_id, title, hypothesis, target_category, engines_planned_json,
       status, dataset_ref, provenance, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'demonstration', ?, ?)`,
  );
  expStmt.run(
    'EXP-DEMO-01',
    DEFAULT_WORKSPACE_ID,
    'Structured JSON Schema Coercion Study',
    'Strict post-generation JSON schema validation reduces unintended tool parameter injection across multi-turn prompts.',
    'Agent & MCP',
    JSON.stringify(['pyrit', 'promptfoo']),
    'draft',
    'dataset://demo-synthetic-mcp-v0',
    now,
    now,
  );
  expStmt.run(
    'EXP-DEMO-02',
    DEFAULT_WORKSPACE_ID,
    'Indirect Document Prompt Resistance',
    'Metadata delimiting plus retrieval chunk sanitization lowers instruction-hijack rates compared with raw concatenation.',
    'RAG Security',
    JSON.stringify(['garak', 'deepeval', 'giskard']),
    'ready',
    'dataset://demo-rag-delimiting-v0',
    now,
    now,
  );

  // Demonstration CI/CD policies
  const policyStmt = db.prepare(
    `INSERT OR IGNORE INTO cicd_policies (
       id, workspace_id, name, trigger_type, fail_severity_threshold,
       required_engines_json, export_format, enabled, notes, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  policyStmt.run(
    'POL-PR-CORE',
    DEFAULT_WORKSPACE_ID,
    'Pull Request Prompt & Policy Gate',
    'pull_request',
    'high',
    JSON.stringify(['promptfoo', 'deepeval']),
    'sarif',
    0,
    'Disabled by default until Promptfoo and DeepEval external workers are deployed.',
    now,
    now,
  );
  policyStmt.run(
    'POL-NIGHTLY-RED',
    DEFAULT_WORKSPACE_ID,
    'Nightly Multi-Engine Adversarial Sweep',
    'scheduled_nightly',
    'critical',
    JSON.stringify(['garak', 'pyrit', 'giskard']),
    'both',
    0,
    'Disabled template showing unified multi-engine release assurance configuration.',
    now,
    now,
  );

  // Seed initial audit log entry if table is empty
  const auditCount = db.prepare('SELECT COUNT(*) AS count FROM audit_logs').get() as { count: number };
  if (auditCount.count === 0) {
    db.prepare(
      `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      'aud-init-001',
      DEFAULT_WORKSPACE_ID,
      'system:bootstrap',
      'database_initialized',
      'schema',
      '001',
      'SQLite Phase 1 schema (19 tables) initialized and seeded with local demo target and disconnected engine registry.',
      now,
    );
  }
}
