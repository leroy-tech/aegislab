-- AegisLab Unified — Phase 1 SQLite Schema (Migration 001)
-- Exact table count created by this migration: 19 tables
-- Engine requirements: PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;

-- 1. schema_migrations
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  checksum_sha256 TEXT NOT NULL,
  applied_at TEXT NOT NULL
);

-- 2. workspaces
CREATE TABLE IF NOT EXISTS workspaces (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  default_operating_mode TEXT NOT NULL DEFAULT 'unified'
    CHECK (default_operating_mode IN ('unified', 'individual')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 3. targets
-- Note: authorization_state strictly separates recorded authorization metadata
-- from verified user identity/permission (which requires a configured auth provider).
CREATE TABLE IF NOT EXISTS targets (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  name TEXT NOT NULL,
  target_kind TEXT NOT NULL
    CHECK (target_kind IN ('local_demo', 'authorised_external')),
  endpoint_reference TEXT NOT NULL,
  model_family TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  authorization_state TEXT NOT NULL
    CHECK (authorization_state IN ('local_demo_permitted', 'recorded_pending_identity', 'verified_external')),
  authorization_notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
);

-- 4. target_authorizations
CREATE TABLE IF NOT EXISTS target_authorizations (
  id TEXT PRIMARY KEY,
  target_id TEXT NOT NULL,
  recorded_by TEXT NOT NULL,
  scope_summary TEXT NOT NULL,
  identity_verified INTEGER NOT NULL DEFAULT 0 CHECK (identity_verified IN (0, 1)),
  valid_from TEXT NOT NULL,
  valid_until TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
);

-- 5. engine_registry
CREATE TABLE IF NOT EXISTS engine_registry (
  id TEXT PRIMARY KEY CHECK (id IN ('native', 'promptfoo', 'garak', 'pyrit', 'deepeval', 'giskard')),
  name TEXT NOT NULL,
  runtime TEXT NOT NULL,
  availability TEXT NOT NULL
    CHECK (availability IN ('local_blueprint', 'not_installed', 'not_connected', 'configured', 'available', 'degraded')),
  categories_json TEXT NOT NULL,
  contract_name TEXT NOT NULL,
  isolation_requirement TEXT NOT NULL,
  last_health_check_at TEXT,
  last_health_detail TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

-- 6. assessment_suites
CREATE TABLE IF NOT EXISTS assessment_suites (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  name TEXT NOT NULL,
  module_id TEXT NOT NULL,
  description TEXT NOT NULL,
  default_engines_json TEXT NOT NULL,
  categories_json TEXT NOT NULL,
  is_demo_template INTEGER NOT NULL DEFAULT 1 CHECK (is_demo_template IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
);

-- 7. assessment_jobs
CREATE TABLE IF NOT EXISTS assessment_jobs (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  suite_id TEXT,
  mode TEXT NOT NULL CHECK (mode IN ('unified', 'individual')),
  state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
  requested_by TEXT NOT NULL,
  selected_engines_json TEXT NOT NULL,
  categories_json TEXT NOT NULL,
  module_id TEXT NOT NULL,
  is_demo_execution INTEGER NOT NULL DEFAULT 1 CHECK (is_demo_execution IN (0, 1)),
  summary TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
  FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE RESTRICT,
  FOREIGN KEY (suite_id) REFERENCES assessment_suites(id) ON DELETE SET NULL
);

-- 8. job_engine_runs
CREATE TABLE IF NOT EXISTS job_engine_runs (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  engine_id TEXT NOT NULL,
  outcome TEXT NOT NULL
    CHECK (outcome IN ('ran', 'failed', 'unavailable', 'not_covered', 'skipped', 'queued', 'running')),
  categories_requested_json TEXT NOT NULL,
  categories_covered_json TEXT NOT NULL,
  findings_count INTEGER NOT NULL DEFAULT 0 CHECK (findings_count >= 0),
  error_summary TEXT,
  duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
  started_at TEXT,
  completed_at TEXT,
  FOREIGN KEY (job_id) REFERENCES assessment_jobs(id) ON DELETE CASCADE,
  FOREIGN KEY (engine_id) REFERENCES engine_registry(id) ON DELETE RESTRICT,
  UNIQUE (job_id, engine_id)
);

-- 9. findings
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  engine_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  severity TEXT NOT NULL
    CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
  status TEXT NOT NULL DEFAULT 'open'
    CHECK (status IN ('open', 'triaged', 'in_remediation', 'resolved', 'accepted')),
  fingerprint TEXT NOT NULL,
  provenance TEXT NOT NULL CHECK (provenance IN ('demonstration', 'engine_verified')),
  remediation_summary TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (job_id) REFERENCES assessment_jobs(id) ON DELETE CASCADE,
  FOREIGN KEY (engine_id) REFERENCES engine_registry(id) ON DELETE RESTRICT,
  FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE RESTRICT
);

-- 10. finding_evidence
CREATE TABLE IF NOT EXISTS finding_evidence (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  evidence_type TEXT NOT NULL
    CHECK (evidence_type IN ('sanitized_prompt', 'sanitized_response', 'tool_trace', 'config_snapshot')),
  content TEXT NOT NULL,
  redacted INTEGER NOT NULL DEFAULT 1 CHECK (redacted IN (0, 1)),
  artifact_ref TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
);

-- 11. finding_correlations
CREATE TABLE IF NOT EXISTS finding_correlations (
  id TEXT PRIMARY KEY,
  primary_finding_id TEXT NOT NULL,
  related_finding_id TEXT NOT NULL,
  relation_type TEXT NOT NULL
    CHECK (relation_type IN ('duplicate_fingerprint', 'same_root_cause', 'cross_engine_match')),
  confidence_label TEXT NOT NULL DEFAULT 'rule_based',
  created_at TEXT NOT NULL,
  FOREIGN KEY (primary_finding_id) REFERENCES findings(id) ON DELETE CASCADE,
  FOREIGN KEY (related_finding_id) REFERENCES findings(id) ON DELETE CASCADE,
  CHECK (primary_finding_id <> related_finding_id),
  UNIQUE (primary_finding_id, related_finding_id)
);

-- 12. remediation_items
CREATE TABLE IF NOT EXISTS remediation_items (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  owner TEXT NOT NULL,
  priority TEXT NOT NULL CHECK (priority IN ('critical', 'high', 'medium', 'low')),
  status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'awaiting_retest', 'verified_closed')),
  due_date TEXT,
  mitigation_notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
);

-- 13. sentinel_cases
CREATE TABLE IF NOT EXISTS sentinel_cases (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
  status TEXT NOT NULL CHECK (status IN ('open', 'investigating', 'contained', 'closed')),
  assignee TEXT NOT NULL,
  source_engine TEXT NOT NULL,
  summary TEXT NOT NULL,
  linked_finding_id TEXT,
  provenance TEXT NOT NULL CHECK (provenance IN ('demonstration', 'backend_persisted')),
  timeline_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
  FOREIGN KEY (source_engine) REFERENCES engine_registry(id) ON DELETE RESTRICT,
  FOREIGN KEY (linked_finding_id) REFERENCES findings(id) ON DELETE SET NULL
);

-- 14. research_experiments
CREATE TABLE IF NOT EXISTS research_experiments (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  title TEXT NOT NULL,
  hypothesis TEXT NOT NULL,
  target_category TEXT NOT NULL,
  engines_planned_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('draft', 'ready', 'archived')),
  dataset_ref TEXT NOT NULL DEFAULT '',
  provenance TEXT NOT NULL CHECK (provenance IN ('demonstration', 'backend_persisted')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
);

-- 15. cicd_policies
CREATE TABLE IF NOT EXISTS cicd_policies (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  name TEXT NOT NULL,
  trigger_type TEXT NOT NULL
    CHECK (trigger_type IN ('pull_request', 'main_merge', 'scheduled_nightly', 'manual_cli')),
  fail_severity_threshold TEXT NOT NULL
    CHECK (fail_severity_threshold IN ('critical', 'high', 'medium', 'low', 'informational')),
  required_engines_json TEXT NOT NULL,
  export_format TEXT NOT NULL CHECK (export_format IN ('sarif', 'json', 'both')),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
);

-- 16. cicd_webhook_events
CREATE TABLE IF NOT EXISTS cicd_webhook_events (
  id TEXT PRIMARY KEY,
  policy_id TEXT,
  event_type TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  payload_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('pass', 'block', 'inconclusive', 'received')),
  created_at TEXT NOT NULL,
  FOREIGN KEY (policy_id) REFERENCES cicd_policies(id) ON DELETE SET NULL
);

-- 17. governance_controls
CREATE TABLE IF NOT EXISTS governance_controls (
  id TEXT PRIMARY KEY,
  framework TEXT NOT NULL,
  control_code TEXT NOT NULL,
  title TEXT NOT NULL,
  domain TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('planned', 'partial', 'mapped', 'reviewed')),
  created_at TEXT NOT NULL,
  UNIQUE (framework, control_code)
);

-- 18. governance_evidence_links
CREATE TABLE IF NOT EXISTS governance_evidence_links (
  id TEXT PRIMARY KEY,
  control_id TEXT NOT NULL,
  finding_id TEXT,
  evidence_note TEXT NOT NULL,
  provenance TEXT NOT NULL CHECK (provenance IN ('demonstration', 'backend_persisted')),
  created_at TEXT NOT NULL,
  FOREIGN KEY (control_id) REFERENCES governance_controls(id) ON DELETE CASCADE,
  FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL
);

-- 19. audit_logs (append-only via triggers below)
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  workspace_id TEXT,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE SET NULL
);

-- Indexes for common queries & joins
CREATE INDEX IF NOT EXISTS idx_targets_workspace ON targets(workspace_id);
CREATE INDEX IF NOT EXISTS idx_jobs_target ON assessment_jobs(target_id);
CREATE INDEX IF NOT EXISTS idx_jobs_state ON assessment_jobs(state);
CREATE INDEX IF NOT EXISTS idx_job_runs_job ON job_engine_runs(job_id);
CREATE INDEX IF NOT EXISTS idx_findings_job ON findings(job_id);
CREATE INDEX IF NOT EXISTS idx_findings_engine ON findings(engine_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
CREATE INDEX IF NOT EXISTS idx_evidence_finding ON finding_evidence(finding_id);
CREATE INDEX IF NOT EXISTS idx_remediation_finding ON remediation_items(finding_id);
CREATE INDEX IF NOT EXISTS idx_sentinel_status ON sentinel_cases(status);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

-- Append-only integrity triggers protecting audit_logs from mutation or deletion
CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only and cannot be updated');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
BEFORE DELETE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only and cannot be deleted');
END;
