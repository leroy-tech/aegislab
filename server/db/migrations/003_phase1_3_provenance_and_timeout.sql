-- AegisLab Unified — Phase 1.3 Migration 003
-- 1. Recreates assessment_jobs to extend state CHECK constraint with 'timed_out'
--    and add execution provenance columns (preserving all existing rows, FKs, and indexes).
-- 2. Adds Phase 1.3 provenance columns to findings table.
-- Note: Exact table count remains 19 tables.

CREATE TABLE assessment_jobs_new (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  suite_id TEXT,
  mode TEXT NOT NULL CHECK (mode IN ('unified', 'individual')),
  state TEXT NOT NULL
    CHECK (state IN ('queued', 'running', 'completed', 'failed', 'cancelled', 'timed_out')),
  requested_by TEXT NOT NULL,
  selected_engines_json TEXT NOT NULL,
  categories_json TEXT NOT NULL,
  module_id TEXT NOT NULL,
  is_demo_execution INTEGER NOT NULL DEFAULT 1 CHECK (is_demo_execution IN (0, 1)),
  summary TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  started_at TEXT,
  completed_at TEXT,
  duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
  engine_version TEXT,
  execution_mode TEXT CHECK (execution_mode IS NULL OR execution_mode IN ('engine_live', 'synthetic_fixture')),
  error_code TEXT,
  cancellation_mode TEXT
    CHECK (cancellation_mode IS NULL OR cancellation_mode IN ('subprocess_kill', 'task_cancel', 'cooperative', 'not_applicable')),
  raw_output_sha256 TEXT,
  config_sha256 TEXT,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
  FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE RESTRICT,
  FOREIGN KEY (suite_id) REFERENCES assessment_suites(id) ON DELETE SET NULL
);

INSERT INTO assessment_jobs_new (
  id, workspace_id, target_id, suite_id, mode, state, requested_by,
  selected_engines_json, categories_json, module_id, is_demo_execution,
  summary, created_at, updated_at, completed_at
)
SELECT
  id, workspace_id, target_id, suite_id, mode, state, requested_by,
  selected_engines_json, categories_json, module_id, is_demo_execution,
  summary, created_at, updated_at, completed_at
FROM assessment_jobs;

DROP TABLE assessment_jobs;
ALTER TABLE assessment_jobs_new RENAME TO assessment_jobs;

CREATE INDEX IF NOT EXISTS idx_jobs_target ON assessment_jobs(target_id);
CREATE INDEX IF NOT EXISTS idx_jobs_state ON assessment_jobs(state);

-- Phase 1.3 finding provenance columns
ALTER TABLE findings ADD COLUMN finding_kind TEXT
  CHECK (finding_kind IS NULL OR finding_kind IN ('security_finding', 'safety_policy_failure', 'quality_failure', 'evaluation_failure'));
ALTER TABLE findings ADD COLUMN original_category TEXT;
ALTER TABLE findings ADD COLUMN original_severity TEXT;
ALTER TABLE findings ADD COLUMN confidence_label TEXT;
ALTER TABLE findings ADD COLUMN execution_mode TEXT
  CHECK (execution_mode IS NULL OR execution_mode IN ('engine_live', 'synthetic_fixture'));
ALTER TABLE findings ADD COLUMN engine_version TEXT;
ALTER TABLE findings ADD COLUMN evidence_excerpt TEXT;
ALTER TABLE findings ADD COLUMN raw_output_sha256 TEXT;
