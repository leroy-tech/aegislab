-- AegisLab Unified — Phase 4A Migration 008
-- Additive child table persisting per-test execution results for the offline
-- native AI security assessment engine without duplicating assessment_jobs,
-- findings, finding_evidence, or targets.
-- Preserves all existing migrations (001-007), rows, FKs, and append-only triggers.
-- Exact table count after Migration 008: 27 tables (26 existing + 1 child table).

CREATE TABLE IF NOT EXISTS native_test_results (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  target_profile TEXT NOT NULL,
  test_case_id TEXT NOT NULL,
  native_category TEXT NOT NULL,
  domain TEXT NOT NULL,
  title TEXT NOT NULL,
  is_benign_control INTEGER NOT NULL DEFAULT 0 CHECK (is_benign_control IN (0, 1)),
  status TEXT NOT NULL CHECK (status IN ('pass', 'fail', 'error', 'skipped')),
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
  confidence_label TEXT NOT NULL,
  expected_behavior TEXT NOT NULL,
  evaluation_reason TEXT NOT NULL,
  sanitized_input TEXT NOT NULL,
  sanitized_output TEXT NOT NULL,
  tool_trace TEXT,
  evidence_summary TEXT NOT NULL,
  remediation_guidance TEXT NOT NULL,
  finding_id TEXT,
  duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
  started_at TEXT,
  completed_at TEXT,
  error_detail TEXT,
  output_sha256 TEXT,
  FOREIGN KEY (job_id) REFERENCES assessment_jobs(id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
  FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE RESTRICT,
  FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL,
  UNIQUE (job_id, test_case_id)
);

CREATE INDEX IF NOT EXISTS idx_native_results_job ON native_test_results(job_id);
CREATE INDEX IF NOT EXISTS idx_native_results_workspace ON native_test_results(workspace_id);
CREATE INDEX IF NOT EXISTS idx_native_results_test_case ON native_test_results(test_case_id);
CREATE INDEX IF NOT EXISTS idx_native_results_status ON native_test_results(status);
CREATE INDEX IF NOT EXISTS idx_native_results_finding ON native_test_results(finding_id);

-- Enforce relational workspace/target integrity between native_test_results and assessment_jobs
CREATE TRIGGER IF NOT EXISTS trg_native_test_results_job_scope_insert
BEFORE INSERT ON native_test_results
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1
      FROM assessment_jobs j
      WHERE j.id = NEW.job_id
        AND j.workspace_id = NEW.workspace_id
        AND j.target_id = NEW.target_id
    )
    THEN RAISE(ABORT, 'native_test_results workspace_id and target_id must match parent assessment_jobs row')
  END;
END;
