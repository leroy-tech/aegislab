-- AegisLab Unified — Phase 4A.1 Migration 009
-- Additive hardening migration for:
--   1. F-4A-02: BEFORE UPDATE ownership enforcement trigger on native_test_results
--      equivalent to migration 008's BEFORE INSERT trigger, rejecting NULL, empty,
--      whitespace-only, or mismatched workspace_id / target_id / job_id updates.
--   2. F-4A-01: Relational baseline_job_id and comparison_mode columns on
--      assessment_jobs for explicit same-target retest and comparison semantics.
--
-- Preserves all existing migrations (001-008), historical rows, FKs, and triggers.
-- Exact table count remains: 27 tables (additive columns + trigger + index only).

ALTER TABLE assessment_jobs
  ADD COLUMN baseline_job_id TEXT REFERENCES assessment_jobs(id) ON DELETE SET NULL;

ALTER TABLE assessment_jobs
  ADD COLUMN comparison_mode TEXT
  CHECK (
    comparison_mode IS NULL OR
    comparison_mode IN (
      'same_target_retest',
      'same_target_regression',
      'cross_target_profile_comparison'
    )
  );

CREATE INDEX IF NOT EXISTS idx_assessment_jobs_baseline_job
  ON assessment_jobs(baseline_job_id);

-- Enforce identical relational workspace/target/job ownership invariants on UPDATE
-- as trg_native_test_results_job_scope_insert enforces on INSERT.
CREATE TRIGGER IF NOT EXISTS trg_native_test_results_job_scope_update
BEFORE UPDATE ON native_test_results
BEGIN
  SELECT CASE
    WHEN NEW.workspace_id IS NULL
      OR TRIM(NEW.workspace_id) = ''
      OR NEW.target_id IS NULL
      OR TRIM(NEW.target_id) = ''
      OR NEW.job_id IS NULL
      OR TRIM(NEW.job_id) = ''
      OR NOT EXISTS (
        SELECT 1
        FROM assessment_jobs j
        JOIN targets t ON t.id = j.target_id AND t.workspace_id = j.workspace_id
        WHERE j.id = NEW.job_id
          AND j.workspace_id = NEW.workspace_id
          AND j.target_id = NEW.target_id
      )
    THEN RAISE(ABORT, 'native_test_results workspace_id, target_id, and job_id must match valid parent assessment_jobs and targets rows')
  END;
END;
