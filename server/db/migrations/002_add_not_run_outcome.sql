-- AegisLab Unified — Phase 1.1 Migration 002
-- Safely extends job_engine_runs.outcome CHECK constraint to include 'not_run'
-- while preserving all existing rows, foreign keys, unique constraints, and indexes.
-- Note: Exact table count remains 19 tables.

CREATE TABLE job_engine_runs_new (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  engine_id TEXT NOT NULL,
  outcome TEXT NOT NULL
    CHECK (outcome IN ('ran', 'failed', 'unavailable', 'not_covered', 'skipped', 'not_run', 'queued', 'running')),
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

INSERT INTO job_engine_runs_new (
  id, job_id, engine_id, outcome, categories_requested_json, categories_covered_json,
  findings_count, error_summary, duration_ms, started_at, completed_at
)
SELECT
  id, job_id, engine_id, outcome, categories_requested_json, categories_covered_json,
  findings_count, error_summary, duration_ms, started_at, completed_at
FROM job_engine_runs;

DROP TABLE job_engine_runs;
ALTER TABLE job_engine_runs_new RENAME TO job_engine_runs;
CREATE INDEX IF NOT EXISTS idx_job_runs_job ON job_engine_runs(job_id);
