-- AegisLab Unified — Phase 3.2 Migration 005
-- Additive workspace scoping for governance_evidence_links and removal of legacy
-- DEFAULT 'local-session' column defaults on sentinel_case_findings and research_experiment_jobs.
-- Preserves all 26 tables, existing rows, foreign keys, indexes, and append-only audit triggers.

-- 1. Add nullable workspace_id to governance_evidence_links so findingless links are
--    explicitly scoped (NULL = global / platform-admin-only) and never leak across workspaces.
ALTER TABLE governance_evidence_links
  ADD COLUMN workspace_id TEXT REFERENCES workspaces(id) ON DELETE SET NULL;

-- Backfill workspace_id strictly from the referenced finding's actual workspace.
-- Findingless legacy rows remain NULL (never fabricated).
UPDATE governance_evidence_links
SET workspace_id = (
  SELECT COALESCE(j.workspace_id, t.workspace_id)
  FROM findings f
  LEFT JOIN assessment_jobs j ON j.id = f.job_id
  LEFT JOIN targets t ON t.id = f.target_id
  WHERE f.id = governance_evidence_links.finding_id
)
WHERE finding_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_gov_evidence_workspace
  ON governance_evidence_links(workspace_id);

-- 2. Rebuild sentinel_case_findings without legacy DEFAULT 'local-session' on linked_by.
CREATE TABLE sentinel_case_findings_new (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  linked_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (case_id) REFERENCES sentinel_cases(id) ON DELETE CASCADE,
  FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE,
  UNIQUE (case_id, finding_id)
);

INSERT INTO sentinel_case_findings_new (id, case_id, finding_id, linked_by, created_at)
SELECT id, case_id, finding_id, linked_by, created_at
FROM sentinel_case_findings;

DROP TABLE sentinel_case_findings;
ALTER TABLE sentinel_case_findings_new RENAME TO sentinel_case_findings;

CREATE INDEX IF NOT EXISTS idx_sentinel_case_findings_case
  ON sentinel_case_findings(case_id);
CREATE INDEX IF NOT EXISTS idx_sentinel_case_findings_finding
  ON sentinel_case_findings(finding_id);

-- 3. Rebuild research_experiment_jobs without legacy DEFAULT 'local-session' on linked_by.
CREATE TABLE research_experiment_jobs_new (
  id TEXT PRIMARY KEY,
  experiment_id TEXT NOT NULL,
  job_id TEXT NOT NULL,
  linked_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (experiment_id) REFERENCES research_experiments(id) ON DELETE CASCADE,
  FOREIGN KEY (job_id) REFERENCES assessment_jobs(id) ON DELETE CASCADE,
  UNIQUE (experiment_id, job_id)
);

INSERT INTO research_experiment_jobs_new (id, experiment_id, job_id, linked_by, created_at)
SELECT id, experiment_id, job_id, linked_by, created_at
FROM research_experiment_jobs;

DROP TABLE research_experiment_jobs;
ALTER TABLE research_experiment_jobs_new RENAME TO research_experiment_jobs;

CREATE INDEX IF NOT EXISTS idx_research_jobs_exp
  ON research_experiment_jobs(experiment_id);
