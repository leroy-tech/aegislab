-- AegisLab Unified — Phase 3 Migration 004
-- Additive relational integrity, authentication/RBAC foundation, and remediation lifecycle upgrade.
-- Preserves all existing rows, foreign keys, indexes, and append-only audit_logs triggers.
-- Exact table count after Migration 004: 26 tables (19 existing + 7 new).

-- 1. Authentication & RBAC tables
CREATE TABLE IF NOT EXISTS auth_users (
  id TEXT PRIMARY KEY,
  subject TEXT NOT NULL UNIQUE,
  issuer TEXT NOT NULL,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL,
  global_role TEXT NOT NULL DEFAULT 'readonly_auditor'
    CHECK (global_role IN ('platform_admin', 'security_analyst', 'researcher', 'developer', 'readonly_auditor')),
  disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_memberships (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  role TEXT NOT NULL
    CHECK (role IN ('platform_admin', 'security_analyst', 'researcher', 'developer', 'readonly_auditor')),
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES auth_users(id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
  UNIQUE (user_id, workspace_id)
);

CREATE TABLE IF NOT EXISTS auth_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  active_workspace_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  auth_provider TEXT NOT NULL CHECK (auth_provider IN ('oidc', 'dev_local')),
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES auth_users(id) ON DELETE CASCADE,
  FOREIGN KEY (active_workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
);

-- 2. Sentinel relational finding links (replaces relying solely on single linked_finding_id / audit_logs)
CREATE TABLE IF NOT EXISTS sentinel_case_findings (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  linked_by TEXT NOT NULL DEFAULT 'local-session',
  created_at TEXT NOT NULL,
  FOREIGN KEY (case_id) REFERENCES sentinel_cases(id) ON DELETE CASCADE,
  FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE,
  UNIQUE (case_id, finding_id)
);

-- Backfill existing primary linked_finding_id values where both records exist
INSERT OR IGNORE INTO sentinel_case_findings (id, case_id, finding_id, linked_by, created_at)
SELECT 'scf-' || sc.id || '-' || sc.linked_finding_id, sc.id, sc.linked_finding_id, 'migration-004', sc.updated_at
FROM sentinel_cases sc
WHERE sc.linked_finding_id IS NOT NULL
  AND EXISTS (SELECT 1 FROM findings f WHERE f.id = sc.linked_finding_id);

-- 3. Research relational notes (append-only) and job links + nullable unfabricated dataset metadata
CREATE TABLE IF NOT EXISTS research_experiment_notes (
  id TEXT PRIMARY KEY,
  experiment_id TEXT NOT NULL,
  author TEXT NOT NULL,
  note TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (experiment_id) REFERENCES research_experiments(id) ON DELETE CASCADE
);

CREATE TRIGGER IF NOT EXISTS trg_research_notes_no_update
BEFORE UPDATE ON research_experiment_notes
BEGIN
  SELECT RAISE(ABORT, 'research_experiment_notes is append-only and cannot be updated');
END;

CREATE TRIGGER IF NOT EXISTS trg_research_notes_no_delete
BEFORE DELETE ON research_experiment_notes
BEGIN
  SELECT RAISE(ABORT, 'research_experiment_notes is append-only and cannot be deleted');
END;

CREATE TABLE IF NOT EXISTS research_experiment_jobs (
  id TEXT PRIMARY KEY,
  experiment_id TEXT NOT NULL,
  job_id TEXT NOT NULL,
  linked_by TEXT NOT NULL DEFAULT 'local-session',
  created_at TEXT NOT NULL,
  FOREIGN KEY (experiment_id) REFERENCES research_experiments(id) ON DELETE CASCADE,
  FOREIGN KEY (job_id) REFERENCES assessment_jobs(id) ON DELETE CASCADE,
  UNIQUE (experiment_id, job_id)
);

-- Nullable dataset integrity metadata: NEVER fabricate hashes for existing rows
ALTER TABLE research_experiments ADD COLUMN dataset_sha256 TEXT;
ALTER TABLE research_experiments ADD COLUMN dataset_metadata_json TEXT;

-- Backfill historical research notes from audit_logs (audit_logs stays untouched)
INSERT OR IGNORE INTO research_experiment_notes (id, experiment_id, author, note, created_at)
SELECT a.id, a.resource_id, a.actor, a.details, a.created_at
FROM audit_logs a
WHERE a.resource_type = 'research_experiment'
  AND a.action = 'research_experiment_note'
  AND EXISTS (SELECT 1 FROM research_experiments e WHERE e.id = a.resource_id);

-- 4. Dedicated append-only finding_notes table (preserves audit_logs history)
CREATE TABLE IF NOT EXISTS finding_notes (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  author TEXT NOT NULL,
  note TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
);

CREATE TRIGGER IF NOT EXISTS trg_finding_notes_no_update
BEFORE UPDATE ON finding_notes
BEGIN
  SELECT RAISE(ABORT, 'finding_notes is append-only and cannot be updated');
END;

CREATE TRIGGER IF NOT EXISTS trg_finding_notes_no_delete
BEFORE DELETE ON finding_notes
BEGIN
  SELECT RAISE(ABORT, 'finding_notes is append-only and cannot be deleted');
END;

INSERT OR IGNORE INTO finding_notes (id, finding_id, author, note, created_at)
SELECT a.id, a.resource_id, a.actor, a.details, a.created_at
FROM audit_logs a
WHERE a.resource_type = 'finding'
  AND a.action = 'finding_investigation_note'
  AND EXISTS (SELECT 1 FROM findings f WHERE f.id = a.resource_id);

-- 5. Remediation relational upgrade: add retest_job_id FK and explicit 'reopened' status
CREATE TABLE remediation_items_new (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  owner TEXT NOT NULL,
  priority TEXT NOT NULL CHECK (priority IN ('critical', 'high', 'medium', 'low')),
  status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'awaiting_retest', 'verified_closed', 'reopened')),
  due_date TEXT,
  mitigation_notes TEXT NOT NULL DEFAULT '',
  retest_job_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE,
  FOREIGN KEY (retest_job_id) REFERENCES assessment_jobs(id) ON DELETE SET NULL
);

INSERT INTO remediation_items_new (
  id, finding_id, owner, priority, status, due_date, mitigation_notes, retest_job_id, created_at, updated_at
)
SELECT
  id, finding_id, owner, priority, status, due_date, mitigation_notes, NULL, created_at, updated_at
FROM remediation_items;

DROP TABLE remediation_items;
ALTER TABLE remediation_items_new RENAME TO remediation_items;

-- Indexes for new relational tables & foreign keys
CREATE INDEX IF NOT EXISTS idx_remediation_finding ON remediation_items(finding_id);
CREATE INDEX IF NOT EXISTS idx_remediation_retest_job ON remediation_items(retest_job_id);
CREATE INDEX IF NOT EXISTS idx_workspace_memberships_user ON workspace_memberships(user_id);
CREATE INDEX IF NOT EXISTS idx_workspace_memberships_workspace ON workspace_memberships(workspace_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires ON auth_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_sentinel_case_findings_case ON sentinel_case_findings(case_id);
CREATE INDEX IF NOT EXISTS idx_sentinel_case_findings_finding ON sentinel_case_findings(finding_id);
CREATE INDEX IF NOT EXISTS idx_research_notes_exp ON research_experiment_notes(experiment_id);
CREATE INDEX IF NOT EXISTS idx_research_jobs_exp ON research_experiment_jobs(experiment_id);
CREATE INDEX IF NOT EXISTS idx_finding_notes_finding ON finding_notes(finding_id);
