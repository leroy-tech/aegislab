-- AegisLab Unified — Stage 4B.1 Migration 010
-- Adds issuer+subject identity uniqueness, server-managed OIDC PKCE transaction store,
-- session idle-timeout/rotation metadata, expanded target classifications & explicit
-- target_authorizations lifecycle with cross-workspace triggers, and job actor provenance.
-- Preserves all existing migrations (001-009) and all historical records verbatim.
-- Exact table count after Migration 010: 28 tables (27 existing + 1 new: oidc_auth_transactions).
-- Exact trigger count after Migration 010: 12 triggers (10 existing + 2 new cross-workspace triggers).

-- 1. Rebuild auth_users to enforce UNIQUE (issuer, subject) instead of global UNIQUE (subject),
--    preventing cross-issuer subject collisions and unsafe automatic account linking.
CREATE TABLE auth_users_new (
  id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  issuer TEXT NOT NULL,
  email TEXT NOT NULL,
  email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
  display_name TEXT NOT NULL,
  global_role TEXT NOT NULL DEFAULT 'readonly_auditor'
    CHECK (global_role IN ('platform_admin', 'security_analyst', 'researcher', 'developer', 'readonly_auditor')),
  disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
  last_login_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (issuer, subject)
);

INSERT INTO auth_users_new (
  id, subject, issuer, email, email_verified, display_name, global_role, disabled, last_login_at, created_at, updated_at
)
SELECT
  id, subject, issuer, email, 0, display_name, global_role, disabled, NULL, created_at, updated_at
FROM auth_users;

DROP TABLE auth_users;
ALTER TABLE auth_users_new RENAME TO auth_users;

CREATE INDEX IF NOT EXISTS idx_auth_users_email ON auth_users(LOWER(email));
CREATE INDEX IF NOT EXISTS idx_auth_users_issuer_subject ON auth_users(issuer, subject);

-- 2. Extend auth_sessions with idle timeout, rotation lineage, revocation reason, and hashed client metadata.
ALTER TABLE auth_sessions ADD COLUMN idle_expires_at TEXT;
ALTER TABLE auth_sessions ADD COLUMN rotated_from_session_id TEXT;
ALTER TABLE auth_sessions ADD COLUMN revocation_reason TEXT;
ALTER TABLE auth_sessions ADD COLUMN ip_hash TEXT;
ALTER TABLE auth_sessions ADD COLUMN user_agent_hash TEXT;

CREATE INDEX IF NOT EXISTS idx_auth_sessions_idle_expires ON auth_sessions(idle_expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_revoked ON auth_sessions(user_id, revoked_at);

-- 3. Persistent single-use OIDC Authorization Code + PKCE transaction store (replay-proof).
CREATE TABLE IF NOT EXISTS oidc_auth_transactions (
  state_hash TEXT PRIMARY KEY,
  nonce TEXT NOT NULL,
  code_verifier TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  return_to TEXT NOT NULL DEFAULT '/',
  browser_binding_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oidc_tx_expires ON oidc_auth_transactions(expires_at);

-- 4. Rebuild targets with expanded classification and authorization states while preserving all existing rows.
CREATE TABLE targets_new (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  name TEXT NOT NULL,
  target_kind TEXT NOT NULL
    CHECK (target_kind IN ('local_demo', 'local_owned', 'authorised_external', 'blocked')),
  endpoint_reference TEXT NOT NULL,
  model_family TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  authorization_state TEXT NOT NULL
    CHECK (authorization_state IN (
      'local_demo_permitted',
      'local_owned_verified',
      'recorded_pending_identity',
      'verified_external',
      'expired',
      'revoked',
      'blocked'
    )),
  authorization_notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
);

INSERT INTO targets_new (
  id, workspace_id, name, target_kind, endpoint_reference, model_family,
  description, authorization_state, authorization_notes, created_at, updated_at
)
SELECT
  id, workspace_id, name, target_kind, endpoint_reference, model_family,
  description, authorization_state, authorization_notes, created_at, updated_at
FROM targets;

-- Drop and recreate trg_native_test_results_job_scope_update verbatim so SQLite schema
-- validation succeeds while rebuilding the targets table it references.
DROP TRIGGER IF EXISTS trg_native_test_results_job_scope_update;
DROP TABLE targets;
ALTER TABLE targets_new RENAME TO targets;

CREATE INDEX IF NOT EXISTS idx_targets_workspace ON targets(workspace_id);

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

-- 5. Rebuild target_authorizations with full provenance, scope, permitted engines/categories,
--    approval/revocation metadata, and strict cross-workspace triggers.
--    Historical rows keep identity_verified intact (never fabricated to 1) and are backfilled
--    conservatively from their parent target's workspace and classification.
CREATE TABLE target_authorizations_new (
  id TEXT PRIMARY KEY,
  target_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  recorded_by TEXT NOT NULL,
  authorizing_user_id TEXT,
  target_classification TEXT NOT NULL
    CHECK (target_classification IN ('local_demo', 'local_owned', 'authorised_external', 'blocked')),
  authorization_status TEXT NOT NULL
    CHECK (authorization_status IN ('pending', 'approved', 'expired', 'revoked', 'blocked')),
  scope_summary TEXT NOT NULL,
  authorization_basis TEXT NOT NULL DEFAULT '',
  evidence_reference TEXT NOT NULL DEFAULT '',
  permitted_engines_json TEXT NOT NULL DEFAULT '["native"]',
  permitted_categories_json TEXT NOT NULL DEFAULT '[]',
  identity_verified INTEGER NOT NULL DEFAULT 0 CHECK (identity_verified IN (0, 1)),
  valid_from TEXT NOT NULL,
  valid_until TEXT,
  approved_at TEXT,
  revoked_at TEXT,
  revoked_by TEXT,
  revocation_reason TEXT,
  audit_provenance_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
  FOREIGN KEY (authorizing_user_id) REFERENCES auth_users(id) ON DELETE SET NULL
);

INSERT INTO target_authorizations_new (
  id,
  target_id,
  workspace_id,
  recorded_by,
  authorizing_user_id,
  target_classification,
  authorization_status,
  scope_summary,
  authorization_basis,
  evidence_reference,
  permitted_engines_json,
  permitted_categories_json,
  identity_verified,
  valid_from,
  valid_until,
  approved_at,
  revoked_at,
  revoked_by,
  revocation_reason,
  audit_provenance_json,
  created_at,
  updated_at
)
SELECT
  ta.id,
  ta.target_id,
  t.workspace_id,
  ta.recorded_by,
  NULL,
  CASE
    WHEN t.target_kind IN ('local_demo', 'local_owned', 'authorised_external', 'blocked') THEN t.target_kind
    ELSE 'authorised_external'
  END,
  CASE
    WHEN ta.revoked_at IS NOT NULL THEN 'revoked'
    WHEN t.target_kind = 'blocked' THEN 'blocked'
    WHEN t.target_kind = 'local_demo' THEN 'approved'
    WHEN ta.identity_verified = 1 AND t.authorization_state = 'verified_external' THEN 'approved'
    ELSE 'pending'
  END,
  ta.scope_summary,
  '',
  '',
  '["native"]',
  '[]',
  ta.identity_verified,
  ta.valid_from,
  ta.valid_until,
  NULL,
  ta.revoked_at,
  NULL,
  NULL,
  '{"migratedFrom":"001_initial_schema","migration":"010_stage4b1"}',
  ta.created_at,
  ta.created_at
FROM target_authorizations ta
JOIN targets t ON t.id = ta.target_id;

DROP TABLE target_authorizations;
ALTER TABLE target_authorizations_new RENAME TO target_authorizations;

CREATE INDEX IF NOT EXISTS idx_target_auth_target ON target_authorizations(target_id);
CREATE INDEX IF NOT EXISTS idx_target_auth_workspace ON target_authorizations(workspace_id);
CREATE INDEX IF NOT EXISTS idx_target_auth_status ON target_authorizations(authorization_status);

CREATE TRIGGER IF NOT EXISTS trg_target_auth_workspace_scope_insert
BEFORE INSERT ON target_authorizations
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM targets WHERE id = NEW.target_id AND workspace_id = NEW.workspace_id
    )
    THEN RAISE(ABORT, 'target_authorizations.workspace_id must match targets.workspace_id')
  END;
END;

CREATE TRIGGER IF NOT EXISTS trg_target_auth_workspace_scope_update
BEFORE UPDATE OF target_id, workspace_id ON target_authorizations
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM targets WHERE id = NEW.target_id AND workspace_id = NEW.workspace_id
    )
    THEN RAISE(ABORT, 'target_authorizations.workspace_id must match targets.workspace_id')
  END;
END;

-- 6. Extend assessment_jobs with verified actor user ID and target authorization record provenance.
ALTER TABLE assessment_jobs ADD COLUMN requested_by_user_id TEXT REFERENCES auth_users(id) ON DELETE SET NULL;
ALTER TABLE assessment_jobs ADD COLUMN authorization_record_id TEXT REFERENCES target_authorizations(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_jobs_requested_by_user ON assessment_jobs(requested_by_user_id);
