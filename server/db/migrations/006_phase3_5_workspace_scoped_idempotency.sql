-- AegisLab Unified — Phase 3.5 Migration 006
-- Replaces global UNIQUE(idempotency_key) on cicd_webhook_events with
-- workspace-scoped UNIQUE(workspace_id, idempotency_key) to eliminate the
-- cross-workspace 409-vs-201 idempotency-key existence oracle.
--
-- Preserves all existing rows, event IDs, payload hashes, decisions, timestamps,
-- foreign keys, and all append-only triggers. Existing migration checksums (001-005)
-- are never modified.
--
-- workspace_id is nullable solely so any legacy orphaned row whose policy_id is NULL
-- (from ON DELETE SET NULL) is preserved without fabricating a workspace owner.
-- All new application inserts via recordCicdEventAtomic() always populate a
-- validated non-empty workspace_id.

CREATE TABLE cicd_webhook_events_new (
  id TEXT PRIMARY KEY,
  workspace_id TEXT,
  policy_id TEXT,
  event_type TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('pass', 'block', 'inconclusive', 'received')),
  created_at TEXT NOT NULL,
  FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
  FOREIGN KEY (policy_id) REFERENCES cicd_policies(id) ON DELETE SET NULL,
  UNIQUE (workspace_id, idempotency_key)
);

INSERT INTO cicd_webhook_events_new (
  id, workspace_id, policy_id, event_type, idempotency_key, payload_sha256, decision, created_at
)
SELECT
  e.id,
  p.workspace_id,
  e.policy_id,
  e.event_type,
  e.idempotency_key,
  e.payload_sha256,
  e.decision,
  e.created_at
FROM cicd_webhook_events e
LEFT JOIN cicd_policies p ON p.id = e.policy_id;

DROP TABLE cicd_webhook_events;
ALTER TABLE cicd_webhook_events_new RENAME TO cicd_webhook_events;

CREATE INDEX IF NOT EXISTS idx_cicd_webhook_events_workspace
  ON cicd_webhook_events(workspace_id);
CREATE INDEX IF NOT EXISTS idx_cicd_webhook_events_policy
  ON cicd_webhook_events(policy_id);
