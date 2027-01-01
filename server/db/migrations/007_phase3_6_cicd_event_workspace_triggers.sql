-- AegisLab Unified — Phase 3.6 Migration 007
-- Enforces non-null, non-empty workspace_id on ALL new inserts and updates to
-- cicd_webhook_events via triggers while preserving migrations 001-006 unchanged
-- and preserving any pre-existing legacy orphaned rows (workspace_id IS NULL).
--
-- Does NOT reintroduce a global UNIQUE(idempotency_key) constraint; retains the
-- workspace-scoped UNIQUE(workspace_id, idempotency_key) constraint from migration 006.
-- Does NOT affect ON DELETE SET NULL on policy_id (workspace_id remains non-empty)
-- or ON DELETE CASCADE on workspace_id (DELETE does not fire INSERT/UPDATE triggers).

CREATE TRIGGER IF NOT EXISTS trg_cicd_webhook_events_require_workspace_insert
BEFORE INSERT ON cicd_webhook_events
WHEN NEW.workspace_id IS NULL OR TRIM(NEW.workspace_id) = ''
BEGIN
  SELECT RAISE(ABORT, 'cicd_webhook_events requires a non-empty workspace_id');
END;

CREATE TRIGGER IF NOT EXISTS trg_cicd_webhook_events_prevent_workspace_clear_update
BEFORE UPDATE ON cicd_webhook_events
WHEN NEW.workspace_id IS NULL OR TRIM(NEW.workspace_id) = ''
BEGIN
  SELECT RAISE(ABORT, 'cicd_webhook_events requires a non-empty workspace_id');
END;
