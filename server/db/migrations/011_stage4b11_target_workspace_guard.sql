-- AegisLab Unified — Stage 4B.1.1 Migration 011
-- Prevents reassignment of targets.workspace_id so child target_authorizations,
-- assessment_jobs, findings, and native_test_results cannot become desynchronised
-- from their parent target's workspace.
-- Preserves migrations 001-010 and all historical records verbatim.
-- Exact table count after Migration 011: 28 tables (unchanged).
-- Exact trigger count after Migration 011: 13 triggers (12 existing + 1 new target workspace guard).

CREATE TRIGGER IF NOT EXISTS trg_targets_workspace_immutable_update
BEFORE UPDATE OF workspace_id ON targets
WHEN OLD.workspace_id IS NOT NEW.workspace_id
BEGIN
  SELECT RAISE(ABORT, 'targets.workspace_id is immutable and cannot be reassigned across workspaces');
END;
