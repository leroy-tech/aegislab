# SQLite to PostgreSQL Migration Path & Schema Comparison

## Phase 1 SQLite Tables Created (Verified Exact Count: **19 Tables**)

| # | Table | Purpose | Key Integrity Rules |
| :- | :---- | :------ | :------------------ |
| 1 | `schema_migrations` | Migration versioning & SHA-256 checksums | `PRIMARY KEY (version)` |
| 2 | `workspaces` | Tenant / workspace root | `UNIQUE (slug)`, mode `CHECK` |
| 3 | `targets` | Local demo & external target records | `FK workspace_id`, `authorization_state` `CHECK` |
| 4 | `target_authorizations` | Recorded authorization metadata | `FK target_id`, `identity_verified IN (0,1)` |
| 5 | `engine_registry` | Native + 5 V1 external engine catalog | `id CHECK`, availability `CHECK` |
| 6 | `assessment_suites` | Reusable template suites | `FK workspace_id` |
| 7 | `assessment_jobs` | Async Unified/Individual job lifecycle | `FK target_id RESTRICT`, mode/state `CHECK` |
| 8 | `job_engine_runs` | Per-engine coverage & execution outcomes | `UNIQUE (job_id, engine_id)`, `FK engine_id RESTRICT` |
| 9 | `findings` | Normalized cross-engine findings | `FK job_id/engine_id/target_id`, severity/status/provenance `CHECK` |
| 10 | `finding_evidence` | Sanitized evidence excerpts & refs | `FK finding_id CASCADE`, `redacted IN (0,1)` |
| 11 | `finding_correlations` | Cross-engine duplicate/root-cause links | `CHECK (primary <> related)`, `UNIQUE` pair |
| 12 | `remediation_items` | Owner, SLA, and fix verification state | `FK finding_id CASCADE`, priority/status `CHECK` |
| 13 | `sentinel_cases` | Investigation triage & timeline records | `FK source_engine RESTRICT`, `FK linked_finding_id SET NULL` |
| 14 | `research_experiments` | Research hypotheses & dataset refs | `FK workspace_id CASCADE` |
| 15 | `cicd_policies` | Gate thresholds & required engines | `FK workspace_id CASCADE`, trigger/format `CHECK` |
| 16 | `cicd_webhook_events` | Idempotent CI/CD webhook log | `UNIQUE (workspace_id, idempotency_key)` (SQLite migration `006`; non-empty `workspace_id` enforced on writes by migration `007` triggers; PostgreSQL DDL not yet implemented) |
| 17 | `governance_controls` | Framework control catalog | `UNIQUE (framework, control_code)` |
| 18 | `governance_evidence_links` | Evidence mapping to controls | `FK control_id CASCADE`, `FK finding_id SET NULL` |
| 19 | `audit_logs` | Append-only audit ledger | `BEFORE UPDATE`/`BEFORE DELETE` `RAISE(ABORT)` triggers |

## Reconciliation With Previously Designed 43-Table Architecture

- **Honest Status**: The original 43-table DDL/list from Google Antigravity is **not present** in this repository or conversation. No tables were silently dropped or fabricated.
- **Current Delta**: 19 foundational tables implemented; **24 additional tables** remain to be reconciled once the full 43-table specification is attached (commonly covering dedicated RBAC users/roles/sessions, multi-step red-team campaign turns/objectives, prompt/probe libraries, dataset lineage/SBOMs, vector-store index snapshots, MCP server tool manifests, guardrail versions, executive report artifacts, and notification channels).

## PostgreSQL Production Migration Mapping

| SQLite Construct | PostgreSQL Equivalent |
| :--------------- | :-------------------- |
| `TEXT` ISO timestamps | `TIMESTAMPTZ NOT NULL` |
| `INTEGER CHECK (x IN (0,1))` | `BOOLEAN NOT NULL` |
| `*_json TEXT` | `JSONB NOT NULL` (with GIN indexes where queried) |
| `CHECK (col IN (...))` | Native PostgreSQL `ENUM` or `CHECK` constraints |
| `PRAGMA foreign_keys = ON` | Native enforced foreign keys |
| `trg_audit_logs_no_update/delete` | PL/pgSQL trigger function raising exception on `UPDATE`/`DELETE` |
| Local file (`aegislab.sqlite`) | Managed PostgreSQL (e.g., Cloud SQL) with connection pooling and automated backups |
| Single-writer WAL mode | Multi-writer MVCC + advisory locks for concurrent job workers |

## Reproducible Initialization

- On backend startup (`server.ts`), `openSqliteDatabase()` enables WAL mode and `foreign_keys = ON`, `runMigrations()` applies pending SQL files transactionally with SHA-256 checksum verification, and `seedDatabase()` idempotently initializes defaults.
