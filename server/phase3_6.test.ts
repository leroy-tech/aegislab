import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { Server } from 'node:http';
import express from 'express';
import { openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { parseDevAllowedWorkspaces, type ServerConfig } from './config';
import { createApiRouter } from './routes/api';
import { PythonGatewayClient } from './services/gatewayClient';
import { createDevLocalSession } from './services/authService';

type SqliteConnection = ReturnType<typeof openSqliteDatabase>;
import {
  getCicdPolicyById,
  listCicdWebhookEvents,
  recordCicdEventAtomic,
} from './services/operationsService';
import {
  appendFindingInvestigationNote,
  getFindingById,
  getFindingInvestigationNotes,
  getRemediationById,
  getRemediationRetestHistory,
  recordRemediationRetestAudit,
  UNAVAILABLE_RETEST_JOB_ID,
  UNAVAILABLE_RETEST_JOB_SUMMARY,
} from './services/remediationService';

function createTestConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  return {
    port: 0,
    host: '127.0.0.1',
    isProduction: false,
    trustProxy: false,
    trustProxyInvalidReason: null,
    sqliteDbPath: ':memory:',
    pythonGatewayUrl: null,
    pythonGatewayToken: null,
    allowedOrigins: [],
    authConfigured: false,
    authEnforced: true,
    devAuthEnabled: true,
    devAuthAllowedWorkspaceIds: ['ws-alpha', 'ws-beta'],
    oidcPartialConfigured: false,
    webhookInvalidConfigReason: null,
    configWarnings: [],
    configFatalErrors: [],
    sessionTtlMinutes: 60,
    oidc: {
      issuerUrl: null,
      clientId: null,
      clientSecret: null,
      redirectUri: null,
      configured: false,
    },
    webhook: {
      enabled: false,
      hmacSecret: null,
      maxSkewSeconds: 300,
      maxPayloadBytes: 262144,
      configured: false,
    },
    externalAssessmentsPermitted: false,
    ...overrides,
  };
}

function seedTwoWorkspaces(conn: SqliteConnection) {
  const now = '2026-05-01T00:00:00.000Z';
  conn.db
    .prepare(
      `INSERT INTO workspaces (id, name, slug, created_at, updated_at)
       VALUES
         ('ws-alpha', 'Alpha', 'alpha', ?, ?),
         ('ws-beta', 'Beta', 'beta', ?, ?)`,
    )
    .run(now, now, now, now);
  conn.db
    .prepare(
      `INSERT INTO targets (
         id, workspace_id, name, target_kind, endpoint_reference, model_family,
         description, authorization_state, authorization_notes, created_at, updated_at
       ) VALUES
         ('tgt-alpha', 'ws-alpha', 'Alpha Target', 'local_demo', 'http://127.0.0.1:0/a', 'demo', 'a', 'local_demo_permitted', '', ?, ?),
         ('tgt-beta', 'ws-beta', 'Beta Target', 'local_demo', 'http://127.0.0.1:0/b', 'demo', 'b', 'local_demo_permitted', '', ?, ?)`,
    )
    .run(now, now, now, now);
  conn.db
    .prepare(
      `INSERT INTO assessment_jobs (
         id, workspace_id, target_id, mode, state, requested_by,
         selected_engines_json, categories_json, module_id, execution_mode, is_demo_execution,
         summary, created_at, updated_at
       ) VALUES
         ('job-alpha', 'ws-alpha', 'tgt-alpha', 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'overview', 'synthetic_fixture', 1, 'alpha-summary', ?, ?),
         ('job-beta', 'ws-beta', 'tgt-beta', 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'overview', 'synthetic_fixture', 1, 'secret-beta-summary', ?, ?),
         ('job-beta-2', 'ws-beta', 'tgt-beta', 'unified', 'completed', 'seed', '["native"]', '["Prompt Security"]', 'overview', 'synthetic_fixture', 1, 'secret-beta-summary-2', ?, ?)`,
    )
    .run(now, now, now, now, now, now);
  conn.db
    .prepare(
      `INSERT INTO findings (
         id, job_id, engine_id, target_id, domain, category, title, description,
         severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
       ) VALUES
         ('fnd-alpha', 'job-alpha', 'native', 'tgt-alpha', 'Prompt Security', 'Prompt Security', 'Alpha Finding', 'desc', 'high', 'open', 'fp-alpha', 'demonstration', 'fix', ?, ?),
         ('fnd-beta', 'job-beta', 'native', 'tgt-beta', 'Prompt Security', 'Prompt Security', 'Beta Finding', 'secret beta desc', 'critical', 'open', 'fp-beta', 'demonstration', 'fix', ?, ?)`,
    )
    .run(now, now, now, now);
  conn.db
    .prepare(
      `INSERT INTO remediation_items (
         id, finding_id, owner, priority, status, mitigation_notes, retest_job_id, created_at, updated_at
       ) VALUES
         ('rem-alpha', 'fnd-alpha', 'owner-a', 'high', 'awaiting_retest', 'notes', NULL, ?, ?)`,
    )
    .run(now, now);
  conn.db
    .prepare(
      `INSERT INTO cicd_policies (
         id, workspace_id, name, trigger_type, fail_severity_threshold, required_engines_json,
         export_format, enabled, notes, created_at, updated_at
       ) VALUES
         ('pol-alpha', 'ws-alpha', 'Alpha Policy', 'pull_request', 'high', '["native"]', 'sarif', 1, '', ?, ?),
         ('pol-beta', 'ws-beta', 'Beta Policy', 'pull_request', 'high', '["native"]', 'sarif', 1, '', ?, ?)`,
    )
    .run(now, now, now, now);
}

describe('Phase 3.6 Residual Security Hardening', () => {
  let conn: SqliteConnection;
  let server: Server;
  let baseUrl: string;
  let alphaToken: string;

  beforeEach(async () => {
    conn = openSqliteDatabase(':memory:');
    runMigrations(conn.db);
    seedDatabase(conn.db);
    seedTwoWorkspaces(conn);

    const config = createTestConfig();
    alphaToken = createDevLocalSession(conn.db, config, {
      email: 'alpha-p36@test.local',
      displayName: 'Alpha P36',
      role: 'security_analyst',
      workspaceId: 'ws-alpha',
    }).rawToken;

    const app = express();
    app.use(express.json());
    app.use('/api', createApiRouter(conn.db, config, new PythonGatewayClient(config)));
    server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    conn.close();
  });

  it('LOW-1: redacts foreign/nonexistent jobIds in auditEvents and deduplicates only verified authorized jobIds', async () => {
    const fixedTs = '2026-05-01T01:00:00.000Z';

    const fetchDetail = async () => {
      const res = await fetch(`${baseUrl}/api/remediations/rem-alpha`, {
        headers: { Authorization: `Bearer ${alphaToken}` },
      });
      assert.equal(res.status, 200);
      return res.json();
    };
    const setRetestFk = (jobId: string | null) => {
      conn.db.exec('PRAGMA foreign_keys = OFF');
      try {
        conn.db
          .prepare('UPDATE remediation_items SET retest_job_id = ?, updated_at = ? WHERE id = ?')
          .run(jobId, fixedTs, 'rem-alpha');
      } finally {
        conn.db.exec('PRAGMA foreign_keys = ON');
      }
    };
    const resetScenario = (fkJobId: string | null, auditDetails: string | null, auditId = 'aud-p36-cmp') => {
      setRetestFk(fkJobId);
      // Use a fresh DB per comparison? audit_logs is append-only; use isolated sub-DBs below.
      void auditDetails;
      void auditId;
    };
    void resetScenario;

    // Helper operating on a fresh isolated :memory: DB so audit_logs remains strictly append-only.
    const buildSnapshot = (fkJobId: string | null, auditDetails: string | null, auditAction = 'remediation_retest_requested') => {
      const c = openSqliteDatabase(':memory:');
      try {
        runMigrations(c.db);
        seedDatabase(c.db);
        seedTwoWorkspaces(c);
        c.db.exec('PRAGMA foreign_keys = OFF');
        try {
          c.db
            .prepare('UPDATE remediation_items SET retest_job_id = ?, updated_at = ? WHERE id = ?')
            .run(fkJobId, fixedTs, 'rem-alpha');
        } finally {
          c.db.exec('PRAGMA foreign_keys = ON');
        }
        if (auditDetails !== null) {
          c.db
            .prepare(
              `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
               VALUES ('aud-p36-cmp', 'ws-alpha', 'legacy', ?, 'remediation_item', 'rem-alpha', ?, ?)`,
            )
            .run(auditAction, auditDetails, fixedTs);
        }
        return getRemediationById(c.db, 'rem-alpha', { includeDetails: true });
      } finally {
        c.close();
      }
    };

    // 1. Valid same-workspace job appearing in BOTH FK and audit row -> preserved & deduplicated to 1 entry
    const validDb = openSqliteDatabase(':memory:');
    try {
      runMigrations(validDb.db);
      seedDatabase(validDb.db);
      seedTwoWorkspaces(validDb);
      recordRemediationRetestAudit(validDb.db, 'rem-alpha', 'job-alpha', 'alpha valid retest', 'security_analyst:a', 'ws-alpha');
      const validDetail = getRemediationById(validDb.db, 'rem-alpha', { includeDetails: true });
      assert.equal(validDetail?.retestJobId, 'job-alpha');
      assert.equal(validDetail?.retestHistory?.length, 1);
      assert.equal(validDetail?.retestHistory?.[0]?.jobId, 'job-alpha');
      assert.ok(validDetail?.auditEvents?.[0]?.details.includes('jobId=job-alpha'));
    } finally {
      validDb.close();
    }

    // 2. FK only: foreign-existing vs nonexistent -> byte-for-byte identical
    const fkForeign = buildSnapshot('job-beta', null);
    const fkGhost = buildSnapshot('job-ghost-p36', null);
    assert.deepEqual(fkForeign, fkGhost);
    assert.equal(fkForeign?.retestJobId, null);
    assert.equal(fkForeign?.retestHistory?.[0]?.jobId, UNAVAILABLE_RETEST_JOB_ID);
    assert.equal(fkForeign?.retestHistory?.[0]?.summary, UNAVAILABLE_RETEST_JOB_SUMMARY);

    // 3. Legacy audit row only: foreign-existing vs nonexistent -> byte-for-byte identical
    const audForeign = buildSnapshot(null, 'jobId=job-beta; secret foreign note');
    const audGhost = buildSnapshot(null, 'jobId=job-ghost-p36; secret foreign note');
    assert.deepEqual(audForeign, audGhost);
    assert.equal(audForeign?.retestHistory?.length, 1);
    assert.equal(audForeign?.retestHistory?.[0]?.jobId, UNAVAILABLE_RETEST_JOB_ID);
    assert.equal(audForeign?.auditEvents?.[0]?.details, UNAVAILABLE_RETEST_JOB_SUMMARY);

    // 4. BOTH FK and legacy audit row referencing same foreign vs nonexistent job -> byte-for-byte identical (2 placeholders, NO raw-jobId dedup oracle!)
    const bothForeign = buildSnapshot('job-beta', 'jobId=job-beta; legacy');
    const bothGhost = buildSnapshot('job-ghost-p36', 'jobId=job-ghost-p36; legacy');
    assert.deepEqual(bothForeign, bothGhost);
    assert.equal(bothForeign?.retestHistory?.length, 2);
    assert.equal(bothForeign?.auditEvents?.[0]?.details, UNAVAILABLE_RETEST_JOB_SUMMARY);

    // 5. Foreign in FK + different foreign in audit row vs nonexistent equivalents -> byte-for-byte identical
    const mixedForeign = buildSnapshot('job-beta', 'jobId=job-beta-2; legacy');
    const mixedGhost = buildSnapshot('job-ghost-1', 'jobId=job-ghost-2; legacy');
    assert.deepEqual(mixedForeign, mixedGhost);
    assert.equal(mixedForeign?.retestHistory?.length, 2);

    // 6. Multi-token details containing valid + foreign jobId -> redacted
    const multiTok = buildSnapshot(null, 'jobId=job-alpha; jobId=job-beta; mixed', 'remediation_updated');
    assert.equal(multiTok?.auditEvents?.[0]?.details, UNAVAILABLE_RETEST_JOB_SUMMARY);

    // Confirm no identifying foreign strings appear in ANY redacted snapshot
    const serialized = JSON.stringify({ fkForeign, audForeign, bothForeign, mixedForeign, multiTok });
    for (const secret of ['job-beta', 'job-beta-2', 'secret-beta-summary', 'ws-beta']) {
      assert.ok(!serialized.includes(secret), `Unexpected leak of "${secret}"`);
    }

    // 7. HTTP response check with foreign FK + legacy audit row
    setRetestFk('job-beta');
    conn.db
      .prepare(
        `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
         VALUES ('aud-http-p36', 'ws-alpha', 'legacy', 'remediation_retest_requested', 'remediation_item', 'rem-alpha', 'jobId=job-beta; leaked', ?)`,
      )
      .run(fixedTs);
    const httpBody = await fetchDetail();
    const httpJson = JSON.stringify(httpBody);
    assert.ok(!httpJson.includes('job-beta'));
    assert.ok(!httpJson.includes('secret-beta-summary'));
    assert.equal(httpBody.remediation.retestJobId, null);
    assert.equal(httpBody.remediation.auditEvents[0].details, UNAVAILABLE_RETEST_JOB_SUMMARY);
    assert.equal(httpBody.remediation.retestHistory.length, 2);
  });

  it('LOW-2: fails closed on direct service calls with missing, invalid, or orphaned workspaces', () => {
    const now = '2026-05-01T00:00:00.000Z';
    appendFindingInvestigationNote(conn.db, {
      findingId: 'fnd-alpha',
      author: 'security_analyst:a',
      note: 'alpha legitimate note',
      workspaceId: 'ws-alpha',
    });

    // Seed orphaned / inconsistent findings and remediation + legacy unscoped/foreign audit rows
    conn.db.exec('PRAGMA foreign_keys = OFF');
    try {
      const insF = (id: string, jobId: string, targetId: string) =>
        conn.db
          .prepare(
            `INSERT INTO findings (
               id, job_id, engine_id, target_id, domain, category, title, description,
               severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
             ) VALUES (?, ?, 'native', ?, 'D', 'C', ?, 'd', 'high', 'open', ?, 'demonstration', 'f', ?, ?)`,
          )
          .run(id, jobId, targetId, id, `fp-${id}`, now, now);

      conn.db
        .prepare(
          `INSERT INTO targets (
             id, workspace_id, name, target_kind, endpoint_reference, model_family,
             description, authorization_state, authorization_notes, created_at, updated_at
           ) VALUES ('tgt-empty-p36', '', 'Empty', 'local_demo', 'http://127.0.0.1:0/e', 'm', 'd', 'local_demo_permitted', '', ?, ?)`,
        )
        .run(now, now);
      insF('fnd-no-job', 'job-missing-p36', 'tgt-alpha');
      insF('fnd-no-tgt', 'job-alpha', 'tgt-missing-p36');
      insF('fnd-mismatch', 'job-alpha', 'tgt-beta');
      insF('fnd-empty-ws', 'job-alpha', 'tgt-empty-p36');
      conn.db
        .prepare(
          `INSERT INTO remediation_items (id, finding_id, owner, priority, status, mitigation_notes, created_at, updated_at)
           VALUES ('rem-orphan-p36', 'fnd-mismatch', 'o', 'high', 'open', 'm', ?, ?)`,
        )
        .run(now, now);
      // Legacy audit rows attached to inconsistent finding & remediation
      conn.db
        .prepare(
          `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
           VALUES
             ('aud-orph-fnd', 'ws-beta', 'legacy', 'finding_investigation_note', 'finding', 'fnd-mismatch', 'SECRET_ORPHAN_NOTE', ?),
             ('aud-orph-rem', 'ws-beta', 'legacy', 'remediation_updated', 'remediation_item', 'rem-orphan-p36', 'SECRET_ORPHAN_REM_AUDIT', ?)`,
        )
        .run(now, now);
    } finally {
      conn.db.exec('PRAGMA foreign_keys = ON');
    }

    // Valid Workspace A preserves legitimate notes & audit events
    const validFinding = getFindingById(conn.db, 'fnd-alpha', { includeNotes: true });
    assert.equal(validFinding?.investigationNotes?.length, 1);
    assert.equal(validFinding?.investigationNotes?.[0]?.note, 'alpha legitimate note');

    // Workspace B finding queried as Workspace A returns []
    assert.deepEqual(getFindingInvestigationNotes(conn.db, 'fnd-beta', 'ws-alpha'), []);
    // Empty / undefined / null / whitespace workspaceId fail closed to []
    assert.deepEqual(getFindingInvestigationNotes(conn.db, 'fnd-alpha', ''), []);
    assert.deepEqual(getFindingInvestigationNotes(conn.db, 'fnd-alpha', '   '), []);
    assert.deepEqual(getFindingInvestigationNotes(conn.db, 'fnd-alpha', undefined), []);
    assert.deepEqual(getFindingInvestigationNotes(conn.db, 'fnd-alpha', null), []);

    // Missing job, missing target, mismatched parents, empty workspace -> NO leaked legacy audit notes
    for (const badId of ['fnd-no-job', 'fnd-no-tgt', 'fnd-mismatch', 'fnd-empty-ws']) {
      const f = getFindingById(conn.db, badId, { includeNotes: true });
      assert.equal(f?.workspaceId, undefined);
      assert.deepEqual(f?.investigationNotes, []);
      assert.deepEqual(getFindingInvestigationNotes(conn.db, badId, 'ws-alpha'), []);
      assert.deepEqual(getFindingInvestigationNotes(conn.db, badId, 'ws-beta'), []);
    }

    // Orphaned remediation detail fails closed: auditEvents=[], finding=undefined, retestHistory=[]
    const orphanRem = getRemediationById(conn.db, 'rem-orphan-p36', { includeDetails: true });
    assert.equal(orphanRem?.workspaceId, undefined);
    assert.equal(orphanRem?.finding, undefined);
    assert.deepEqual(orphanRem?.auditEvents, []);
    assert.deepEqual(orphanRem?.retestHistory, []);
    assert.ok(!JSON.stringify(orphanRem).includes('SECRET_ORPHAN_REM_AUDIT'));
    assert.ok(!JSON.stringify(orphanRem).includes('SECRET_ORPHAN_NOTE'));
  });

  it('LOW-3: removes unscoped CI/CD policy event fallback even when authEnforced=false', async () => {
    const now = '2026-05-01T00:00:00.000Z';
    const localCfg = createTestConfig({ authEnforced: false, devAuthEnabled: false });
    const localApp = express();
    localApp.use(express.json());
    localApp.use('/api', createApiRouter(conn.db, localCfg, new PythonGatewayClient(localCfg)));
    const localServer = await new Promise<Server>((resolve) => {
      const s = localApp.listen(0, '127.0.0.1', () => resolve(s));
    });
    const localBaseUrl = `http://127.0.0.1:${(localServer.address() as { port: number }).port}`;

    try {
      // Seed valid alpha & beta events
      recordCicdEventAtomic(conn.db, {
        policy: getCicdPolicyById(conn.db, 'pol-alpha')!,
        eventType: 'pull_request',
        idempotencyKey: 'idem-low3-alpha',
        payloadSha256: 'sha-a',
        decision: 'pass',
        details: 'alpha event',
        actor: 'security_analyst:a',
      });
      recordCicdEventAtomic(conn.db, {
        policy: getCicdPolicyById(conn.db, 'pol-beta')!,
        eventType: 'pull_request',
        idempotencyKey: 'idem-low3-beta',
        payloadSha256: 'sha-b',
        decision: 'block',
        details: 'beta event',
        actor: 'security_analyst:b',
      });

      // Seed corrupted empty-workspace policy
      conn.db.exec('PRAGMA foreign_keys = OFF');
      try {
        conn.db
          .prepare(
            `INSERT INTO cicd_policies (
               id, workspace_id, name, trigger_type, fail_severity_threshold, required_engines_json,
               export_format, enabled, notes, created_at, updated_at
             ) VALUES ('pol-empty-p36', '', 'Corrupt Empty', 'pull_request', 'high', '["native"]', 'sarif', 1, '', ?, ?),
                      ('pol-space-p36', '   ', 'Corrupt Space', 'pull_request', 'high', '["native"]', 'sarif', 1, '', ?, ?)`,
          )
          .run(now, now, now, now);
      } finally {
        conn.db.exec('PRAGMA foreign_keys = ON');
      }

      // Valid same-workspace policy works
      const okRes = await fetch(`${baseUrl}/api/cicd/policies/pol-alpha`, {
        headers: { Authorization: `Bearer ${alphaToken}` },
      });
      assert.equal(okRes.status, 200);
      const okJson = (await okRes.json()) as { events: Array<{ idempotencyKey: string }> };
      assert.deepEqual(okJson.events.map((e) => e.idempotencyKey), ['idem-low3-alpha']);

      // Foreign workspace policy -> 403 WORKSPACE_FORBIDDEN
      const foreignRes = await fetch(`${baseUrl}/api/cicd/policies/pol-beta`, {
        headers: { Authorization: `Bearer ${alphaToken}` },
      });
      assert.equal(foreignRes.status, 403);
      assert.ok(!(await foreignRes.text()).includes('idem-low3-beta'));

      // Missing policy -> 404
      const missRes = await fetch(`${baseUrl}/api/cicd/policies/pol-does-not-exist`, {
        headers: { Authorization: `Bearer ${alphaToken}` },
      });
      assert.equal(missRes.status, 404);

      // Corrupted empty/whitespace policy rejected even when authEnforced=false!
      for (const badPolId of ['pol-empty-p36', 'pol-space-p36']) {
        const res = await fetch(`${localBaseUrl}/api/cicd/policies/${badPolId}`);
        assert.equal(res.status, 403);
        const text = await res.text();
        assert.ok(!text.includes('idem-low3-alpha'));
        assert.ok(!text.includes('idem-low3-beta'));
      }

      // Direct service scoping fails closed on blank/empty workspaceIds arrays
      assert.equal(getCicdPolicyById(conn.db, 'pol-alpha', { workspaceIds: [''] }), null);
      assert.equal(getCicdPolicyById(conn.db, 'pol-alpha', { workspaceIds: ['   '] }), null);
      assert.equal(getCicdPolicyById(conn.db, 'pol-alpha', { workspaceIds: [] }), null);
      assert.equal(getCicdPolicyById(conn.db, 'pol-beta', { workspaceIds: ['ws-alpha'] }), null);
      assert.deepEqual(listCicdWebhookEvents(conn.db, undefined, { workspaceIds: ['', '   '] }), []);
    } finally {
      await new Promise<void>((resolve) => localServer.close(() => resolve()));
    }
  });

  it('LOW-4 migration 007: preserves legacy NULL rows, blocks new NULL/empty inserts & updates, keeps policy SET NULL and workspace CASCADE, and rolls back cleanly', () => {
    const migDir006 = mkdtempSync(path.join(tmpdir(), 'aegis-mig-006-'));
    const migDirFull = path.resolve(process.cwd(), 'server/db/migrations');
    const migDirFail = mkdtempSync(path.join(tmpdir(), 'aegis-mig-007-fail-'));
    const mConn = openSqliteDatabase(':memory:');
    try {
      for (const file of [
        '001_initial_schema.sql',
        '002_add_not_run_outcome.sql',
        '003_phase1_3_provenance_and_timeout.sql',
        '004_phase3_auth_and_integrity.sql',
        '005_phase3_2_governance_scope_and_actor_defaults.sql',
        '006_phase3_5_workspace_scoped_idempotency.sql',
      ]) {
        copyFileSync(path.join(migDirFull, file), path.join(migDir006, file));
        copyFileSync(path.join(migDirFull, file), path.join(migDirFail, file));
      }

      const pre = runMigrations(mConn.db, migDir006);
      assert.equal(pre.totalApplied, 6);
      seedDatabase(mConn.db);
      const now = '2026-05-01T00:00:00.000Z';
      mConn.db
        .prepare(
          `INSERT INTO workspaces (id, name, slug, created_at, updated_at)
           VALUES ('ws-m-b', 'Mig B', 'm-b', ?, ?)`,
        )
        .run(now, now);
      mConn.db
        .prepare(
          `INSERT INTO cicd_policies (
             id, workspace_id, name, trigger_type, fail_severity_threshold, required_engines_json,
             export_format, enabled, notes, created_at, updated_at
           ) VALUES ('pol-m-a', 'ws-default', 'Pol A', 'pull_request', 'high', '["native"]', 'sarif', 1, '', ?, ?)`,
        )
        .run(now, now);
      // Pre-existing legacy NULL orphan row created before migration 007
      mConn.db
        .prepare(
          `INSERT INTO cicd_webhook_events (
             id, workspace_id, policy_id, event_type, idempotency_key, payload_sha256, decision, created_at
           ) VALUES ('evt-legacy-null', NULL, NULL, 'pull_request', 'idem-legacy-null', 'sha-l', 'inconclusive', ?)`,
        )
        .run(now);

      const preChecksums = (
        mConn.db
          .prepare('SELECT version, checksum_sha256 FROM schema_migrations ORDER BY version')
          .all() as Array<Record<string, unknown>>
      ).map((r) => ({ ...r }));

      // Rollback safety test for migration 007
      const orig007 = readFileSync(
        path.join(migDirFull, '007_phase3_6_cicd_event_workspace_triggers.sql'),
        'utf8',
      );
      writeFileSync(
        path.join(migDirFail, '007_phase3_6_cicd_event_workspace_triggers.sql'),
        `${orig007}\nINVALID SQL STATEMENT;`,
        'utf8',
      );
      assert.throws(() => runMigrations(mConn.db, migDirFail));
      assert.equal(
        (mConn.db.prepare('SELECT COUNT(*) AS c FROM schema_migrations').get() as { c: number }).c,
        6,
      );

      // Apply real migrations 007 through 011
      const post = runMigrations(mConn.db, migDirFull);
      assert.deepEqual(post.appliedVersions, ['007', '008', '009', '010', '011']);
      assert.equal(post.totalApplied, 11);
      assert.equal(mConn.db.prepare('PRAGMA foreign_key_check').all().length, 0);
      assert.deepEqual(
        (mConn.db.prepare('PRAGMA integrity_check').all() as Array<Record<string, unknown>>).map((r) => ({ ...r })),
        [{ integrity_check: 'ok' }],
      );

      // Migrations 001-006 checksums preserved untouched
      const postPreChecksums = (
        mConn.db
          .prepare("SELECT version, checksum_sha256 FROM schema_migrations WHERE version NOT IN ('007', '008', '009', '010', '011') ORDER BY version")
          .all() as Array<Record<string, unknown>>
      ).map((r) => ({ ...r }));
      assert.deepEqual(postPreChecksums, preChecksums);

      // Pre-existing legacy NULL row preserved
      assert.equal(
        (mConn.db.prepare("SELECT COUNT(*) AS c FROM cicd_webhook_events WHERE id = 'evt-legacy-null'").get() as { c: number }).c,
        1,
      );

      // New NULL, empty, and whitespace-only workspace_id inserts are rejected
      for (const badWs of [null, '', '   ']) {
        assert.throws(() => {
          mConn.db
            .prepare(
              `INSERT INTO cicd_webhook_events (
                 id, workspace_id, policy_id, event_type, idempotency_key, payload_sha256, decision, created_at
               ) VALUES (?, ?, NULL, 'pull_request', ?, 'sha-bad', 'pass', ?)`,
            )
            .run(`evt-bad-${String(badWs)}`, badWs, `key-bad-${String(badWs)}`, now);
        }, /non-empty workspace_id/);
      }

      // Valid workspace-scoped events work independently with the same key in two workspaces
      mConn.db
        .prepare(
          `INSERT INTO cicd_webhook_events (
             id, workspace_id, policy_id, event_type, idempotency_key, payload_sha256, decision, created_at
           ) VALUES
             ('evt-ok-a', 'ws-default', 'pol-m-a', 'pull_request', 'shared-007-key', 'sha-a', 'pass', ?),
             ('evt-ok-b', 'ws-m-b', NULL, 'pull_request', 'shared-007-key', 'sha-b', 'pass', ?)`,
        )
        .run(now, now);

      // Same-workspace replay still fails with UNIQUE constraint failed
      assert.throws(() => {
        mConn.db
          .prepare(
            `INSERT INTO cicd_webhook_events (
               id, workspace_id, policy_id, event_type, idempotency_key, payload_sha256, decision, created_at
             ) VALUES ('evt-dup-a', 'ws-default', 'pol-m-a', 'pull_request', 'shared-007-key', 'sha-dup', 'pass', ?)`,
          )
          .run(now);
      }, /UNIQUE constraint failed/);

      // Clearing workspace_id via UPDATE is blocked
      for (const badWs of [null, '', '   ']) {
        assert.throws(() => {
          mConn.db
            .prepare("UPDATE cicd_webhook_events SET workspace_id = ? WHERE id = 'evt-ok-a'")
            .run(badWs);
        }, /non-empty workspace_id/);
      }

      // Deleting policy sets policy_id=NULL while preserving workspace_id (trigger allows valid update)
      mConn.db.prepare("DELETE FROM cicd_policies WHERE id = 'pol-m-a'").run();
      const afterPolDel = mConn.db
        .prepare("SELECT workspace_id, policy_id FROM cicd_webhook_events WHERE id = 'evt-ok-a'")
        .get() as { workspace_id: string; policy_id: string | null };
      assert.equal(afterPolDel.workspace_id, 'ws-default');
      assert.equal(afterPolDel.policy_id, null);

      // Deleting workspace cascades delete of its events
      mConn.db.prepare("DELETE FROM workspaces WHERE id = 'ws-m-b'").run();
      assert.equal(
        (mConn.db.prepare("SELECT COUNT(*) AS c FROM cicd_webhook_events WHERE id = 'evt-ok-b'").get() as { c: number }).c,
        0,
      );

      // 6 append-only triggers + 2 workspace triggers + 2 Phase 4A/4A.1 native_test_results triggers + 2 Stage 4B.1 target_authorizations triggers + 1 Stage 4B.1.1 targets workspace immutability trigger = 13
      assert.equal(
        (mConn.db.prepare("SELECT COUNT(*) AS c FROM sqlite_master WHERE type = 'trigger'").get() as { c: number }).c,
        13,
      );
    } finally {
      mConn.close();
      rmSync(migDir006, { recursive: true, force: true });
      rmSync(migDirFail, { recursive: true, force: true });
    }
  });

  it('INFO-1: rejects non-ASCII and Unicode whitespace in parseDevAllowedWorkspaces', () => {
    assert.deepEqual(parseDevAllowedWorkspaces(undefined), {
      workspaceIds: ['ws-default'],
      invalidReason: null,
    });
    assert.deepEqual(parseDevAllowedWorkspaces(' ws-alpha , ws-beta , ws_1234abcd , ws-alpha '), {
      workspaceIds: ['ws-alpha', 'ws-beta', 'ws_1234abcd'],
      invalidReason: null,
    });
    assert.equal(parseDevAllowedWorkspaces('a'.repeat(120)).workspaceIds[0]?.length, 120);
    assert.equal(parseDevAllowedWorkspaces('a'.repeat(121)).workspaceIds.length, 0);

    const rejected = [
      '',
      '   ',
      'ws alpha',
      'ws-a\t',
      'ws-a\n',
      'ws-a\r',
      'ws-a\x00',
      'ws-a\x7f',
      '\u00a0ws-a\u00a0',
      'ws-a\u00a0',
      '\u2003ws-a',
      '\u3000ws-a',
      'ws-a\u2028',
      '\ufeffws-a',
      'ws\u200ba',
      '../ws-a',
    ];
    for (const input of rejected) {
      const parsed = parseDevAllowedWorkspaces(input);
      assert.deepEqual(parsed.workspaceIds, [], `Expected empty workspaceIds for ${JSON.stringify(input)}`);
      assert.ok(parsed.invalidReason, `Expected invalidReason for ${JSON.stringify(input)}`);
    }
  });
});
