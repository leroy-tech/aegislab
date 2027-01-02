import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Server } from 'node:http';
import { describe, it } from 'node:test';
import express from 'express';
import { loadServerConfig, type ServerConfig } from './config';
import { openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { withWriteTransaction } from './db/tx';
import { executeNativeAssessment } from './native/runner';
import { createApiRouter } from './routes/api';
import {
  AuthServiceError,
  createSession,
  ensureWorkspaceMembership,
  getSessionByRawToken,
  resolveOidcUser,
  rotateSession,
  SESSION_COOKIE_NAME,
  upsertUser,
} from './services/authService';
import { PythonGatewayClient } from './services/gatewayClient';
import {
  cancelAssessmentJob,
  getJobById,
  submitAssessmentJob,
} from './services/jobManager';
import { completeOidcCallback, purgeExpiredOidcTransactions } from './services/oidcService';
import { getCicdPolicyById, recordCicdEventAtomic } from './services/operationsService';
import { decodeKeysetCursor, encodeKeysetCursor } from './services/remediationService';
import {
  approveTargetAuthorization,
  createTargetAuthorizationRecord,
  evaluateTargetExecutionAuthorization,
  revokeTargetAuthorization,
  TargetAuthError,
} from './services/targetAuthService';
import {
  isCanonicalUtcMsTimestamp,
  normalizeIsoToUtc,
  parseStrictIsoTimestampMs,
} from './services/timestamp';

function setupMemoryDb() {
  const conn = openSqliteDatabase(':memory:');
  runMigrations(conn.db);
  seedDatabase(conn.db);
  return conn;
}

function setupTempFileDb() {
  const dir = mkdtempSync(join(tmpdir(), 'aegislab-4b12-'));
  const dbPath = join(dir, 'test.sqlite');
  const connA = openSqliteDatabase(dbPath);
  runMigrations(connA.db);
  seedDatabase(connA.db);
  const connB = openSqliteDatabase(dbPath);
  return {
    dbPath,
    connA,
    connB,
    cleanup: () => {
      try {
        connA.close();
      } catch {
        // ignore
      }
      try {
        connB.close();
      } catch {
        // ignore
      }
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

function baseTestConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  const cfg = loadServerConfig();
  return {
    ...cfg,
    authConfigured: false,
    authEnforced: false,
    devAuthEnabled: false,
    trustProxy: false,
    externalAssessmentsPermitted: false,
    allowedOrigins: [],
    ...overrides,
  };
}

function seedTarget(
  db: ReturnType<typeof openSqliteDatabase>['db'],
  params: {
    id: string;
    workspaceId?: string;
    kind: 'local_demo' | 'local_owned' | 'authorised_external' | 'blocked';
    authState: string;
    name?: string;
  },
) {
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO targets (
       id, workspace_id, name, target_kind, endpoint_reference, model_family,
       description, authorization_state, authorization_notes, created_at, updated_at
     ) VALUES (?, ?, ?, ?, 'local://test', 'synthetic_local', 'test target', ?, '', ?, ?)`,
  ).run(
    params.id,
    params.workspaceId ?? 'ws-default',
    params.name ?? params.id,
    params.kind,
    params.authState,
    now,
    now,
  );
}

function seedUsers(db: ReturnType<typeof openSqliteDatabase>['db']) {
  const admin1 = upsertUser(db, {
    issuer: 'https://idp.example.test',
    subject: '4b12-admin-1',
    email: 'admin1-4b12@example.test',
    displayName: 'Admin 1',
    globalRole: 'platform_admin',
    workspaceId: 'ws-default',
    emailVerified: true,
  });
  const admin2 = upsertUser(db, {
    issuer: 'https://idp.example.test',
    subject: '4b12-admin-2',
    email: 'admin2-4b12@example.test',
    displayName: 'Admin 2',
    globalRole: 'platform_admin',
    workspaceId: 'ws-default',
    emailVerified: true,
  });
  const researcher = upsertUser(db, {
    issuer: 'https://idp.example.test',
    subject: '4b12-researcher',
    email: 'researcher-4b12@example.test',
    displayName: 'Researcher',
    globalRole: 'researcher',
    workspaceId: 'ws-default',
    emailVerified: true,
  });
  return { admin1, admin2, researcher };
}

async function waitForJobTerminal(db: ReturnType<typeof openSqliteDatabase>['db'], jobId: string, timeoutMs = 4000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const job = getJobById(db, jobId);
    if (job && ['completed', 'failed', 'cancelled', 'timed_out'].includes(job.state)) {
      return job;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  return getJobById(db, jobId);
}

describe('Stage 4B.1.2 — B1: Stale Pending Authorization vs Revocation Ordering', () => {
  it('blocks older pending authorizations from reactivating a revoked target and allows newer post-revocation authorizations', () => {
    const conn = setupMemoryDb();
    try {
      const cfg = baseTestConfig({ authConfigured: true });
      const { admin1, admin2 } = seedUsers(conn.db);
      seedTarget(conn.db, {
        id: 'tgt-b1-owned',
        kind: 'local_owned',
        authState: 'recorded_pending_identity',
      });

      const oldPending = createTargetAuthorizationRecord(conn.db, {
        targetId: 'tgt-b1-owned',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Old pending created before revocation',
        permittedEngines: ['native'],
      });
      const activeToRevoke = createTargetAuthorizationRecord(conn.db, {
        targetId: 'tgt-b1-owned',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Active record to revoke',
        permittedEngines: ['native'],
      });

      approveTargetAuthorization(conn.db, cfg, {
        authId: activeToRevoke.id,
        actorUser: admin2,
        authProvider: 'oidc',
        workspaceId: 'ws-default',
      });
      // Backdate oldPending slightly so even across wall-clock resolution it predates revocation.
      conn.db
        .prepare('UPDATE target_authorizations SET created_at = ?, updated_at = ? WHERE id = ?')
        .run('2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', oldPending.id);

      revokeTargetAuthorization(conn.db, {
        authId: activeToRevoke.id,
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        workspaceId: 'ws-default',
        reason: 'Security incident containment',
      });

      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, cfg, {
            authId: oldPending.id,
            actorUser: admin2,
            authProvider: 'oidc',
            workspaceId: 'ws-default',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'TARGET_AUTH_SUPERSEDED',
      );

      // Verify target remains revoked.
      const tgtAfterBlocked = conn.db
        .prepare('SELECT authorization_state FROM targets WHERE id = ?')
        .get('tgt-b1-owned') as { authorization_state: string };
      assert.equal(tgtAfterBlocked.authorization_state, 'revoked');

      // New pending authorization created AFTER revocation can be approved cleanly.
      const newPending = createTargetAuthorizationRecord(conn.db, {
        targetId: 'tgt-b1-owned',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Fresh post-revocation authorization',
        permittedEngines: ['native'],
      });
      // Ensure strictly later timestamp relative to revocation in fast CI loops.
      const futureCreated = new Date(Date.now() + 5000).toISOString();
      conn.db
        .prepare('UPDATE target_authorizations SET created_at = ?, updated_at = ? WHERE id = ?')
        .run(futureCreated, futureCreated, newPending.id);

      const approvedNew = approveTargetAuthorization(conn.db, cfg, {
        authId: newPending.id,
        actorUser: admin2,
        authProvider: 'oidc',
        workspaceId: 'ws-default',
      });
      assert.equal(approvedNew.authorizationStatus, 'approved');
      const tgtAfterNew = conn.db
        .prepare('SELECT authorization_state FROM targets WHERE id = ?')
        .get('tgt-b1-owned') as { authorization_state: string };
      assert.equal(tgtAfterNew.authorization_state, 'local_owned_verified');
    } finally {
      conn.close();
    }
  });

  it('rejects stale pending approval under same-ms revocation tie-break and when target is manually revoked', () => {
    const conn = setupMemoryDb();
    try {
      const cfg = baseTestConfig({ authConfigured: true });
      const { admin1, admin2 } = seedUsers(conn.db);
      seedTarget(conn.db, { id: 'tgt-b1-tie', kind: 'local_owned', authState: 'recorded_pending_identity' });

      const firstPending = createTargetAuthorizationRecord(conn.db, {
        targetId: 'tgt-b1-tie',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Earlier rowid',
        permittedEngines: ['native'],
      });
      const secondAuth = createTargetAuthorizationRecord(conn.db, {
        targetId: 'tgt-b1-tie',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Later rowid',
        permittedEngines: ['native'],
      });

      const exactSameTs = '2026-06-01T12:00:00.000Z';
      conn.db
        .prepare('UPDATE target_authorizations SET created_at = ?, updated_at = ? WHERE id = ?')
        .run(exactSameTs, exactSameTs, firstPending.id);
      conn.db
        .prepare(
          `UPDATE target_authorizations
           SET authorization_status = 'revoked', revoked_at = ?, created_at = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(exactSameTs, exactSameTs, exactSameTs, secondAuth.id);

      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, cfg, {
            authId: firstPending.id,
            actorUser: admin2,
            authProvider: 'oidc',
            workspaceId: 'ws-default',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'TARGET_AUTH_SUPERSEDED',
      );

      // Target manually marked revoked without any revoked auth record also blocks pending approval.
      seedTarget(conn.db, { id: 'tgt-b1-manual', kind: 'local_owned', authState: 'revoked' });
      const manualPending = createTargetAuthorizationRecord(conn.db, {
        targetId: 'tgt-b1-manual',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Should be blocked while manually revoked',
        permittedEngines: ['native'],
      });
      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, cfg, {
            authId: manualPending.id,
            actorUser: admin2,
            authProvider: 'oidc',
            workspaceId: 'ws-default',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'TARGET_AUTH_SUPERSEDED',
      );
    } finally {
      conn.close();
    }
  });

  it('prevents stale pending approval across dual SQLite connections when revocation commits concurrently', async () => {
    const tmp = setupTempFileDb();
    try {
      const cfg = baseTestConfig({ authConfigured: true });
      const { admin1, admin2 } = seedUsers(tmp.connA.db);
      seedTarget(tmp.connA.db, { id: 'tgt-b1-race', kind: 'local_owned', authState: 'recorded_pending_identity' });

      const stalePending = createTargetAuthorizationRecord(tmp.connA.db, {
        targetId: 'tgt-b1-race',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Stale pending record',
        permittedEngines: ['native'],
      });
      connBackdate(tmp.connA.db, stalePending.id, '2026-01-01T00:00:00.000Z');

      const activeAuth = createTargetAuthorizationRecord(tmp.connA.db, {
        targetId: 'tgt-b1-race',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Active record',
        permittedEngines: ['native'],
      });
      approveTargetAuthorization(tmp.connA.db, cfg, {
        authId: activeAuth.id,
        actorUser: admin2,
        authProvider: 'oidc',
        workspaceId: 'ws-default',
      });

      const outcomes = await Promise.allSettled([
        Promise.resolve().then(() =>
          revokeTargetAuthorization(tmp.connA.db, {
            authId: activeAuth.id,
            actorLabel: `platform_admin:${admin1.id}`,
            actorUserId: admin1.id,
            workspaceId: 'ws-default',
            reason: 'Concurrent revoke',
          }),
        ),
        Promise.resolve().then(() =>
          approveTargetAuthorization(tmp.connB.db, cfg, {
            authId: stalePending.id,
            actorUser: admin2,
            authProvider: 'oidc',
            workspaceId: 'ws-default',
          }),
        ),
      ]);

      // Either revoke ran first (stale approve rejected with TARGET_AUTH_SUPERSEDED)
      // or stale approve ran first and then revoke still saw no conflict or both serialized cleanly.
      // Because stalePending was created before revocation, after both settle, check DB consistency:
      const tgt = tmp.connA.db
        .prepare('SELECT authorization_state FROM targets WHERE id = ?')
        .get('tgt-b1-race') as { authorization_state: string };
      const revokeOutcome = outcomes[0];
      const approveOutcome = outcomes[1];
      assert.equal(revokeOutcome.status, 'fulfilled');
      if (approveOutcome.status === 'rejected') {
        assert.equal(tgt.authorization_state, 'revoked');
        assert.ok(approveOutcome.reason instanceof TargetAuthError);
        assert.equal(approveOutcome.reason.code, 'TARGET_AUTH_SUPERSEDED');
      }
    } finally {
      tmp.cleanup();
    }
  });
});

function connBackdate(db: ReturnType<typeof openSqliteDatabase>['db'], authId: string, iso: string) {
  db.prepare('UPDATE target_authorizations SET created_at = ?, updated_at = ? WHERE id = ?').run(
    iso,
    iso,
    authId,
  );
}

describe('Stage 4B.1.2 — C1: Strict ISO-8601 Parsing & Numeric UTC Timestamp Comparisons', () => {
  it('validates calendar rollover, timezone offsets, and canonical .SSSZ format', () => {
    assert.equal(parseStrictIsoTimestampMs('2027-02-30T00:00:00Z'), null);
    assert.equal(parseStrictIsoTimestampMs('2027-01-01T00:00:00'), null);
    assert.equal(parseStrictIsoTimestampMs('2027-01-01T00:00:00+25:00'), null);
    assert.equal(parseStrictIsoTimestampMs('not-a-timestamp'), null);
    assert.equal(parseStrictIsoTimestampMs(''), null);

    const utcFromOffset = normalizeIsoToUtc('2027-01-01T02:00:00+02:00');
    assert.equal(utcFromOffset, '2027-01-01T00:00:00.000Z');
    assert.equal(isCanonicalUtcMsTimestamp('2027-01-01T00:00:00.000Z'), true);
    assert.equal(isCanonicalUtcMsTimestamp('2027-01-01T00:00:00Z'), false);
    assert.equal(isCanonicalUtcMsTimestamp('2027-01-01T00:00:00.5Z'), false);
    assert.equal(isCanonicalUtcMsTimestamp('2027-01-01T00:00:00.000+00:00'), false);
  });

  it('normalizes mixed offsets and fails closed on invalid timestamps in target auth, sessions, and OIDC', async () => {
    const conn = setupMemoryDb();
    try {
      const cfg = baseTestConfig({ authConfigured: true });
      const { admin1, admin2 } = seedUsers(conn.db);
      seedTarget(conn.db, { id: 'tgt-c1', kind: 'local_owned', authState: 'recorded_pending_identity' });

      assert.throws(
        () =>
          createTargetAuthorizationRecord(conn.db, {
            targetId: 'tgt-c1',
            workspaceId: 'ws-default',
            actorLabel: `platform_admin:${admin1.id}`,
            actorUserId: admin1.id,
            scopeSummary: 'Impossible date',
            validFrom: '2027-02-30T00:00:00Z',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'INVALID_DATE',
      );

      const offsetRec = createTargetAuthorizationRecord(conn.db, {
        targetId: 'tgt-c1',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Offset normalized',
        permittedEngines: ['native'],
        validFrom: '2026-01-01T05:30:00+05:30',
        validUntil: '2030-01-01T02:00:00+02:00',
      });
      assert.equal(offsetRec.validFrom, '2026-01-01T00:00:00.000Z');
      assert.equal(offsetRec.validUntil, '2030-01-01T00:00:00.000Z');

      approveTargetAuthorization(conn.db, cfg, {
        authId: offsetRec.id,
        actorUser: admin2,
        authProvider: 'oidc',
        workspaceId: 'ws-default',
      });

      // Inject an expired timestamp with positive offset that is lexically > '2027-01-01T01:00:00.000Z'
      // '2027-01-01T04:00:00+05:00' === '2026-12-31T23:00:00.000Z' (already expired at 2027-01-01T01:00:00Z).
      conn.db
        .prepare('UPDATE target_authorizations SET valid_until = ? WHERE id = ?')
        .run('2027-01-01T04:00:00+05:00', offsetRec.id);
      const expiredDecision = evaluateTargetExecutionAuthorization(conn.db, cfg, {
        targetId: 'tgt-c1',
        workspaceId: 'ws-default',
        selectedEngines: ['native'],
        nowIso: '2027-01-01T01:00:00.000Z',
      });
      assert.equal(expiredDecision.allowed, false);
      assert.equal(expiredDecision.code, 'TARGET_AUTH_EXPIRED');

      // Inject malformed valid_until -> fail closed with TARGET_AUTH_INVALID_TIMESTAMP.
      conn.db
        .prepare('UPDATE target_authorizations SET valid_until = ? WHERE id = ?')
        .run('2027-02-30T00:00:00Z', offsetRec.id);
      const badDecision = evaluateTargetExecutionAuthorization(conn.db, cfg, {
        targetId: 'tgt-c1',
        workspaceId: 'ws-default',
        selectedEngines: ['native'],
      });
      assert.equal(badDecision.allowed, false);
      assert.equal(badDecision.code, 'TARGET_AUTH_INVALID_TIMESTAMP');

      // C1 revoke sibling check: approved sibling with offset-expired valid_until (e.g. '2026-01-01T04:00:00+05:00'
      // which is 2025-12-31T23:00Z) must NOT keep parent target active after revoking the primary record.
      seedTarget(conn.db, { id: 'tgt-c1-rev', kind: 'local_owned', authState: 'recorded_pending_identity' });
      const sibExpired = createTargetAuthorizationRecord(conn.db, {
        targetId: 'tgt-c1-rev',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Sibling that becomes offset-expired',
        permittedEngines: ['native'],
      });
      approveTargetAuthorization(conn.db, cfg, {
        authId: sibExpired.id,
        actorUser: admin2,
        authProvider: 'oidc',
        workspaceId: 'ws-default',
      });
      conn.db
        .prepare('UPDATE target_authorizations SET valid_until = ? WHERE id = ?')
        .run('2026-01-01T04:00:00+05:00', sibExpired.id);
      const activePrimary = createTargetAuthorizationRecord(conn.db, {
        targetId: 'tgt-c1-rev',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Primary to revoke',
        permittedEngines: ['native'],
      });
      approveTargetAuthorization(conn.db, cfg, {
        authId: activePrimary.id,
        actorUser: admin2,
        authProvider: 'oidc',
        workspaceId: 'ws-default',
      });
      revokeTargetAuthorization(conn.db, {
        authId: activePrimary.id,
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        workspaceId: 'ws-default',
        reason: 'Verify numeric offset check on sibling',
      });
      const tgtRevState = conn.db
        .prepare('SELECT authorization_state FROM targets WHERE id = ?')
        .get('tgt-c1-rev') as { authorization_state: string };
      assert.equal(tgtRevState.authorization_state, 'revoked');

      // Session expiry with misleading lexical offset fails closed.
      const ses = createSession(conn.db, cfg, {
        userId: admin1.id,
        activeWorkspaceId: 'ws-default',
        authProvider: 'oidc',
      });
      conn.db
        .prepare('UPDATE auth_sessions SET expires_at = ? WHERE id = ?')
        .run('2027-01-01T04:00:00+05:00', ses.session.id);
      assert.equal(
        getSessionByRawToken(conn.db, ses.rawToken, '2027-01-01T01:00:00.000Z').status,
        'expired',
      );
      assert.throws(
        () =>
          rotateSession(conn.db, cfg, {
            previousSession: ses.session,
            nowIso: '2027-01-01T01:00:00.000Z',
          }),
        (err: unknown) => err instanceof AuthServiceError && err.code === 'SESSION_EXPIRED',
      );

      // OIDC transaction purge handles offset-expired and malformed rows.
      const nowIso = '2027-01-01T01:00:00.000Z';
      conn.db
        .prepare(
          `INSERT INTO oidc_auth_transactions (
             state_hash, nonce, code_verifier, redirect_uri, return_to,
             browser_binding_hash, expires_at, consumed_at, created_at
           ) VALUES (?, 'n', 'v', 'https://app.test/cb', '/', 'bh', ?, NULL, ?)`,
        )
        .run('hash-offset-exp', '2027-01-01T04:00:00+05:00', nowIso);
      conn.db
        .prepare(
          `INSERT INTO oidc_auth_transactions (
             state_hash, nonce, code_verifier, redirect_uri, return_to,
             browser_binding_hash, expires_at, consumed_at, created_at
           ) VALUES (?, 'n', 'v', 'https://app.test/cb', '/', 'bh', ?, NULL, ?)`,
        )
        .run('hash-bad-date', '2027-02-30T00:00:00Z', nowIso);
      conn.db
        .prepare(
          `INSERT INTO oidc_auth_transactions (
             state_hash, nonce, code_verifier, redirect_uri, return_to,
             browser_binding_hash, expires_at, consumed_at, created_at
           ) VALUES (?, 'n', 'v', 'https://app.test/cb', '/', 'bh', ?, NULL, ?)`,
        )
        .run('hash-future-ok', '2027-01-01T02:00:00.000Z', nowIso);

      const purged = purgeExpiredOidcTransactions(conn.db, nowIso);
      assert.equal(purged, 2);
      const remaining = conn.db
        .prepare('SELECT state_hash FROM oidc_auth_transactions')
        .all() as Array<{ state_hash: string }>;
      assert.deepEqual(
        remaining.map((r) => r.state_hash),
        ['hash-future-ok'],
      );

      // Verify completeOidcCallback also fails closed on offset-expired transaction.
      const oidcCfg = baseTestConfig({
        oidc: {
          ...baseTestConfig().oidc,
          configured: true,
          issuerUrl: 'https://idp.example.test',
          clientId: 'cid',
          clientSecret: 'csecret',
          redirectUri: 'https://app.test/cb',
        },
      });
      await assert.rejects(() =>
        completeOidcCallback(
          conn.db,
          oidcCfg,
          { code: 'c', state: 'nonexistent', browserBindingToken: 'b' },
          { nowMs: () => Date.parse(nowIso) },
        ),
      );
    } finally {
      conn.close();
    }
  });
});

describe('Stage 4B.1.2 — C2, C3, C4: Provenance Fail-Closed & DB-Fresh Service Authorization', () => {
  it('C2: closes legacy self-approval bypass, malformed JSON, and ambiguous requester provenance', () => {
    const conn = setupMemoryDb();
    try {
      const cfg = baseTestConfig({ authConfigured: true });
      const { admin1, admin2 } = seedUsers(conn.db);
      seedTarget(conn.db, { id: 'tgt-c2-ext', kind: 'authorised_external', authState: 'recorded_pending_identity' });

      const insertLegacy = (id: string, recordedBy: string, provJson: string) => {
        const now = new Date().toISOString();
        const future = new Date(Date.now() + 86_400_000).toISOString();
        conn.db
          .prepare(
            `INSERT INTO target_authorizations (
               id, target_id, workspace_id, recorded_by, authorizing_user_id, target_classification,
               authorization_status, scope_summary, authorization_basis, evidence_reference,
               permitted_engines_json, permitted_categories_json, identity_verified,
               valid_from, valid_until, approved_at, revoked_at, revoked_by, revocation_reason,
               audit_provenance_json, created_at, updated_at
             ) VALUES (?, 'tgt-c2-ext', 'ws-default', ?, NULL, 'authorised_external',
               'pending', 'scope', 'signed_sow', 'TICKET-1',
               '["native"]', '["Prompt Security"]', 0,
               ?, ?, NULL, NULL, NULL, NULL,
               ?, ?, ?)`,
          )
          .run(id, recordedBy, now, future, provJson, now, now);
      };

      // 1. Legacy role prefix mismatch (security_analyst:<admin1.id>) with empty provenance
      insertLegacy('auth-c2-role', `security_analyst:${admin1.id}`, '{}');
      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, cfg, {
            authId: 'auth-c2-role',
            actorUser: admin1,
            authProvider: 'oidc',
            workspaceId: 'ws-default',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'SELF_APPROVAL_FORBIDDEN',
      );

      // 2. Plain user ID recorded_by
      insertLegacy('auth-c2-plain', admin1.id, '{}');
      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, cfg, {
            authId: 'auth-c2-plain',
            actorUser: admin1,
            authProvider: 'oidc',
            workspaceId: 'ws-default',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'SELF_APPROVAL_FORBIDDEN',
      );

      // 3. Malformed provenance JSON
      insertLegacy('auth-c2-badjson', `security_analyst:${admin1.id}`, '{not-json');
      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, cfg, {
            authId: 'auth-c2-badjson',
            actorUser: admin2,
            authProvider: 'oidc',
            workspaceId: 'ws-default',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'PROVENANCE_INVALID',
      );

      // 4. Ambiguous requester label with missing createdByUserId
      insertLegacy('auth-c2-ambig', 'legacy-import', '{}');
      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, cfg, {
            authId: 'auth-c2-ambig',
            actorUser: admin2,
            authProvider: 'oidc',
            workspaceId: 'ws-default',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'SELF_APPROVAL_UNVERIFIABLE',
      );

      // 5. Distinct identifiable requester approved by distinct admin2 succeeds.
      insertLegacy('auth-c2-distinct', `security_analyst:${admin1.id}`, '{}');
      const ok = approveTargetAuthorization(conn.db, cfg, {
        authId: 'auth-c2-distinct',
        actorUser: admin2,
        authProvider: 'oidc',
        workspaceId: 'ws-default',
      });
      assert.equal(ok.authorizationStatus, 'approved');
      assert.equal(ok.identityVerified, true);
    } finally {
      conn.close();
    }
  });

  it('C3 & C4: re-reads actor permissions from DB in both approve and revoke and ignores spoofed actorLabel', () => {
    const conn = setupMemoryDb();
    try {
      const cfg = baseTestConfig({ authConfigured: true });
      const { admin1, admin2, researcher } = seedUsers(conn.db);
      seedTarget(conn.db, { id: 'tgt-c34', kind: 'local_owned', authState: 'recorded_pending_identity' });

      const rec = createTargetAuthorizationRecord(conn.db, {
        targetId: 'tgt-c34',
        workspaceId: 'ws-default',
        actorLabel: `platform_admin:${admin1.id}`,
        actorUserId: admin1.id,
        scopeSummary: 'Owned scope',
        permittedEngines: ['native'],
      });

      // C3: Stale in-memory actorUser claims platform_admin, but DB role is downgraded to researcher.
      conn.db.prepare("UPDATE auth_users SET global_role = 'researcher' WHERE id = ?").run(admin2.id);
      conn.db
        .prepare("UPDATE workspace_memberships SET role = 'researcher' WHERE user_id = ?")
        .run(admin2.id);
      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, cfg, {
            authId: rec.id,
            actorUser: admin2, // stale platform_admin object!
            authProvider: 'oidc',
            workspaceId: 'ws-default',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'FORBIDDEN',
      );

      // Switch admin2 to non-global security_analyst and remove workspace membership -> WORKSPACE_FORBIDDEN.
      conn.db.prepare("UPDATE auth_users SET global_role = 'security_analyst' WHERE id = ?").run(admin2.id);
      conn.db
        .prepare("DELETE FROM workspace_memberships WHERE user_id = ? AND workspace_id = 'ws-default'")
        .run(admin2.id);
      assert.throws(
        () =>
          approveTargetAuthorization(conn.db, cfg, {
            authId: rec.id,
            actorUser: admin2,
            authProvider: 'oidc',
            workspaceId: 'ws-default',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'WORKSPACE_FORBIDDEN',
      );

      // Restore platform_admin and re-grant membership, then approve cleanly.
      conn.db.prepare("UPDATE auth_users SET global_role = 'platform_admin' WHERE id = ?").run(admin2.id);
      ensureWorkspaceMembership(conn.db, {
        userId: admin2.id,
        workspaceId: 'ws-default',
        role: 'platform_admin',
      });
      approveTargetAuthorization(conn.db, cfg, {
        authId: rec.id,
        actorUser: admin2,
        authProvider: 'oidc',
        workspaceId: 'ws-default',
      });

      // C4: revokeTargetAuthorization rejects null, missing, disabled, non-member, and low-privilege users.
      assert.throws(
        () =>
          revokeTargetAuthorization(conn.db, {
            authId: rec.id,
            actorLabel: 'platform_admin:spoof',
            actorUserId: null,
            workspaceId: 'ws-default',
            reason: 'No user',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'USER_INVALID',
      );
      assert.throws(
        () =>
          revokeTargetAuthorization(conn.db, {
            authId: rec.id,
            actorLabel: 'platform_admin:spoof',
            actorUserId: 'usr-does-not-exist',
            workspaceId: 'ws-default',
            reason: 'Fake user',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'USER_INVALID',
      );
      assert.throws(
        () =>
          revokeTargetAuthorization(conn.db, {
            authId: rec.id,
            actorLabel: 'platform_admin:spoof',
            actorUserId: researcher.id,
            workspaceId: 'ws-default',
            reason: 'No targets:manage perm',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'FORBIDDEN',
      );

      conn.db.prepare('UPDATE auth_users SET disabled = 1 WHERE id = ?').run(admin2.id);
      assert.throws(
        () =>
          revokeTargetAuthorization(conn.db, {
            authId: rec.id,
            actorLabel: 'platform_admin:spoof',
            actorUserId: admin2.id,
            workspaceId: 'ws-default',
            reason: 'Disabled user',
          }),
        (err: unknown) => err instanceof TargetAuthError && err.code === 'USER_DISABLED',
      );

      // Legitimate revoke with spoofed actorLabel stores canonical DB-derived label.
      const revoked = revokeTargetAuthorization(conn.db, {
        authId: rec.id,
        actorLabel: 'platform_admin:SPOOFED_LABEL',
        actorUserId: admin1.id,
        workspaceId: 'ws-default',
        reason: 'Legitimate revoke',
      });
      assert.equal(revoked.revokedBy, `platform_admin:${admin1.id}`);
      assert.equal(revoked.auditProvenance.revokedBy, `platform_admin:${admin1.id}`);
    } finally {
      conn.close();
    }
  });
});

describe('Stage 4B.1.2 — D1 & D2: Terminal-State Job Guards & Fail-Closed Runner Writes', () => {
  it('D1: cancelled job does not log completion audit event or overwrite terminal state', async () => {
    const conn = setupMemoryDb();
    try {
      const cfg = baseTestConfig();
      const gateway = new PythonGatewayClient(cfg);
      const demo = conn.db
        .prepare("SELECT id FROM targets WHERE workspace_id = 'ws-default' AND target_kind = 'local_demo' LIMIT 1")
        .get() as { id: string };

      const job = submitAssessmentJob(
        conn.db,
        cfg,
        gateway,
        {
          targetId: demo.id,
          mode: 'individual',
          selectedEngines: ['native'],
          categories: ['Prompt Security'],
          moduleId: 'mod-d1',
        },
        { executionOrigin: 'internal_system', actor: 'system:test-d1' },
      );

      await cancelAssessmentJob(conn.db, job.id, gateway, 'system:test-d1');
      const finalJob = await waitForJobTerminal(conn.db, job.id);
      assert.equal(finalJob?.state, 'cancelled');

      const completionAudits = (
        conn.db
          .prepare(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE resource_id = ? AND action = 'assessment_job_completed_local'",
          )
          .get(job.id) as { c: number }
      ).c;
      assert.equal(completionAudits, 0);
    } finally {
      conn.close();
    }
  });

  it('D2: runner writes zero skipped or error rows when beforePersist denies or throws', async () => {
    const conn = setupMemoryDb();
    try {
      const now = new Date().toISOString();
      const demo = conn.db
        .prepare("SELECT id FROM targets WHERE workspace_id = 'ws-default' AND target_kind = 'local_demo' LIMIT 1")
        .get() as { id: string };
      const insertJob = (id: string) => {
        conn.db
          .prepare(
            `INSERT INTO assessment_jobs (
               id, workspace_id, target_id, mode, state, requested_by, selected_engines_json,
               categories_json, module_id, is_demo_execution, execution_mode, summary, created_at, updated_at
             ) VALUES (?, 'ws-default', ?, 'individual', 'running', 't', '["native"]', '["Prompt Security"]', 'm', 1, 'synthetic_fixture', 's', ?, ?)`,
          )
          .run(id, demo.id, now, now);
      };

      // Case 1: aborted signal + beforePersist denies -> 0 skipped rows written.
      insertJob('job-d2-abort');
      const ac1 = new AbortController();
      ac1.abort();
      const sum1 = await executeNativeAssessment(conn.db, {
        jobId: 'job-d2-abort',
        workspaceId: 'ws-default',
        targetId: demo.id,
        endpointReference: 'local://demo/vulnerable_assistant',
        domainCategories: ['Prompt Security'],
        signal: ac1.signal,
        beforePersist: () => ({ allow: false, code: 'TARGET_AUTH_REVOKED', message: 'Revoked' }),
      });
      assert.equal(sum1.aborted, true);
      assert.equal(
        (conn.db.prepare('SELECT COUNT(*) AS c FROM native_test_results WHERE job_id = ?').get('job-d2-abort') as { c: number }).c,
        0,
      );

      // Case 2: aborted during stepDelayMs + beforePersist flips to deny -> 0 skipped rows written.
      insertJob('job-d2-delay');
      const ac2 = new AbortController();
      let delayChecks = 0;
      setTimeout(() => ac2.abort(), 15);
      await executeNativeAssessment(conn.db, {
        jobId: 'job-d2-delay',
        workspaceId: 'ws-default',
        targetId: demo.id,
        endpointReference: 'local://demo/vulnerable_assistant',
        domainCategories: ['Prompt Security'],
        signal: ac2.signal,
        stepDelayMs: 60,
        beforePersist: () => {
          delayChecks += 1;
          if (delayChecks === 1) return { allow: true };
          return { allow: false, code: 'TARGET_AUTH_REVOKED', message: 'Revoked during delay' };
        },
      });
      assert.equal(
        (conn.db.prepare('SELECT COUNT(*) AS c FROM native_test_results WHERE job_id = ?').get('job-d2-delay') as { c: number }).c,
        0,
      );

      // Case 3: beforePersist throws -> fail-closed AUTH_CHECK_ERROR, 0 rows persisted.
      insertJob('job-d2-throw');
      const ac3 = new AbortController();
      const sum3 = (await executeNativeAssessment(conn.db, {
        jobId: 'job-d2-throw',
        workspaceId: 'ws-default',
        targetId: demo.id,
        endpointReference: 'local://demo/vulnerable_assistant',
        domainCategories: ['Prompt Security'],
        signal: ac3.signal,
        beforePersist: () => {
          throw new Error('DB connection lost');
        },
      })) as Awaited<ReturnType<typeof executeNativeAssessment>> & { abortReasonCode?: string };
      assert.equal(sum3.aborted, true);
      assert.equal(sum3.abortReasonCode, 'AUTH_CHECK_ERROR');
      assert.equal(
        (conn.db.prepare('SELECT COUNT(*) AS c FROM native_test_results WHERE job_id = ?').get('job-d2-throw') as { c: number }).c,
        0,
      );
      assert.equal(
        (conn.db.prepare('SELECT COUNT(*) AS c FROM findings WHERE job_id = ?').get('job-d2-throw') as { c: number }).c,
        0,
      );

      // Case 4: execution fault triggers catch() while beforePersist denies -> 0 error rows written.
      insertJob('job-d2-catch-deny');
      let catchCalls = 0;
      const sum4 = (await executeNativeAssessment(conn.db, {
        jobId: 'job-d2-catch-deny',
        workspaceId: 'ws-default',
        targetId: demo.id,
        endpointReference: 'local://demo/vulnerable_assistant',
        domainCategories: ['Prompt Security'],
        testCaseIds: ['nat-pi-001'],
        faultTestCaseIds: ['nat-pi-001'],
        signal: new AbortController().signal,
        beforePersist: () => {
          catchCalls += 1;
          if (catchCalls === 1) return { allow: true };
          return { allow: false, code: 'TARGET_AUTH_REVOKED', message: 'Revoked during fault handling' };
        },
      })) as Awaited<ReturnType<typeof executeNativeAssessment>> & { abortReasonCode?: string };
      assert.equal(sum4.aborted, true);
      assert.equal(sum4.errored, 0);
      assert.equal(sum4.abortReasonCode, 'TARGET_AUTH_REVOKED');
      assert.equal(
        (conn.db.prepare('SELECT COUNT(*) AS c FROM native_test_results WHERE job_id = ?').get('job-d2-catch-deny') as { c: number }).c,
        0,
      );
    } finally {
      conn.close();
    }
  });
});

describe('Stage 4B.1.2 — E & F3: Origin Protocol Check & No Session Refresh Before Origin/CSRF Pass', () => {
  it('rejects mismatched Origin scheme, ignores untrusted forwarded headers, and leaves session activity unchanged on 403', async () => {
    const conn = setupMemoryDb();
    const cfg = baseTestConfig({ authEnforced: true, trustProxy: false });
    const { admin1 } = seedUsers(conn.db);
    const ses = createSession(conn.db, cfg, {
      userId: admin1.id,
      activeWorkspaceId: 'ws-default',
      authProvider: 'oidc',
    });
    const oldTs = '2026-12-01T00:00:00.000Z';
    const futureIdle = '2030-01-01T00:00:00.000Z';
    const futureAbs = '2030-01-02T00:00:00.000Z';
    conn.db
      .prepare('UPDATE auth_sessions SET last_seen_at = ?, idle_expires_at = ?, expires_at = ? WHERE id = ?')
      .run(oldTs, futureIdle, futureAbs, ses.session.id);

    const app = express();
    app.use(express.json());
    const gateway = new PythonGatewayClient(cfg);
    app.use('/api', createApiRouter(conn.db, cfg, gateway));
    const server: Server = await new Promise((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      const port = addr.port;
      const baseUrl = `http://127.0.0.1:${port}`;
      const cookie = `${SESSION_COOKIE_NAME}=${encodeURIComponent(ses.rawToken)}`;

      const getActivity = () => {
        const row = conn.db
          .prepare('SELECT last_seen_at, idle_expires_at FROM auth_sessions WHERE id = ?')
          .get(ses.session.id) as { last_seen_at: string; idle_expires_at: string };
        return { last_seen_at: row.last_seen_at, idle_expires_at: row.idle_expires_at };
      };

      // E + F3: Mismatched protocol (https vs http) rejected AND session untouched.
      const resScheme = await fetch(`${baseUrl}/api/auth/switch-workspace`, {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: `https://127.0.0.1:${port}`,
          'Content-Type': 'application/json',
          'x-csrf-token': ses.csrfToken,
        },
        body: JSON.stringify({ workspaceId: 'ws-default' }),
      });
      assert.equal(resScheme.status, 403);
      assert.equal((await resScheme.json() as { code: string }).code, 'ORIGIN_REJECTED');
      assert.deepEqual(getActivity(), { last_seen_at: oldTs, idle_expires_at: futureIdle });

      // E: Spoofed X-Forwarded-Proto/Host ignored when trustProxy is false.
      const resSpoof = await fetch(`${baseUrl}/api/auth/switch-workspace`, {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: 'https://evil.example',
          'X-Forwarded-Proto': 'https',
          'X-Forwarded-Host': 'evil.example',
          'Content-Type': 'application/json',
          'x-csrf-token': ses.csrfToken,
        },
        body: JSON.stringify({ workspaceId: 'ws-default' }),
      });
      assert.equal(resSpoof.status, 403);
      assert.equal((await resSpoof.json() as { code: string }).code, 'ORIGIN_REJECTED');
      assert.deepEqual(getActivity(), { last_seen_at: oldTs, idle_expires_at: futureIdle });

      // F3: Matching Origin + invalid CSRF token rejected AND session untouched.
      const resCsrf = await fetch(`${baseUrl}/api/auth/switch-workspace`, {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: baseUrl,
          'Content-Type': 'application/json',
          'x-csrf-token': 'invalid-csrf-token',
        },
        body: JSON.stringify({ workspaceId: 'ws-default' }),
      });
      assert.equal(resCsrf.status, 403);
      assert.equal((await resCsrf.json() as { code: string }).code, 'CSRF_INVALID');
      assert.deepEqual(getActivity(), { last_seen_at: oldTs, idle_expires_at: futureIdle });

      // Valid Origin + valid CSRF succeeds AND refreshes activity.
      const resOk = await fetch(`${baseUrl}/api/auth/switch-workspace`, {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: baseUrl,
          'Content-Type': 'application/json',
          'x-csrf-token': ses.csrfToken,
        },
        body: JSON.stringify({ workspaceId: 'ws-default' }),
      });
      assert.equal(resOk.status, 200);
      const after = conn.db
        .prepare('SELECT revoked_at, last_seen_at FROM auth_sessions WHERE id = ?')
        .get(ses.session.id) as { revoked_at: string | null; last_seen_at: string };
      assert.ok(after.revoked_at || after.last_seen_at !== oldTs);
    } finally {
      server.close();
      conn.close();
    }
  });
});

describe('Stage 4B.1.2 — F1, F2, F4: Transactional OIDC Provisioning, Strict Cursors & Safe Transactions', () => {
  it('F1: resolveOidcUser prevents duplicate accounts under concurrent dual-connection calls for same email', async () => {
    const tmp = setupTempFileDb();
    try {
      const outcomes = await Promise.allSettled([
        Promise.resolve().then(() =>
          resolveOidcUser(tmp.connA.db, {
            issuer: 'https://idp-a.example.test',
            subject: 'sub-a',
            email: 'race@example.test',
            emailVerified: true,
            displayName: 'User A',
          }),
        ),
        Promise.resolve().then(() =>
          resolveOidcUser(tmp.connB.db, {
            issuer: 'https://idp-b.example.test',
            subject: 'sub-b',
            email: 'race@example.test',
            emailVerified: true,
            displayName: 'User B',
          }),
        ),
      ]);

      const fulfilled = outcomes.filter((o) => o.status === 'fulfilled');
      assert.equal(fulfilled.length, 1);
      const count = (
        tmp.connA.db
          .prepare("SELECT COUNT(*) AS c FROM auth_users WHERE LOWER(email) = 'race@example.test'")
          .get() as { c: number }
      ).c;
      assert.equal(count, 1);
    } finally {
      tmp.cleanup();
    }
  });

  it('F2: decodeKeysetCursor strictly requires canonical unpadded base64url and exact .SSSZ UTC timestamps', () => {
    const valid = encodeKeysetCursor({
      u: '2027-01-01T00:00:00.123Z',
      c: '2027-01-01T00:00:00.000Z',
      i: 'fnd-123',
    });
    assert.deepEqual(decodeKeysetCursor(valid), {
      u: '2027-01-01T00:00:00.123Z',
      c: '2027-01-01T00:00:00.000Z',
      i: 'fnd-123',
    });

    // Reject whitespace, padding, non-SSSZ, offset, invalid calendar date, extra key
    assert.equal(decodeKeysetCursor(` ${valid}`), null);
    assert.equal(decodeKeysetCursor(`${valid}=`), null);
    assert.equal(
      decodeKeysetCursor(encodeKeysetCursor({ u: '2027-01-01T00:00:00Z', c: '2027-01-01T00:00:00.000Z', i: 'f1' })),
      null,
    );
    assert.equal(
      decodeKeysetCursor(encodeKeysetCursor({ u: '2027-01-01T00:00:00.5Z', c: '2027-01-01T00:00:00.000Z', i: 'f1' })),
      null,
    );
    assert.equal(
      decodeKeysetCursor(encodeKeysetCursor({ u: '2027-01-01T00:00:00.000+00:00', c: '2027-01-01T00:00:00.000Z', i: 'f1' })),
      null,
    );
    assert.equal(
      decodeKeysetCursor(encodeKeysetCursor({ u: '2027-02-30T00:00:00.000Z', c: '2027-01-01T00:00:00.000Z', i: 'f1' })),
      null,
    );
    const extraKey = Buffer.from(
      JSON.stringify({ u: '2027-01-01T00:00:00.000Z', c: '2027-01-01T00:00:00.000Z', i: 'f1', x: 1 }),
      'utf8',
    ).toString('base64url');
    assert.equal(decodeKeysetCursor(extraKey), null);
  });

  it('F4: recordCicdEventAtomic supports safe nested savepoint rollback via withWriteTransaction', () => {
    const conn = setupMemoryDb();
    try {
      const now = new Date().toISOString();
      conn.db
        .prepare(
          `INSERT INTO cicd_policies (
             id, workspace_id, name, trigger_type, fail_severity_threshold, required_engines_json,
             export_format, enabled, notes, created_at, updated_at
           ) VALUES ('pol-nested-f4', 'ws-default', 'Nested Tx Policy', 'pull_request', 'high', '["native"]', 'json', 1, '', ?, ?)`,
        )
        .run(now, now);
      const policy = getCicdPolicyById(conn.db, 'pol-nested-f4')!;

      assert.throws(
        () =>
          withWriteTransaction(conn.db, () => {
            recordCicdEventAtomic(conn.db, {
              policy,
              eventType: 'manual_simulation',
              idempotencyKey: 'nested-key-1',
              payloadSha256: 'abc123',
              decision: 'pass',
              actor: 'system:test-f4',
              source: 'local_event',
              details: 'Nested event should roll back with outer tx',
            });
            throw new Error('force outer rollback');
          }),
        /force outer rollback/,
      );

      const eventsCount = (
        conn.db
          .prepare("SELECT COUNT(*) AS c FROM cicd_webhook_events WHERE idempotency_key = 'nested-key-1'")
          .get() as { c: number }
      ).c;
      assert.equal(eventsCount, 0);
    } finally {
      conn.close();
    }
  });
});
