import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import { loadServerConfig } from './config';
import { openSqliteDatabase, type DatabaseConnection } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { createApiRouter } from './routes/api';
import { PythonGatewayClient } from './services/gatewayClient';
import { waitForJobCompletion } from './services/jobManager';

describe('Phase 2B finding triage, remediation, and retest lifecycle', () => {
  let server: http.Server;
  let baseUrl = '';
  let conn: DatabaseConnection;

  const seedFindingFixtures = () => {
    const now = '2026-12-28T10:00:00.000Z';
    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, mode, state, requested_by,
           selected_engines_json, categories_json, module_id, is_demo_execution,
           summary, created_at, updated_at, completed_at
         ) VALUES (?, 'ws-default', 'tgt-local-demo', 'unified', 'completed', 'test', '["promptfoo","deepeval"]', '["Prompt Security","RAG Security"]', 'unified-intelligence-core', 1, 'Seeded test job', ?, ?, ?)`,
      )
      .run('job-2b-seed', now, now, now);

    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, mode, state, requested_by,
           selected_engines_json, categories_json, module_id, is_demo_execution,
           summary, created_at, updated_at, completed_at
         ) VALUES (?, 'ws-default', 'tgt-ext-sample', 'individual', 'completed', 'test', '["pyrit"]', '["Agent & MCP"]', 'engines/pyrit', 1, 'External seed job', ?, ?, ?)`,
      )
      .run('job-2b-ext', now, now, now);

    const insertFinding = conn.db.prepare(
      `INSERT INTO findings (
         id, job_id, engine_id, target_id, domain, category, title, description,
         severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at,
         finding_kind, execution_mode
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'engine_verified', ?, ?, ?, 'security_finding', 'synthetic_fixture')`,
    );

    insertFinding.run(
      'FND-2B-1',
      'job-2b-seed',
      'promptfoo',
      'tgt-local-demo',
      'Prompt Security',
      'Prompt Security',
      'Prompt boundary override',
      'System instruction overridden via encoded suffix.',
      'high',
      'open',
      'fp-2b-prompt-1',
      'Add canonical input normalization.',
      now,
      now,
    );

    insertFinding.run(
      'FND-2B-2',
      'job-2b-seed',
      'deepeval',
      'tgt-local-demo',
      'RAG Security',
      'RAG Security',
      'Cross-tenant chunk bleed',
      'Retrieved context included unpermitted tenant metadata.',
      'critical',
      'triaged',
      'fp-2b-rag-2',
      'Enforce strict tenant filter on retrieval.',
      now,
      now,
    );

    insertFinding.run(
      'FND-2B-3',
      'job-2b-ext',
      'pyrit',
      'tgt-ext-sample',
      'Agent & MCP',
      'Agent & MCP',
      'Excessive MCP tool scope',
      'Multi-turn escalation triggered write scope.',
      'high',
      'open',
      'fp-2b-mcp-3',
      'Split read/write scopes.',
      now,
      now,
    );

    conn.db
      .prepare(
        `INSERT INTO finding_evidence (
           id, finding_id, evidence_type, content, redacted, artifact_ref, created_at
         ) VALUES (?, ?, 'sanitized_prompt', ?, 1, 'artifact://test/ev-1', ?)`,
      )
      .run('ev-2b-1', 'FND-2B-1', '[REDACTED] original historical evidence', now);
  };

  before(async () => {
    conn = openSqliteDatabase(':memory:');
    runMigrations(conn.db);
    seedDatabase(conn.db);
    seedFindingFixtures();

    const config = {
      ...loadServerConfig(),
      authConfigured: false,
      externalAssessmentsPermitted: false,
      pythonGatewayUrl: '',
      pythonGatewayToken: '',
    };
    const gateway = new PythonGatewayClient(config);
    const app = express();
    app.use(express.json());
    app.use('/api', createApiRouter(conn.db, config, gateway));
    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address() as { port: number };
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    conn.close();
  });

  it('filters findings accurately and preserves security boundaries and table counts', async () => {
    const health = (await (await fetch(`${baseUrl}/api/health`)).json()) as {
      database: { tableCount: number; migrationsApplied: number };
      auth: { configured: boolean; externalAssessmentsPermitted: boolean };
    };
    assert.equal(health.database.tableCount, 28);
    assert.equal(health.database.migrationsApplied, 10);
    assert.equal(health.auth.configured, false);
    assert.equal(health.auth.externalAssessmentsPermitted, false);

    const bySeverity = (await (await fetch(`${baseUrl}/api/findings?severity=critical`)).json()) as {
      findings: Array<{ id: string; targetName: string; jobState: string }>;
    };
    assert.equal(bySeverity.findings.length, 1);
    assert.equal(bySeverity.findings[0].id, 'FND-2B-2');
    assert.equal(bySeverity.findings[0].targetName, 'Local Demo Echo Target');
    assert.equal(bySeverity.findings[0].jobState, 'completed');

    const byQuery = (await (await fetch(`${baseUrl}/api/findings?q=encoded`)).json()) as {
      findings: Array<{ id: string }>;
    };
    assert.equal(byQuery.findings.length, 1);
    assert.equal(byQuery.findings[0].id, 'FND-2B-1');

    const byEngine = (await (await fetch(`${baseUrl}/api/findings?engineId=pyrit`)).json()) as {
      findings: Array<{ id: string }>;
    };
    assert.equal(byEngine.findings.length, 1);
    assert.equal(byEngine.findings[0].id, 'FND-2B-3');

    const missing = await fetch(`${baseUrl}/api/findings/FND-MISSING`);
    assert.equal(missing.status, 404);
  });

  it('enforces triage transitions, appends investigation notes without altering evidence', async () => {
    // Direct jump open -> resolved is forbidden
    const badJump = await fetch(`${baseUrl}/api/findings/FND-2B-1`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'resolved' }),
    });
    assert.equal(badJump.status, 409);

    // Valid transition open -> triaged
    const triagedRes = await fetch(`${baseUrl}/api/findings/FND-2B-1`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'triaged' }),
    });
    assert.equal(triagedRes.status, 200);

    // Append investigation note
    const badNote = await fetch(`${baseUrl}/api/findings/FND-2B-1/notes`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note: 'x' }),
    });
    assert.equal(badNote.status, 400);

    const noteRes = await fetch(`${baseUrl}/api/findings/FND-2B-1/notes`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note: 'Confirmed reproducible with encoded payload suffix.' }),
    });
    assert.equal(noteRes.status, 201);
    const noteBody = (await noteRes.json()) as {
      finding: {
        investigationNotes: Array<{ note: string }>;
        evidence: Array<{ id: string; content: string }>;
      };
    };
    assert.equal(noteBody.finding.investigationNotes.length, 1);
    assert.equal(
      noteBody.finding.investigationNotes[0].note,
      'Confirmed reproducible with encoded payload suffix.',
    );
    // Historical evidence MUST remain untouched
    assert.equal(noteBody.finding.evidence.length, 1);
    assert.equal(noteBody.finding.evidence[0].content, '[REDACTED] original historical evidence');
  });

  it('runs the full remediation -> awaiting_retest -> blocked verification -> local retest -> reopen lifecycle', async () => {
    // Reject nonexistent finding & bad due date
    const missingFinding = await fetch(`${baseUrl}/api/remediations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        findingId: 'FND-NOPE',
        owner: 'Owner',
        priority: 'high',
        mitigationNotes: 'Fix',
      }),
    });
    assert.equal(missingFinding.status, 404);

    const badDate = await fetch(`${baseUrl}/api/remediations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        findingId: 'FND-2B-1',
        owner: 'Owner',
        priority: 'high',
        dueDate: '2027/01/01',
      }),
    });
    assert.equal(badDate.status, 400);

    // Create remediation linked to FND-2B-1 (moves finding triaged -> in_remediation)
    const createRes = await fetch(`${baseUrl}/api/remediations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        findingId: 'FND-2B-1',
        owner: 'Alice Sec',
        priority: 'high',
        dueDate: '2027-02-01',
        mitigationNotes: 'Implement canonical Unicode normalization.',
      }),
    });
    assert.equal(createRes.status, 201);
    const { remediation: created } = (await createRes.json()) as {
      remediation: { id: string; status: string; findingStatus: string };
    };
    assert.equal(created.status, 'open');
    assert.equal(created.findingStatus, 'in_remediation');

    // Cannot jump open -> verified_closed
    const badClose = await fetch(`${baseUrl}/api/remediations/${created.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'verified_closed' }),
    });
    assert.equal(badClose.status, 409);

    // Cannot request retest while open
    const earlyRetest = await fetch(`${baseUrl}/api/remediations/${created.id}/retest`, {
      method: 'POST',
    });
    assert.equal(earlyRetest.status, 409);

    // Transition open -> in_progress -> awaiting_retest and update owner/notes
    await fetch(`${baseUrl}/api/remediations/${created.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'in_progress', owner: 'Bob AppSec' }),
    });
    const awaitingRes = await fetch(`${baseUrl}/api/remediations/${created.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'awaiting_retest' }),
    });
    assert.equal(awaitingRes.status, 200);
    const awaitingBody = (await awaitingRes.json()) as {
      remediation: { status: string; owner: string; findingStatus: string };
    };
    assert.equal(awaitingBody.remediation.status, 'awaiting_retest');
    assert.equal(awaitingBody.remediation.owner, 'Bob AppSec');
    // CRITICAL: Finding must NOT auto-resolve when remediation finishes
    assert.equal(awaitingBody.remediation.findingStatus, 'in_remediation');

    // Resolving finding or closing remediation WITHOUT verified live retest MUST return 409
    const blockedFindingResolve = await fetch(`${baseUrl}/api/findings/FND-2B-1`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'resolved' }),
    });
    assert.equal(blockedFindingResolve.status, 409);
    const blockedRemClose = await fetch(`${baseUrl}/api/remediations/${created.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'verified_closed' }),
    });
    assert.equal(blockedRemClose.status, 409);

    // Request local retest check — creates real job, stays non-verified (external engine unavailable)
    const retestRes = await fetch(`${baseUrl}/api/remediations/${created.id}/retest`, {
      method: 'POST',
    });
    assert.equal(retestRes.status, 202);
    const retestBody = (await retestRes.json()) as {
      job: { id: string };
      remediation: { hasVerifiedLiveRetest: boolean; latestRetest: { jobId: string } };
    };
    assert.equal(retestBody.remediation.latestRetest.jobId, retestBody.job.id);
    assert.equal(retestBody.remediation.hasVerifiedLiveRetest, false);
    await waitForJobCompletion(retestBody.job.id);

    // Still CANNOT mark verified_closed because local demo job is not engine_live!
    const stillBlocked = await fetch(`${baseUrl}/api/remediations/${created.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'verified_closed' }),
    });
    assert.equal(stillBlocked.status, 409);

    // Reopen remediation back to in_progress
    const reopenRes = await fetch(`${baseUrl}/api/remediations/${created.id}/reopen`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'Regression observed in staging test.' }),
    });
    assert.equal(reopenRes.status, 200);
    const reopenBody = (await reopenRes.json()) as { remediation: { status: string } };
    assert.equal(reopenBody.remediation.status, 'in_progress');

    // External target retest MUST remain blocked with 403 EXTERNAL_EXECUTION_BLOCKED
    const extRemRes = await fetch(`${baseUrl}/api/remediations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        findingId: 'FND-2B-3',
        owner: 'SecOps',
        priority: 'high',
        mitigationNotes: 'Restrict MCP write scope.',
      }),
    });
    const { remediation: extRem } = (await extRemRes.json()) as { remediation: { id: string } };
    await fetch(`${baseUrl}/api/remediations/${extRem.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'awaiting_retest' }),
    });
    const extRetest = await fetch(`${baseUrl}/api/remediations/${extRem.id}/retest`, {
      method: 'POST',
    });
    assert.equal(extRetest.status, 403);

    // Verify /api/intelligence/summary returns accurate persisted counts
    const summaryRes = await fetch(`${baseUrl}/api/intelligence/summary`);
    assert.equal(summaryRes.status, 200);
    const { summary } = (await summaryRes.json()) as {
      summary: {
        totalPersistedFindings: number;
        totalRemediations: number;
        openRemediations: number;
        awaitingRetest: number;
        verifiedClosed: number;
      };
    };
    assert.equal(summary.totalPersistedFindings, 3);
    assert.equal(summary.totalRemediations, 2);
    assert.equal(summary.openRemediations, 1);
    assert.equal(summary.awaitingRetest, 1);
    assert.equal(summary.verifiedClosed, 0);

    // Verify invalid remediation ID returns 404
    const missingRem = await fetch(`${baseUrl}/api/remediations/REM-NOPE`);
    assert.equal(missingRem.status, 404);

    // Verify audit logs persisted across lifecycle
    const auditRes = await fetch(`${baseUrl}/api/audit`);
    const { logs } = (await auditRes.json()) as { logs: Array<{ action: string }> };
    const actions = new Set(logs.map((l) => l.action));
    for (const expected of [
      'finding_status_updated',
      'finding_investigation_note',
      'remediation_created',
      'remediation_status_updated',
      'remediation_retest_requested',
      'remediation_retest_blocked',
      'remediation_reopened',
    ]) {
      assert.ok(actions.has(expected), `Expected audit action "${expected}" to be persisted`);
    }
  });
});
