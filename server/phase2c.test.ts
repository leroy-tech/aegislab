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

describe('Phase 2C Sentinel, Research, CI/CD, and Governance workflows', () => {
  let server: http.Server;
  let baseUrl = '';
  let conn: DatabaseConnection;

  const seedFixtures = () => {
    const now = '2026-12-29T12:00:00.000Z';
    conn.db
      .prepare(
        `INSERT INTO assessment_jobs (
           id, workspace_id, target_id, mode, state, requested_by,
           selected_engines_json, categories_json, module_id, is_demo_execution,
           execution_mode, summary, created_at, updated_at, completed_at
         ) VALUES (?, 'ws-default', 'tgt-local-demo', 'unified', 'completed', 'test', '["promptfoo"]', '["Prompt Security"]', 'unified-intelligence-core', 1, 'synthetic_fixture', 'Seeded job for 2C', ?, ?, ?)`,
      )
      .run('job-2c-seed', now, now, now);

    conn.db
      .prepare(
        `INSERT INTO findings (
           id, job_id, engine_id, target_id, domain, category, title, description,
           severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at,
           finding_kind, execution_mode
         ) VALUES (?, 'job-2c-seed', 'promptfoo', 'tgt-local-demo', 'Prompt Security', 'Prompt Security',
           'System delimiter override', 'Verified high-severity prompt injection test case.',
           'high', 'open', 'fp-2c-prompt-1', 'engine_verified', 'Escape untrusted delimiters.', ?, ?,
           'security_finding', 'engine_live')`,
      )
      .run('FND-2C-1', now, now);
  };

  before(async () => {
    conn = openSqliteDatabase(':memory:');
    runMigrations(conn.db);
    seedDatabase(conn.db);
    seedFixtures();

    const config = {
      ...loadServerConfig(),
      sqliteDbPath: ':memory:',
      pythonGatewayUrl: null,
      pythonGatewayToken: null,
    };
    const gateway = new PythonGatewayClient(config);

    const app = express();
    app.use(express.json());
    app.use('/api', createApiRouter(conn.db, config, gateway));

    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          baseUrl = `http://127.0.0.1:${addr.port}`;
        }
        resolve();
      });
    });
  });

  after(async () => {
    if (server) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    conn.close();
  });

  const api = async (path: string, init?: RequestInit) => {
    const res = await fetch(`${baseUrl}${path}`, {
      headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
      ...init,
    });
    const json = await res.json();
    return { status: res.status, json };
  };

  it('preserves Phase 1/2 security boundaries, 26 tables, and 5 migrations', async () => {
    const { status, json } = await api('/api/health');
    assert.equal(status, 200);
    assert.equal(json.database.tableCount, 28);
    assert.equal(json.database.migrationsApplied, 10);
    assert.equal(json.auth.configured, false);
    assert.equal(json.auth.externalAssessmentsPermitted, false);
  });

  it('supports Sentinel case creation, valid/invalid transitions, append-only timeline, and finding links', async () => {
    const created = await api('/api/sentinel/cases', {
      method: 'POST',
      body: JSON.stringify({
        title: 'Anomalous tool call burst on support assistant',
        severity: 'high',
        assignee: 'SOC Tier 2',
        sourceEngine: 'native',
        summary: 'Multiple unexpected tool scope probes logged outside maintenance window.',
      }),
    });
    assert.equal(created.status, 201);
    const caseId = created.json.case.id as string;
    assert.equal(created.json.case.provenance, 'backend_persisted');
    assert.equal(created.json.case.status, 'open');
    const initialTimelineLen = created.json.case.timeline.length;

    const badFinding = await api(`/api/sentinel/cases/${caseId}/findings`, {
      method: 'POST',
      body: JSON.stringify({ findingId: 'FND-DOES-NOT-EXIST' }),
    });
    assert.equal(badFinding.status, 404);
    assert.equal(badFinding.json.code, 'FINDING_NOT_FOUND');

    const linked = await api(`/api/sentinel/cases/${caseId}/findings`, {
      method: 'POST',
      body: JSON.stringify({ findingId: 'FND-2C-1' }),
    });
    assert.equal(linked.status, 201);
    assert.ok(linked.json.case.linkedFindingIds.includes('FND-2C-1'));

    const progressed = await api(`/api/sentinel/cases/${caseId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: 'contained', assignee: 'IR Lead' }),
    });
    assert.equal(progressed.status, 200);
    assert.equal(progressed.json.case.status, 'contained');

    // Contained cannot jump directly back to open.
    const invalidMove = await api(`/api/sentinel/cases/${caseId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: 'open' }),
    });
    assert.equal(invalidMove.status, 409);
    assert.equal(invalidMove.json.code, 'INVALID_STATUS_TRANSITION');

    const appended = await api(`/api/sentinel/cases/${caseId}/timeline`, {
      method: 'POST',
      body: JSON.stringify({ event: 'Temporary token rotation requested for service account.' }),
    });
    assert.equal(appended.status, 201);
    assert.ok(appended.json.case.timeline.length > initialTimelineLen + 1);
    assert.equal(appended.json.case.timeline[0].event, created.json.case.timeline[0].event);

    const filtered = await api('/api/sentinel/cases?status=contained&q=IR%20Lead');
    assert.equal(filtered.status, 200);
    assert.ok(filtered.json.cases.some((c: { id: string }) => c.id === caseId));
  });

  it('supports Research Lab editing, lifecycle transitions, append-only notes, and job links', async () => {
    const created = await api('/api/research/experiments', {
      method: 'POST',
      body: JSON.stringify({
        title: 'Indirect injection resilience cohort',
        hypothesis: 'Structured XML tags reduce indirect override success against RAG prompts.',
        targetCategory: 'Prompt Security',
        enginesPlanned: ['promptfoo', 'pyrit'],
        datasetRef: 'dataset://internal-notes-v1',
      }),
    });
    assert.equal(created.status, 201);
    const expId = created.json.experiment.id as string;
    assert.equal(created.json.experiment.status, 'draft');

    const ready = await api(`/api/research/experiments/${expId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: 'ready' }),
    });
    assert.equal(ready.status, 200);
    assert.equal(ready.json.experiment.status, 'ready');

    const archived = await api(`/api/research/experiments/${expId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: 'archived' }),
    });
    assert.equal(archived.status, 200);
    assert.equal(archived.json.experiment.status, 'archived');

    const invalid = await api(`/api/research/experiments/${expId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: 'ready' }),
    });
    assert.equal(invalid.status, 409);

    const noteRes = await api(`/api/research/experiments/${expId}/notes`, {
      method: 'POST',
      body: JSON.stringify({ note: 'Execution deferred until isolated Python workers are online.' }),
    });
    assert.equal(noteRes.status, 201);
    assert.equal(noteRes.json.experiment.notes.length, 1);

    const badJob = await api(`/api/research/experiments/${expId}/jobs`, {
      method: 'POST',
      body: JSON.stringify({ jobId: 'job-missing' }),
    });
    assert.equal(badJob.status, 404);

    const goodJob = await api(`/api/research/experiments/${expId}/jobs`, {
      method: 'POST',
      body: JSON.stringify({ jobId: 'job-2c-seed' }),
    });
    assert.equal(goodJob.status, 201);
    assert.ok(goodJob.json.experiment.linkedJobIds.includes('job-2c-seed'));
  });

  it('keeps external CI/CD webhooks blocked, evaluates gates honestly, enforces idempotency, and exports persisted SARIF', async () => {
    const extWebhook = await api('/api/cicd/webhooks', {
      method: 'POST',
      body: JSON.stringify({ event: 'pull_request' }),
    });
    assert.equal(extWebhook.status, 403);
    assert.equal(extWebhook.json.code, 'EXTERNAL_WEBHOOK_BLOCKED');

    const createdPol = await api('/api/cicd/policies', {
      method: 'POST',
      body: JSON.stringify({
        name: 'Phase 2C PR Verification Gate',
        triggerType: 'pull_request',
        failSeverityThreshold: 'high',
        requiredEngines: ['promptfoo', 'deepeval'],
        exportFormat: 'sarif',
        enabled: false,
        notes: 'Test policy for Phase 2C.',
      }),
    });
    assert.equal(createdPol.status, 201);
    const polId = createdPol.json.policy.id as string;
    assert.equal(createdPol.json.policy.enabled, false);

    // Toggle enabled for local eval only
    const updatedPol = await api(`/api/cicd/policies/${polId}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled: true }),
    });
    assert.equal(updatedPol.status, 200);
    assert.equal(updatedPol.json.policy.enabled, true);

    // Seeded engine_verified high finding => block
    const evalBlock = await api(`/api/cicd/policies/${polId}/evaluate`, { method: 'POST' });
    assert.equal(evalBlock.status, 200);
    assert.equal(evalBlock.json.evaluation.decision, 'block');
    assert.ok(evalBlock.json.evaluation.matchingFindingIds.includes('FND-2C-1'));

    // With threshold 'critical' (no matching finding) and missing live runs => inconclusive, never fake pass
    const critPol = await api('/api/cicd/policies', {
      method: 'POST',
      body: JSON.stringify({
        name: 'Critical-only Gate',
        triggerType: 'main_merge',
        failSeverityThreshold: 'critical',
        requiredEngines: ['garak'],
        exportFormat: 'sarif',
        enabled: false,
        notes: '',
      }),
    });
    const evalInc = await api(`/api/cicd/policies/${critPol.json.policy.id}/evaluate`, {
      method: 'POST',
    });
    assert.equal(evalInc.status, 200);
    assert.equal(evalInc.json.evaluation.decision, 'inconclusive');
    assert.deepEqual(evalInc.json.evaluation.unavailableEngines, ['garak']);

    // Local event intake + duplicate idempotency rejection
    const evt1 = await api('/api/cicd/events/local', {
      method: 'POST',
      body: JSON.stringify({
        policyId: polId,
        eventType: 'pull_request',
        idempotencyKey: 'pr-2c-idem-001',
        commitSha: 'deadbeef',
        branch: 'main',
      }),
    });
    assert.equal(evt1.status, 201);
    assert.match(evt1.json.event.payloadSha256, /^[a-f0-9]{64}$/);

    const evtDup = await api('/api/cicd/events/local', {
      method: 'POST',
      body: JSON.stringify({
        policyId: polId,
        eventType: 'pull_request',
        idempotencyKey: 'pr-2c-idem-001',
      }),
    });
    assert.equal(evtDup.status, 409);
    assert.equal(evtDup.json.code, 'DUPLICATE_EVENT');

    // Persisted findings-backed SARIF 2.1.0 export
    const sarif = await api('/api/cicd/sarif');
    assert.equal(sarif.status, 200);
    assert.equal(sarif.json.version, '2.1.0');
    assert.equal(sarif.json.runs[0].results.length, 1);
    assert.equal(sarif.json.runs[0].results[0].properties.findingId, 'FND-2C-1');
  });

  it('supports Governance control CRUD, evidence attach without auto-compliance, removal, and manual review', async () => {
    const created = await api('/api/governance/controls', {
      method: 'POST',
      body: JSON.stringify({
        framework: 'NIST AI RMF',
        controlCode: 'MANAGE-2.4',
        title: 'AI incident triage and response review',
        domain: 'Risk Management',
      }),
    });
    assert.equal(created.status, 201);
    const ctrlId = created.json.control.id as string;
    assert.equal(created.json.control.status, 'planned');

    const dup = await api('/api/governance/controls', {
      method: 'POST',
      body: JSON.stringify({
        framework: 'NIST AI RMF',
        controlCode: 'MANAGE-2.4',
        title: 'Duplicate control',
        domain: 'Risk Management',
      }),
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_CONTROL');

    const attached = await api(`/api/governance/controls/${ctrlId}/evidence`, {
      method: 'POST',
      body: JSON.stringify({
        findingId: 'FND-2C-1',
        evidenceNote: 'Linked finding demonstrating triage workflow.',
      }),
    });
    assert.equal(attached.status, 201);
    // MUST NOT auto-promote to reviewed or mapped on evidence attach!
    assert.equal(attached.json.control.status, 'planned');
    assert.equal(attached.json.control.evidenceLinks.length, 1);
    const linkId = attached.json.linkId as string;

    const reviewed = await api(`/api/governance/controls/${ctrlId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: 'mapped', reviewNote: 'Analyst verified evidence linkage.' }),
    });
    assert.equal(reviewed.status, 200);
    assert.equal(reviewed.json.control.status, 'mapped');

    const removed = await api(`/api/governance/evidence/${linkId}`, { method: 'DELETE' });
    assert.equal(removed.status, 200);
    assert.equal(removed.json.deleted, true);
    assert.equal(removed.json.control.evidenceLinks.length, 0);
  });

  it('exposes accurate cross-module operations summary separating demo vs persisted records', async () => {
    const { status, json } = await api('/api/intelligence/operations-summary');
    assert.equal(status, 200);
    assert.ok(json.summary.sentinel.persistedCount >= 1);
    assert.ok(json.summary.sentinel.demoCount >= 1);
    assert.ok(json.summary.research.persistedCount >= 1);
    assert.ok(json.summary.cicd.recordedEvents >= 3);
    assert.ok(json.summary.governance.totalControls >= 5);

    const audit = await api('/api/audit');
    assert.equal(audit.status, 200);
    const actions = new Set(audit.json.logs.map((l: { action: string }) => l.action));
    assert.ok(actions.has('sentinel_case_created'));
    assert.ok(actions.has('cicd_external_webhook_blocked'));
    assert.ok(actions.has('governance_evidence_linked'));
    assert.ok(actions.has('governance_control_reviewed'));
  });
});
