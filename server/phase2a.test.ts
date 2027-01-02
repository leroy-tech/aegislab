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

describe('Phase 2A workspace, suite, and target API foundation', () => {
  let server: http.Server;
  let baseUrl = '';
  let conn: DatabaseConnection;

  const fakeDnsLookup = async (hostname: string) => {
    if (hostname === 'internal-alias.example.com') {
      return [{ address: '127.0.0.1', family: 4 }];
    }
    return [{ address: '93.184.216.34', family: 4 }];
  };

  before(async () => {
    conn = openSqliteDatabase(':memory:');
    runMigrations(conn.db);
    seedDatabase(conn.db);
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
    app.use('/api', createApiRouter(conn.db, config, gateway, { dnsLookupFn: fakeDnsLookup }));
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

  it('preserves Phase 1 auth and external execution boundaries on /api/health', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    const body = (await res.json()) as {
      database: { tableCount: number; migrationsApplied: number };
      auth: { configured: boolean; externalAssessmentsPermitted: boolean };
    };
    assert.equal(body.database.tableCount, 28);
    assert.equal(body.database.migrationsApplied, 11);
    assert.equal(body.auth.configured, false);
    assert.equal(body.auth.externalAssessmentsPermitted, false);
  });

  it('returns seeded workspace metadata and live engine registry status', async () => {
    const wsRes = await fetch(`${baseUrl}/api/workspaces`);
    assert.equal(wsRes.status, 200);
    const wsBody = (await wsRes.json()) as { workspaces: Array<{ id: string; slug: string }> };
    assert.equal(wsBody.workspaces.length, 1);
    assert.equal(wsBody.workspaces[0].id, 'ws-default');

    const engRes = await fetch(`${baseUrl}/api/engines`);
    assert.equal(engRes.status, 200);
    const engBody = (await engRes.json()) as {
      engines: Array<{ id: string; availability: string }>;
      gatewayConfigured: boolean;
      gatewayReachable: boolean;
    };
    assert.equal(engBody.engines.length, 6);
    assert.equal(engBody.gatewayConfigured, false);
    assert.equal(engBody.gatewayReachable, false);
    const native = engBody.engines.find((e) => e.id === 'native');
    assert.equal(native?.availability, 'local_blueprint');
    for (const id of ['promptfoo', 'garak', 'pyrit', 'deepeval', 'giskard']) {
      assert.equal(engBody.engines.find((e) => e.id === id)?.availability, 'not_installed');
    }
  });

  it('supports listing, validating, creating, and deleting custom assessment suites while protecting demo templates', async () => {
    const listRes = await fetch(`${baseUrl}/api/suites`);
    assert.equal(listRes.status, 200);
    const initial = (await listRes.json()) as { suites: Array<{ id: string; isDemoTemplate: boolean }> };
    assert.equal(initial.suites.length, 3);
    assert.ok(initial.suites.every((s) => s.isDemoTemplate));

    const badRes = await fetch(`${baseUrl}/api/suites`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'x', defaultEngines: [], categories: [] }),
    });
    assert.equal(badRes.status, 400);

    const createRes = await fetch(`${baseUrl}/api/suites`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Phase 2A Custom Suite',
        moduleId: 'unified-intelligence-core',
        description: 'Custom test suite for verification',
        defaultEngines: ['native', 'promptfoo', 'native'],
        categories: ['Prompt Security', 'RAG Security', 'Prompt Security'],
      }),
    });
    assert.equal(createRes.status, 201);
    const { suite } = (await createRes.json()) as {
      suite: { id: string; defaultEngines: string[]; categories: string[]; isDemoTemplate: boolean };
    };
    assert.equal(suite.isDemoTemplate, false);
    assert.deepEqual(suite.defaultEngines, ['native', 'promptfoo']);
    assert.deepEqual(suite.categories, ['Prompt Security', 'RAG Security']);

    // Demo templates cannot be deleted
    const protectRes = await fetch(`${baseUrl}/api/suites/${initial.suites[0].id}`, {
      method: 'DELETE',
    });
    assert.equal(protectRes.status, 409);

    // Job referencing custom suite persists suiteId cleanly
    const jobRes = await fetch(`${baseUrl}/api/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targetId: 'tgt-local-demo',
        suiteId: suite.id,
        mode: 'unified',
        selectedEngines: suite.defaultEngines,
        categories: suite.categories,
        moduleId: 'unified-intelligence-core',
      }),
    });
    assert.equal(jobRes.status, 202);
    const { job } = (await jobRes.json()) as { job: { id: string; suiteId: string | null } };
    assert.equal(job.suiteId, suite.id);
    await waitForJobCompletion(job.id);

    // Unknown suiteId returns 404
    const missingSuiteJobRes = await fetch(`${baseUrl}/api/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targetId: 'tgt-local-demo',
        suiteId: 'suite-does-not-exist',
        mode: 'unified',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'unified-intelligence-core',
      }),
    });
    assert.equal(missingSuiteJobRes.status, 404);

    // Custom suite can be deleted cleanly (FK ON DELETE SET NULL preserves job history)
    const delRes = await fetch(`${baseUrl}/api/suites/${suite.id}`, { method: 'DELETE' });
    assert.equal(delRes.status, 200);

    const jobAfterDelete = (await (await fetch(`${baseUrl}/api/jobs/${job.id}`)).json()) as {
      job: { id: string; suiteId: string | null };
    };
    assert.equal(jobAfterDelete.job.suiteId, null);

    // Verify audit logs recorded create and delete
    const auditRes = await fetch(`${baseUrl}/api/audit`);
    const { logs } = (await auditRes.json()) as { logs: Array<{ action: string; resourceId: string }> };
    assert.ok(logs.some((l) => l.action === 'assessment_suite_created' && l.resourceId === suite.id));
    assert.ok(logs.some((l) => l.action === 'assessment_suite_deleted' && l.resourceId === suite.id));
  });

  it('supports target detail/delete with protections for built-in and referenced targets', async () => {
    const missingRes = await fetch(`${baseUrl}/api/targets/tgt-unknown`);
    assert.equal(missingRes.status, 404);

    // Cannot delete built-in local demo target
    const protectDefaultRes = await fetch(`${baseUrl}/api/targets/tgt-local-demo`, {
      method: 'DELETE',
    });
    assert.equal(protectDefaultRes.status, 409);

    // SSRF DNS alias still blocked
    const ssrfRes = await fetch(`${baseUrl}/api/targets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Blocked Alias',
        targetKind: 'authorised_external',
        endpointReference: 'https://internal-alias.example.com/v1',
        modelFamily: 'Test LLM',
      }),
    });
    assert.equal(ssrfRes.status, 400);

    // Register valid external target -> blocked from execution -> deletable while unreferenced
    const createTargetRes = await fetch(`${baseUrl}/api/targets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'External Temp Target',
        targetKind: 'authorised_external',
        endpointReference: 'https://api.example.com/v1',
        modelFamily: 'OpenAI-Compatible',
      }),
    });
    assert.equal(createTargetRes.status, 201);
    const { target } = (await createTargetRes.json()) as {
      target: { id: string; executionPermitted: boolean };
    };
    assert.equal(target.executionPermitted, false);

    const getRes = await fetch(`${baseUrl}/api/targets/${target.id}`);
    assert.equal(getRes.status, 200);

    const blockedJobRes = await fetch(`${baseUrl}/api/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targetId: target.id,
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'unified-intelligence-core',
      }),
    });
    assert.equal(blockedJobRes.status, 403);

    const delTargetRes = await fetch(`${baseUrl}/api/targets/${target.id}`, { method: 'DELETE' });
    assert.equal(delTargetRes.status, 200);

    // Cannot delete a local demo target once referenced by a job
    const refTargetRes = await fetch(`${baseUrl}/api/targets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Local Demo Temp 2',
        targetKind: 'local_demo',
        endpointReference: 'local://demo-temp-2',
        modelFamily: 'Echo',
      }),
    });
    assert.equal(refTargetRes.status, 201);
    const { target: refTarget } = (await refTargetRes.json()) as { target: { id: string } };
    const jobOnRef = await fetch(`${baseUrl}/api/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targetId: refTarget.id,
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'unified-intelligence-core',
      }),
    });
    assert.equal(jobOnRef.status, 202);
    const { job: createdJob } = (await jobOnRef.json()) as { job: { id: string } };
    await waitForJobCompletion(createdJob.id);

    const conflictDeleteRes = await fetch(`${baseUrl}/api/targets/${refTarget.id}`, {
      method: 'DELETE',
    });
    assert.equal(conflictDeleteRes.status, 409);
  });
});
