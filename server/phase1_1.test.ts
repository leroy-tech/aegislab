import assert from 'node:assert/strict';
import http from 'node:http';
import { afterEach, describe, it } from 'node:test';
import express from 'express';
import type { ServerConfig } from './config';
import { openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { DEFAULT_LOCAL_TARGET_ID, seedDatabase } from './db/seed';
import { createApiRouter } from './routes/api';
import { GatewayClientError, PythonGatewayClient } from './services/gatewayClient';
import {
  cancelAssessmentJob,
  getJobById,
  submitAssessmentJob,
  waitForJobCompletion,
} from './services/jobManager';
import type { DnsLookupFn } from './validation';

function makeConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  return {
    port: 0,
    host: '127.0.0.1',
    isProduction: false,
    sqliteDbPath: ':memory:',
    pythonGatewayUrl: null,
    pythonGatewayToken: null,
    allowedOrigins: [],
    authConfigured: false,
    authEnforced: false,
    devAuthEnabled: false,
    sessionTtlMinutes: 480,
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
      maxPayloadBytes: 256 * 1024,
      configured: false,
    },
    trustProxy: false,
    trustProxyInvalidReason: null,
    devAuthAllowedWorkspaceIds: ['ws-default'],
    oidcPartialConfigured: false,
    webhookInvalidConfigReason: null,
    configWarnings: [],
    configFatalErrors: [],
    externalAssessmentsPermitted: false,
    ...overrides,
  };
}

function setupMemoryDb() {
  const conn = openSqliteDatabase(':memory:');
  runMigrations(conn.db);
  seedDatabase(conn.db);
  return conn;
}

const PUBLIC_DNS_LOOKUP: DnsLookupFn = async () => [{ address: '93.184.216.34', family: 4 }];
const PRIVATE_DNS_LOOKUP: DnsLookupFn = async () => [{ address: '10.0.0.42', family: 4 }];

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('Phase 1.1 — Async job execution & cooperative cancellation', () => {
  it('enqueues job in queued state and completes asynchronously with measured durationMs', async () => {
    const conn = setupMemoryDb();
    try {
      const config = makeConfig({
        pythonGatewayUrl: 'https://gateway.example.com',
        pythonGatewayToken: 'test-token',
      });
      const gateway = new PythonGatewayClient(config, {
        dnsLookupFn: PUBLIC_DNS_LOOKUP,
        fetchFn: async () =>
          jsonResponse({ status: 'ok', gateway_version: '0.2.0', engines_registered: ['garak'] }),
      });

      const queued = submitAssessmentJob(
        conn.db,
        config,
        gateway,
        {
          targetId: DEFAULT_LOCAL_TARGET_ID,
          mode: 'unified',
          selectedEngines: ['native', 'garak'],
          categories: ['Prompt Security'],
          moduleId: 'unified-intelligence-core',
        },
        { stepDelayMs: 5 },
      );

      assert.equal(queued.state, 'queued');
      const queuedRuns = queued.engineRuns ?? [];
      assert.equal(queuedRuns.length, 2);
      assert.ok(queuedRuns.every((run) => run.outcome === 'queued'));

      await waitForJobCompletion(queued.id);
      const finished = getJobById(conn.db, queued.id)!;
      assert.equal(finished.state, 'completed');
      assert.ok(finished.completedAt !== null);

      const finishedRuns = finished.engineRuns ?? [];
      const nativeRun = finishedRuns.find((r) => r.engineId === 'native')!;
      const garakRun = finishedRuns.find((r) => r.engineId === 'garak')!;
      assert.equal(nativeRun.outcome, 'ran');
      assert.equal(typeof nativeRun.durationMs, 'number');
      assert.ok((nativeRun.durationMs ?? -1) >= 0);

      // Even when gateway /health responds ok, external engine must NEVER be falsely marked 'ran'
      assert.equal(garakRun.outcome, 'unavailable');
      assert.match(garakRun.errorSummary ?? '', /authentication/i);
    } finally {
      conn.close();
    }
  });

  it('cooperatively cancels a running job and marks pending engine runs skipped', async () => {
    const conn = setupMemoryDb();
    try {
      const config = makeConfig();
      const gateway = new PythonGatewayClient(config);

      const queued = submitAssessmentJob(
        conn.db,
        config,
        gateway,
        {
          targetId: DEFAULT_LOCAL_TARGET_ID,
          mode: 'unified',
          selectedEngines: ['native', 'garak', 'promptfoo'],
          categories: ['Prompt Security'],
          moduleId: 'unified-intelligence-core',
        },
        { stepDelayMs: 120 },
      );

      // Allow job loop to transition into 'running'
      await new Promise((resolve) => setTimeout(resolve, 25));

      const cancelled = await cancelAssessmentJob(conn.db, queued.id, gateway);
      assert.equal(cancelled.state, 'cancelled');
      assert.ok(cancelled.completedAt !== null);
      const cancelledRuns = cancelled.engineRuns ?? [];
      assert.ok(cancelledRuns.every((run) => run.outcome === 'skipped'));
    } finally {
      conn.close();
    }
  });
});

describe('Phase 1.1 — PythonGatewayClient Zod validation & error classification', () => {
  it('validates lifecycle payloads and returns typed DTOs', async () => {
    const config = makeConfig({
      pythonGatewayUrl: 'https://gateway.example.com',
      pythonGatewayToken: 'secret-tok',
    });
    const calls: string[] = [];
    const client = new PythonGatewayClient(config, {
      dnsLookupFn: PUBLIC_DNS_LOOKUP,
      fetchFn: async (input, init) => {
        const url = String(input);
        calls.push(`${init?.method ?? 'GET'} ${url}`);
        assert.equal(
          new Headers(init?.headers).get('Authorization'),
          'Bearer secret-tok',
        );
        if (url.endsWith('/health')) {
          return jsonResponse({ status: 'ok', gateway_version: '1.1.0' });
        }
        if (url.endsWith('/jobs') && init?.method === 'POST') {
          return jsonResponse({
            job_id: 'job-gw-1',
            engine_id: 'garak',
            state: 'queued',
            created_at: '2026-12-28T00:00:00Z',
            updated_at: '2026-12-28T00:00:00Z',
          });
        }
        if (url.endsWith('/jobs/job-gw-1/cancel')) {
          return jsonResponse({
            job_id: 'job-gw-1',
            engine_id: 'garak',
            state: 'cancelled',
            created_at: '2026-12-28T00:00:00Z',
            updated_at: '2026-12-28T00:01:00Z',
          });
        }
        if (url.endsWith('/jobs/job-gw-1/results')) {
          return jsonResponse({
            job_id: 'job-gw-1',
            engine_id: 'garak',
            state: 'completed',
            findings: [],
          });
        }
        return jsonResponse({
          job_id: 'job-gw-1',
          engine_id: 'garak',
          state: 'running',
          created_at: '2026-12-28T00:00:00Z',
          updated_at: '2026-12-28T00:00:10Z',
        });
      },
    });

    const health = await client.checkHealth();
    assert.equal(health.reachable, true);
    assert.equal(health.version, '1.1.0');

    const submitted = await client.submitJob({
      jobId: 'job-gw-1',
      engineId: 'garak',
      targetEndpointRef: 'https://target.example.com',
      categories: ['Prompt Security'],
      authorizedByVerifiedIdentity: false,
    });
    assert.equal(submitted.state, 'queued');

    const polled = await client.getJob('job-gw-1');
    assert.equal(polled.state, 'running');

    const results = await client.getResults('job-gw-1');
    assert.deepEqual(results.findings, []);

    const cancelled = await client.cancelJob('job-gw-1');
    assert.equal(cancelled.state, 'cancelled');
    assert.equal(calls.length, 5);
  });

  it('rejects malformed JSON and schema mismatches with MALFORMED_RESPONSE', async () => {
    const config = makeConfig({
      pythonGatewayUrl: 'https://gateway.example.com',
      pythonGatewayToken: 'tok',
    });

    const badJsonClient = new PythonGatewayClient(config, {
      dnsLookupFn: PUBLIC_DNS_LOOKUP,
      fetchFn: async () => new Response('not-json', { status: 200 }),
    });
    await assert.rejects(
      () => badJsonClient.getJob('job-x'),
      (err: unknown) => err instanceof GatewayClientError && err.code === 'MALFORMED_RESPONSE',
    );

    const badSchemaClient = new PythonGatewayClient(config, {
      dnsLookupFn: PUBLIC_DNS_LOOKUP,
      fetchFn: async () => jsonResponse({ job_id: 'job-x', unexpected: true }),
    });
    await assert.rejects(
      () => badSchemaClient.getJob('job-x'),
      (err: unknown) => err instanceof GatewayClientError && err.code === 'MALFORMED_RESPONSE',
    );
  });

  it('classifies AUTH_ERROR, ENGINE_UNAVAILABLE, and SSRF_BLOCKED accurately', async () => {
    const config = makeConfig({
      pythonGatewayUrl: 'https://gateway.example.com',
      pythonGatewayToken: 'tok',
    });

    const authClient = new PythonGatewayClient(config, {
      dnsLookupFn: PUBLIC_DNS_LOOKUP,
      fetchFn: async () => jsonResponse({ detail: 'denied' }, 403),
    });
    await assert.rejects(
      () => authClient.getJob('job-1'),
      (err: unknown) => err instanceof GatewayClientError && err.code === 'AUTH_ERROR',
    );

    const unavailClient = new PythonGatewayClient(config, {
      dnsLookupFn: PUBLIC_DNS_LOOKUP,
      fetchFn: async () => jsonResponse({ detail: 'offline' }, 503),
    });
    await assert.rejects(
      () => unavailClient.getJob('job-1'),
      (err: unknown) => err instanceof GatewayClientError && err.code === 'ENGINE_UNAVAILABLE',
    );

    const ssrfClient = new PythonGatewayClient(config, {
      dnsLookupFn: PRIVATE_DNS_LOOKUP,
      fetchFn: async () => {
        throw new Error('fetch must not be called for blocked IP');
      },
    });
    await assert.rejects(
      () => ssrfClient.getJob('job-1'),
      (err: unknown) => err instanceof GatewayClientError && err.code === 'SSRF_BLOCKED',
    );
  });
});

describe('Phase 1.1 — Express API integration (SSRF, 202 jobs, findings DTO, audit)', () => {
  let server: http.Server | null = null;
  let closeDb: (() => void) | null = null;

  afterEach(async () => {
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = null;
    }
    if (closeDb) {
      closeDb();
      closeDb = null;
    }
  });

  async function startTestServer(dnsLookupFn: DnsLookupFn) {
    const conn = setupMemoryDb();
    closeDb = conn.close;
    const config = makeConfig();
    const gateway = new PythonGatewayClient(config);
    const app = express();
    app.use(express.json());
    app.use('/api', createApiRouter(conn.db, config, gateway, { dnsLookupFn }));

    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    return { baseUrl: `http://127.0.0.1:${addr.port}`, db: conn.db };
  }

  it('enforces SSRF checks on POST /api/targets, returns 202 for local demo jobs, 403 for external targets, and logs audit events', async () => {
    const { baseUrl } = await startTestServer(async (host) => {
      if (host === 'private.example.test') return [{ address: '10.1.2.3', family: 4 }];
      return [{ address: '93.184.216.34', family: 4 }];
    });

    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as {
      database: { tableCount: number; migrationsApplied: number };
      auth: { configured: boolean; externalAssessmentsPermitted: boolean };
    };
    assert.equal(health.database.tableCount, 28);
    assert.equal(health.database.migrationsApplied, 11);
    assert.equal(health.auth.configured, false);
    assert.equal(health.auth.externalAssessmentsPermitted, false);

    // Block loopback IP
    const loopbackRes = await fetch(`${baseUrl}/api/targets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Loopback Test',
        targetKind: 'authorised_external',
        endpointReference: 'http://127.0.0.1:8080/v1',
        modelFamily: 'Test',
        description: 'Should be blocked',
      }),
    });
    assert.equal(loopbackRes.status, 400);
    const loopbackBody = (await loopbackRes.json()) as { code: string };
    assert.equal(loopbackBody.code, 'UNSAFE_TARGET_URL');

    // Block DNS resolving to RFC1918
    const dnsBlockRes = await fetch(`${baseUrl}/api/targets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Private DNS Test',
        targetKind: 'authorised_external',
        endpointReference: 'https://private.example.test/v1',
        modelFamily: 'Test',
        description: 'Should be blocked by DNS check',
      }),
    });
    assert.equal(dnsBlockRes.status, 400);
    const dnsBlockBody = (await dnsBlockRes.json()) as { code: string };
    assert.equal(dnsBlockBody.code, 'UNSAFE_TARGET_URL');

    // Allow public DNS registration (still NOT permitted to execute)
    const okTargetRes = await fetch(`${baseUrl}/api/targets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Public Staging',
        targetKind: 'authorised_external',
        endpointReference: 'https://public.example.test/v1',
        modelFamily: 'Test',
        description: 'Registered safely',
      }),
    });
    assert.equal(okTargetRes.status, 201);
    const okTargetBody = (await okTargetRes.json()) as {
      target: { id: string; executionPermitted: boolean };
    };
    assert.equal(okTargetBody.target.executionPermitted, false);

    // Executing external target must still return 403
    const extJobRes = await fetch(`${baseUrl}/api/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targetId: okTargetBody.target.id,
        mode: 'individual',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'ai-security-testing',
      }),
    });
    assert.equal(extJobRes.status, 403);
    const extJobBody = (await extJobRes.json()) as { code: string };
    assert.equal(extJobBody.code, 'EXTERNAL_EXECUTION_BLOCKED');

    // Local demo job returns 202 Accepted in queued state
    const localJobRes = await fetch(`${baseUrl}/api/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targetId: DEFAULT_LOCAL_TARGET_ID,
        mode: 'unified',
        selectedEngines: ['native'],
        categories: ['Prompt Security'],
        moduleId: 'unified-intelligence-core',
      }),
    });
    assert.equal(localJobRes.status, 202);
    const localJobBody = (await localJobRes.json()) as { job: { id: string; state: string } };
    assert.equal(localJobBody.job.state, 'queued');
    await waitForJobCompletion(localJobBody.job.id);

    // Audit endpoint captures blocked SSRF and blocked external execution
    const auditRes = await fetch(`${baseUrl}/api/audit`);
    assert.equal(auditRes.status, 200);
    const auditBody = (await auditRes.json()) as { logs: Array<{ action: string }> };
    const actions = new Set(auditBody.logs.map((entry) => entry.action));
    assert.ok(actions.has('target_registration_ssrf_blocked'));
    assert.ok(actions.has('job_blocked_external_auth_required'));
    assert.ok(actions.has('assessment_job_queued'));
  });

  it('returns consistent camelCase findings DTO with bi-directional correlations and evidence on GET and PATCH', async () => {
    const { baseUrl, db } = await startTestServer(PUBLIC_DNS_LOOKUP);
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO assessment_jobs (
         id, workspace_id, target_id, suite_id, mode, state, requested_by,
         selected_engines_json, categories_json, module_id, is_demo_execution,
         summary, created_at, updated_at, completed_at
       ) VALUES ('job-seed-1', 'ws-default', ?, NULL, 'unified', 'completed', 'test', '["native","garak"]', '["Prompt Security"]', 'unified', 1, 'test', ?, ?, ?)`,
    ).run(DEFAULT_LOCAL_TARGET_ID, now, now, now);

    db.prepare(
      `INSERT INTO findings (
         id, job_id, engine_id, target_id, domain, category, title, description,
         severity, status, fingerprint, provenance, remediation_summary, created_at, updated_at
       ) VALUES
         ('FND-1', 'job-seed-1', 'native', ?, 'Prompt Security', 'Prompt Injection', 'Primary finding', 'desc', 'high', 'open', 'fp-1', 'demonstration', 'fix 1', ?, ?),
         ('FND-2', 'job-seed-1', 'garak', ?, 'Prompt Security', 'Prompt Injection', 'Related finding', 'desc', 'high', 'open', 'fp-1', 'demonstration', 'fix 2', ?, ?)`,
    ).run(DEFAULT_LOCAL_TARGET_ID, now, now, DEFAULT_LOCAL_TARGET_ID, now, now);

    db.prepare(
      `INSERT INTO finding_correlations (id, primary_finding_id, related_finding_id, relation_type, confidence_label, created_at)
       VALUES ('corr-1', 'FND-1', 'FND-2', 'cross_engine_match', 'rule_based', ?)`,
    ).run(now);

    db.prepare(
      `INSERT INTO finding_evidence (id, finding_id, evidence_type, content, redacted, artifact_ref, created_at)
       VALUES ('ev-1', 'FND-1', 'sanitized_response', '[REDACTED]', 1, 'art://1', ?)`,
    ).run(now);

    const getRes = await fetch(`${baseUrl}/api/findings`);
    assert.equal(getRes.status, 200);
    const getBody = (await getRes.json()) as {
      findings: Array<{
        id: string;
        jobId: string;
        engineId: string;
        correlatedFindingIds: string[];
        evidence: Array<{ id: string; evidenceType: string; redacted: boolean }>;
      }>;
    };

    const f1 = getBody.findings.find((f) => f.id === 'FND-1')!;
    const f2 = getBody.findings.find((f) => f.id === 'FND-2')!;
    assert.equal(f1.jobId, 'job-seed-1');
    assert.deepEqual(f1.correlatedFindingIds, ['FND-2']);
    assert.deepEqual(f2.correlatedFindingIds, ['FND-1']);
    assert.equal(f1.evidence.length, 1);
    assert.equal(f1.evidence[0].evidenceType, 'sanitized_response');
    assert.equal(f1.evidence[0].redacted, true);

    const patchRes = await fetch(`${baseUrl}/api/findings/FND-1`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'triaged' }),
    });
    assert.equal(patchRes.status, 200);
    const patchBody = (await patchRes.json()) as {
      finding: {
        id: string;
        status: string;
        jobId: string;
        correlatedFindingIds: string[];
        evidence: Array<{ id: string }>;
      };
    };
    assert.equal(patchBody.finding.status, 'triaged');
    assert.equal(patchBody.finding.jobId, 'job-seed-1');
    assert.deepEqual(patchBody.finding.correlatedFindingIds, ['FND-2']);
    assert.equal(patchBody.finding.evidence.length, 1);
  });
});
