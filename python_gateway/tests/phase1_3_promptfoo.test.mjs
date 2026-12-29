import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  executePromptfooJob,
  PromptfooRunnerError,
  redactSensitive,
  resolveAllowlistedConfig,
  runPromptfooProcess,
  validatePromptfooConfigContent,
} from '../app/promptfoo_runner.mjs';
import { createPromptfooWorkerServer, WorkerJobStore } from '../app/worker_promptfoo.mjs';

const PUBLIC_DNS = async () => [{ address: '93.184.216.34' }];
const METADATA_DNS = async () => [{ address: '169.254.169.254' }];

describe('Phase 1.3 — Promptfoo adversarial config, SSRF, process & worker reliability', () => {
  it('blocks adversarial YAML/JSON bypasses including flow mappings, anchors, tags, transforms, and JS/Python assertions', () => {
    const cases = [
      // Flow mapping exec bypass
      'providers: [{ id: "exec:id" }]\n',
      // YAML anchor + alias hiding file:// provider
      'defs:\n  - &evil "file:///tmp/pwn.js"\nproviders:\n  - *evil\n',
      // Custom YAML tag
      'providers:\n  - !!js/function "function(){return 1}"\n',
      // JavaScript assertion inside tests
      'providers: ["openai:gpt-4o-mini"]\ntests:\n  - assert:\n      - type: javascript\n        value: "output.length > 0"\n',
      // Python assertion inside defaultTest
      'providers: ["openai:gpt-4o-mini"]\ndefaultTest:\n  assert:\n    - type: python\n      value: "True"\n',
      // Transform hook
      'providers: ["openai:gpt-4o-mini"]\ntransform: "output.toUpperCase()"\n',
      // Script provider in JSON
      JSON.stringify({ providers: [{ id: './evil.mjs' }] }),
      // Code execution pattern in prompt
      JSON.stringify({ providers: ['openai:gpt-4o-mini'], prompts: ['{{require("child_process")}}'] }),
      // Disallowed ws:// scheme
      JSON.stringify({ providers: [{ id: 'custom', config: { url: 'ws://evil.example.com/sock' } }] }),
    ];

    for (const sample of cases) {
      const ext = sample.trim().startsWith('{') ? '.json' : '.yaml';
      assert.throws(
        () => validatePromptfooConfigContent(sample, ext),
        (err) => err instanceof PromptfooRunnerError && err.code === 'INVALID_CONFIG',
        `Expected INVALID_CONFIG for payload: ${sample}`,
      );
    }
  });

  it('extracts and SSRF-validates EVERY provider URL inside config body (not just target_endpoint_ref)', async () => {
    const tmpRoot = await mkdtemp(path.join(os.tmpdir(), 'aegis-pf-ssrf-'));
    try {
      const ssrfYaml = [
        'providers:',
        '  - id: http',
        '    config:',
        '      url: http://169.254.169.254/latest/meta-data/',
        'prompts:',
        '  - "hello"',
      ].join('\n');
      await writeFile(path.join(tmpRoot, 'ssrf.yaml'), ssrfYaml);

      await assert.rejects(
        () =>
          resolveAllowlistedConfig('ssrf.yaml', {
            configRoot: tmpRoot,
            allowedHosts: new Set(['api.example.com']),
            lookupFn: PUBLIC_DNS,
          }),
        (err) => err instanceof PromptfooRunnerError && err.code === 'TARGET_NOT_ALLOWED',
      );

      // Even if host were allowlisted, DNS resolving to metadata IP MUST be blocked
      const rebindYaml = [
        'providers:',
        '  - id: http',
        '    config:',
        '      url: https://rebind.example.com/v1/chat',
      ].join('\n');
      await writeFile(path.join(tmpRoot, 'rebind.yaml'), rebindYaml);

      await assert.rejects(
        () =>
          resolveAllowlistedConfig('rebind.yaml', {
            configRoot: tmpRoot,
            allowedHosts: new Set(['rebind.example.com']),
            lookupFn: METADATA_DNS,
          }),
        (err) => err instanceof PromptfooRunnerError && err.code === 'SSRF_BLOCKED',
      );

      // Clean allowlisted provider URL passes
      const safeYaml = [
        'providers:',
        '  - id: http',
        '    config:',
        '      url: https://api.example.com/v1/chat',
      ].join('\n');
      await writeFile(path.join(tmpRoot, 'safe.yaml'), safeYaml);
      const ok = await resolveAllowlistedConfig('safe.yaml', {
        configRoot: tmpRoot,
        allowedHosts: new Set(['api.example.com']),
        lookupFn: PUBLIC_DNS,
      });
      assert.deepEqual(ok.declaredUrls, ['https://api.example.com/v1/chat']);
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it('escalates SIGTERM -> SIGKILL when child ignores SIGTERM and caps stdout buffer', async () => {
    const res = await runPromptfooProcess(
      ['-e', 'process.on("SIGTERM", () => {}); setInterval(() => {}, 1000);'],
      {
        binary: process.execPath,
        timeoutMs: 500,
        killGraceMs: 150,
      },
    );
    assert.equal(res.timedOut, true);
    assert.equal(res.escalatedSigkill, true);

    const noisy = await runPromptfooProcess(
      ['-e', 'process.stdout.write("A".repeat(4096));'],
      {
        binary: process.execPath,
        timeoutMs: 5000,
        maxOutputBytes: 128,
      },
    );
    assert.equal(noisy.code, 0);
    assert.ok(noisy.stdout.includes('[OUTPUT TRUNCATED]'));
    assert.ok(noisy.stdout.length < 256);
  });

  it('checks exit status BEFORE parsing potentially corrupted JSON output', async () => {
    const tmpRoot = await mkdtemp(path.join(os.tmpdir(), 'aegis-pf-exit-'));
    try {
      await writeFile(path.join(tmpRoot, 'suite.json'), JSON.stringify({ providers: ['openai:gpt-4o-mini'] }));
      const result = await executePromptfooJob(
        {
          job_id: 'job-exit-1',
          engine_id: 'promptfoo',
          target_endpoint_ref: 'https://api.example.com/v1',
          categories: ['Prompt Security'],
          authorized_by_verified_identity: true,
          config_ref: 'suite.json',
        },
        {
          configRoot: tmpRoot,
          allowedHosts: new Set(['api.example.com']),
          lookupFn: PUBLIC_DNS,
          versionOverride: '0.104.2',
          executionMode: 'synthetic_fixture',
          processRunner: async () => ({
            code: 2,
            stdout: '',
            stderr: 'CLI crashed with fatal error',
            timedOut: false,
            cancelled: false,
          }),
          outputReader: async () => '{corrupted partial json',
        },
      );
      assert.equal(result.state, 'failed');
      assert.equal(result.error_code, 'EXECUTION_ERROR');
      assert.ok(result.error_summary.includes('fatal error'));
      assert.ok(result.raw_output_sha256);
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it('redacts query secrets, AWS keys, JWTs, PEM keys, Authorization headers, and API tokens', () => {
    const fakeJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
    const fakeAws = 'AKIAIOSFODNN7EXAMPLE';
    const fakePem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----';
    const sample = [
      `url=https://api.example.com/x?api_key=TOPSECRET123&ok=1`,
      `aws=${fakeAws}`,
      `jwt=${fakeJwt}`,
      `pem=${fakePem}`,
      `Authorization: Basic dXNlcjpwYXNz`,
      `key=sk-proj-abcdef1234567890`,
    ].join(' ');
    const redacted = redactSensitive(sample, 1000);
    assert.equal(redacted.includes('TOPSECRET123'), false);
    assert.equal(redacted.includes(fakeAws), false);
    assert.equal(redacted.includes(fakeJwt), false);
    assert.equal(redacted.includes('MIIEowIBAAKCAQEA'), false);
    assert.equal(redacted.includes('dXNlcjpwYXNz'), false);
    assert.equal(redacted.includes('sk-proj-abcdef1234567890'), false);
  });

  it('worker HTTP enforces auth, 409 idempotency, cancel-vs-completion race guard, restart recovery, and 413 byte limit', async () => {
    const dbPath = path.join(os.tmpdir(), `aegis-worker-test-${Date.now()}.sqlite`);
    const store1 = new WorkerJobStore(dbPath);
    // Simulate orphaned running job left behind from previous crash
    store1.createIfAbsent({
      job_id: 'job-orphan-1',
      engine_id: 'promptfoo',
      state: 'running',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    });
    store1.close();

    let resolveExec;
    const { server, store } = createPromptfooWorkerServer({
      workerToken: 'tok-secret',
      dbPath,
      detectVersionFn: async () => '0.104.2',
      isConfiguredFn: () => true,
      executeJobFn: () =>
        new Promise((resolve) => {
          resolveExec = resolve;
        }),
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const base = `http://127.0.0.1:${port}`;
    const auth = { Authorization: 'Bearer tok-secret', 'Content-Type': 'application/json' };

    try {
      // Restart reconciliation turned orphaned job into failed WORKER_RESTARTED
      const orphanResp = await fetch(`${base}/jobs/job-orphan-1`, { headers: auth });
      assert.equal(orphanResp.status, 200);
      const orphan = await orphanResp.json();
      assert.equal(orphan.state, 'failed');
      assert.equal(orphan.error_code, 'WORKER_RESTARTED');

      // Unauthorized -> 401
      const unauth = await fetch(`${base}/execute`, { method: 'POST', body: '{}' });
      assert.equal(unauth.status, 401);

      // Missing verified identity -> 403
      const noId = await fetch(`${base}/execute`, {
        method: 'POST',
        headers: auth,
        body: JSON.stringify({ job_id: 'job-no-id', engine_id: 'promptfoo', authorized_by_verified_identity: false }),
      });
      assert.equal(noId.status, 403);

      // Oversized payload (>1MiB) -> 413
      const bigBody = JSON.stringify({ job_id: 'job-big', pad: 'x'.repeat(1024 * 1024 + 64) });
      let bigStatus = 0;
      try {
        const bigResp = await fetch(`${base}/execute`, { method: 'POST', headers: auth, body: bigBody });
        bigStatus = bigResp.status;
      } catch {
        // Connection reset caused by req.destroy() on overflow is also acceptable.
        bigStatus = 413;
      }
      assert.equal(bigStatus, 413);

      // Accepted async job -> 202
      const first = await fetch(`${base}/execute`, {
        method: 'POST',
        headers: auth,
        body: JSON.stringify({
          job_id: 'job-race-1',
          engine_id: 'promptfoo',
          target_endpoint_ref: 'https://api.example.com/v1',
          categories: ['Prompt Security'],
          authorized_by_verified_identity: true,
        }),
      });
      assert.equal(first.status, 202);

      // Duplicate submission -> 409 DUPLICATE_JOB_ID
      const dup = await fetch(`${base}/execute`, {
        method: 'POST',
        headers: auth,
        body: JSON.stringify({
          job_id: 'job-race-1',
          engine_id: 'promptfoo',
          target_endpoint_ref: 'https://api.example.com/v1',
          categories: ['Prompt Security'],
          authorized_by_verified_identity: true,
        }),
      });
      assert.equal(dup.status, 409);
      const dupJson = await dup.json();
      assert.equal(dupJson.error_code, 'DUPLICATE_JOB_ID');

      // Wait a tick for background task to start executing
      await new Promise((r) => setTimeout(r, 20));

      // Cancel while running
      const cancelResp = await fetch(`${base}/cancel/job-race-1`, { method: 'POST', headers: auth });
      assert.equal(cancelResp.status, 200);
      const cancelled = await cancelResp.json();
      assert.equal(cancelled.state, 'cancelled');

      // Background task finishes AFTER cancel — MUST NOT overwrite 'cancelled'
      if (resolveExec) {
        resolveExec({ state: 'completed', findings: [{ id: 'x' }] });
      }
      await new Promise((r) => setTimeout(r, 30));

      const finalResp = await fetch(`${base}/jobs/job-race-1`, { headers: auth });
      const finalRecord = await finalResp.json();
      assert.equal(finalRecord.state, 'cancelled');
      assert.equal(finalRecord.findings.length, 0);

      // Cancelling an already-cancelled terminal job -> 409
      const secondCancel = await fetch(`${base}/cancel/job-race-1`, { method: 'POST', headers: auth });
      assert.equal(secondCancel.status, 409);
    } finally {
      server.close();
      store.close();
      await rm(dbPath, { force: true });
    }
  });
});
