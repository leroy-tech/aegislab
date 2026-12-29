import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { rm } from 'node:fs/promises';
import { describe, it } from 'node:test';
import {
  isBlockedIp,
  PromptfooRunnerError,
  validatePromptfooConfigContent,
} from '../app/promptfoo_runner.mjs';
import { createPromptfooWorkerServer } from '../app/worker_promptfoo.mjs';

describe('Phase 1.4 — Promptfoo AST hardening & worker input validation', () => {
  it('blocks transformResponse, hooks, onLoad, bare scripts in tests/defaultTest/scenarios/vars, dangerous env overrides, global exec:/file:/script:, and AST prototype keys', () => {
    const blockedPayloads = [
      // Disallowed hooks
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\ntransformResponse: "json.output"\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\ntransformRequest: "body"\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nhooks:\n  beforeAll: "noop"\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nonLoad: "run"\n'],
      // Bare script filenames inside tests / defaultTest / scenarios / vars
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\ntests:\n  - "evil.js"\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\ndefaultTest:\n  vars:\n    helper: "script.py"\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nscenarios:\n  - config:\n      x: "check.mjs"\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nvars:\n  hook: "payload.sh"\n'],
      // Dangerous env overrides and unknown PROMPTFOO_* vars
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nenv:\n  NODE_OPTIONS: "--require /tmp/x.js"\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nenv:\n  NODE_TLS_REJECT_UNAUTHORIZED: "0"\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nenv:\n  HTTP_PROXY: "http://evil.example.com:8080"\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nenv:\n  PROMPTFOO_CONFIG_DIR: "/tmp"\n'],
      // Global exec:/file:/script: rejection anywhere in tree
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nprompts:\n  - "file://./secret.txt"\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\ndescription: "exec:whoami"\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nmetadata:\n  ref: "script:/tmp/a"\n'],
      // Prototype pollution caught at YAML AST level before doc.toJS()
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\n__proto__:\n  polluted: true\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nconstructor:\n  prototype:\n    polluted: true\n'],
      ['.yaml', 'providers: ["openai:gpt-4o-mini"]\nvars:\n  prototype:\n    x: 1\n'],
    ];

    for (const [ext, sample] of blockedPayloads) {
      assert.throws(
        () => validatePromptfooConfigContent(sample, ext),
        (err) => err instanceof PromptfooRunnerError && err.code === 'INVALID_CONFIG',
        `Expected INVALID_CONFIG for payload: ${sample}`,
      );
    }

    // Safe telemetry/update env flags are allowed
    const safeResult = validatePromptfooConfigContent(
      'providers: ["openai:gpt-4o-mini"]\nenv:\n  PROMPTFOO_DISABLE_TELEMETRY: "1"\n  PROMPTFOO_DISABLE_UPDATE: "1"\n',
      '.yaml',
    );
    assert.ok(safeResult.parsed);
  });

  it('extracts and normalizes scheme-less URLs across expanded URL_FIELD_KEYS', () => {
    const yaml = [
      'providers:',
      '  - id: http',
      '    config:',
      '      apiBase: api.example.com:8443/v1',
      '      origin: //cdn.example.com/model',
      '      endpointUrl: https://ep.example.com/chat',
      '      server: srv.internal.example.com',
      '      basePath: /relative/ok',
    ].join('\n');
    const res = validatePromptfooConfigContent(yaml, '.yaml');
    assert.ok(res.declaredUrls.includes('https://api.example.com:8443/v1'));
    assert.ok(res.declaredUrls.includes('https://cdn.example.com/model'));
    assert.ok(res.declaredUrls.includes('https://ep.example.com/chat'));
    assert.ok(res.declaredUrls.includes('https://srv.internal.example.com'));
    // Template expressions in URL fields rejected
    assert.throws(
      () =>
        validatePromptfooConfigContent(
          'providers:\n  - id: http\n    config:\n      apiBase: "https://{{env.HOST}}/v1"\n',
          '.yaml',
        ),
      (err) => err instanceof PromptfooRunnerError && err.code === 'INVALID_CONFIG',
    );
  });

  it('blocks IPv6 discard (100::/64) and documentation (2001:db8::/32) ranges', () => {
    assert.equal(isBlockedIp('100::1'), true);
    assert.equal(isBlockedIp('2001:db8::1'), true);
    assert.equal(isBlockedIp('2001:0db8::42'), true);
    assert.equal(isBlockedIp('2606:2800:220:1:248:1893:25c8:1946'), false);
  });

  it('worker HTTP returns 400 on malformed percent-encoding and invalid POST /execute payloads', async () => {
    const dbPath = path.join(os.tmpdir(), `aegis-pf14-worker-${Date.now()}.sqlite`);
    const { server, store } = createPromptfooWorkerServer({
      workerToken: 'tok-p14',
      dbPath,
      detectVersionFn: async () => '0.104.2',
      isConfiguredFn: () => true,
      executeJobFn: async () => ({ state: 'completed', findings: [] }),
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const base = `http://127.0.0.1:${port}`;
    const auth = { Authorization: 'Bearer tok-p14', 'Content-Type': 'application/json' };

    try {
      const badGet = await fetch(`${base}/jobs/%E0%A4%A`, { headers: auth });
      assert.equal(badGet.status, 400);

      const badCancel = await fetch(`${base}/cancel/%ZZ`, { method: 'POST', headers: auth });
      assert.equal(badCancel.status, 400);

      const badTimeout = await fetch(`${base}/execute`, {
        method: 'POST',
        headers: auth,
        body: JSON.stringify({
          job_id: 'job-bad-timeout',
          engine_id: 'promptfoo',
          target_endpoint_ref: 'https://api.example.com/v1',
          categories: ['Prompt Security'],
          authorized_by_verified_identity: true,
          timeout_seconds: 99999,
        }),
      });
      assert.equal(badTimeout.status, 400);

      const badCats = await fetch(`${base}/execute`, {
        method: 'POST',
        headers: auth,
        body: JSON.stringify({
          job_id: 'job-bad-cats',
          engine_id: 'promptfoo',
          target_endpoint_ref: 'https://api.example.com/v1',
          categories: [],
          authorized_by_verified_identity: true,
        }),
      });
      assert.equal(badCats.status, 400);
    } finally {
      server.close();
      store.close();
      await rm(dbPath, { force: true });
    }
  });
});
