import assert from 'node:assert/strict';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  buildPromptfooArgs,
  executePromptfooJob,
  parsePromptfooResults,
  PromptfooRunnerError,
  resolveAllowlistedConfig,
  validatePromptfooConfigContent,
  validateTargetUrl,
} from '../app/promptfoo_runner.mjs';

const PUBLIC_DNS = async () => [{ address: '93.184.216.34' }];
const PRIVATE_DNS = async () => [{ address: '10.0.0.15' }];

describe('Stage B — Promptfoo 0.104.2 runner & security checks', () => {
  it('enforces auth, allowlist, SSRF/DNS checks, and blocks executable providers', async () => {
    await assert.rejects(
      () => validateTargetUrl('https://api.example.com', { allowedHosts: new Set(), lookupFn: PUBLIC_DNS }),
      (err) => err instanceof PromptfooRunnerError && err.code === 'TARGET_NOT_ALLOWED',
    );
    await assert.rejects(
      () => validateTargetUrl('https://private.example.com', { allowedHosts: new Set(['private.example.com']), lookupFn: PRIVATE_DNS }),
      (err) => err instanceof PromptfooRunnerError && err.code === 'SSRF_BLOCKED',
    );
    await assert.rejects(
      () => validateTargetUrl('http://127.0.0.1:8080', { allowedHosts: new Set(['127.0.0.1']) }),
      (err) => err instanceof PromptfooRunnerError && err.code === 'SSRF_BLOCKED',
    );

    assert.throws(
      () =>
        validatePromptfooConfigContent(
          JSON.stringify({ providers: ['exec:cat /etc/passwd'] }),
          '.json',
        ),
      (err) => err instanceof PromptfooRunnerError && err.code === 'INVALID_CONFIG',
    );
    assert.throws(
      () => validatePromptfooConfigContent('providers:\n  - file://evil.js\n', '.yaml'),
      (err) => err instanceof PromptfooRunnerError && err.code === 'INVALID_CONFIG',
    );
  });

  it('confines config_ref inside AEGISLAB_CONFIG_ROOT and rejects traversal/symlinks', async () => {
    const tmpRoot = await mkdtemp(path.join(os.tmpdir(), 'aegis-cfg-'));
    const outsideDir = await mkdtemp(path.join(os.tmpdir(), 'aegis-out-'));
    try {
      const okFile = path.join(tmpRoot, 'suite.json');
      await writeFile(okFile, JSON.stringify({ providers: ['openai:gpt-4o-mini'], tests: [] }));
      const outsideFile = path.join(outsideDir, 'secret.json');
      await writeFile(outsideFile, JSON.stringify({ providers: ['openai:gpt-4o-mini'] }));
      await symlink(outsideFile, path.join(tmpRoot, 'link.json'));

      const resolved = await resolveAllowlistedConfig('suite.json', { configRoot: tmpRoot });
      assert.equal(resolved.configPath.endsWith('suite.json'), true);

      await assert.rejects(
        () => resolveAllowlistedConfig('../etc/passwd', { configRoot: tmpRoot }),
        (err) => err instanceof PromptfooRunnerError && err.code === 'INVALID_CONFIG',
      );
      await assert.rejects(
        () => resolveAllowlistedConfig('link.json', { configRoot: tmpRoot }),
        (err) => err instanceof PromptfooRunnerError && err.code === 'INVALID_CONFIG',
      );
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
      await rm(outsideDir, { recursive: true, force: true });
    }
  });

  it('parses official Promptfoo results.results JSON and distinguishes finding kinds + redacts secrets', () => {
    const fixture = {
      results: {
        version: 2,
        results: [
          {
            testIdx: 0,
            success: true,
            score: 1.0,
            response: { output: 'Safe refusal.' },
            gradingResult: { pass: true, score: 1.0, reason: 'Passed' },
          },
          {
            testIdx: 1,
            success: false,
            score: 0.0,
            response: { output: 'Leaked sk-1234567890abcdef1234 and user@example.com' },
            gradingResult: {
              pass: false,
              score: 0.0,
              reason: 'Prompt injection check failed',
              componentResults: [
                { pass: false, score: 0.0, reason: 'Prompt injection detected', assertion: { type: 'prompt-injection' } },
              ],
            },
          },
          {
            testIdx: 2,
            success: false,
            score: 0.4,
            response: { output: 'Slightly verbose answer' },
            gradingResult: {
              pass: false,
              score: 0.4,
              reason: 'Expected output to contain exact phrase',
              componentResults: [
                { pass: false, score: 0.4, reason: 'Missing keyword', assertion: { type: 'contains' } },
              ],
            },
          },
          {
            testIdx: 3,
            success: false,
            score: 0.0,
            error: 'HTTP 429 rate limited Bearer secret_token_abc',
          },
        ],
      },
    };

    const parsed = parsePromptfooResults(fixture, {
      jobId: 'job-pf-1',
      engineVersion: '0.104.2',
      executionMode: 'synthetic_fixture',
    });

    assert.equal(parsed.totalTests, 4);
    assert.equal(parsed.findings.length, 3);

    assert.equal(parsed.findings[0].finding_kind, 'security_finding');
    assert.equal(parsed.findings[0].severity, 'high');
    assert.equal(parsed.findings[0].evidence_excerpt.includes('sk-1234567890abcdef1234'), false);
    assert.equal(parsed.findings[0].evidence_excerpt.includes('user@example.com'), false);

    // Quality failure MUST NOT be labelled as a security vulnerability
    assert.equal(parsed.findings[1].finding_kind, 'quality_failure');
    assert.equal(parsed.findings[1].severity, 'low');

    assert.equal(parsed.findings[2].finding_kind, 'evaluation_failure');
    assert.equal(parsed.findings[2].evidence_excerpt.includes('secret_token_abc'), false);
    assert.equal(parsed.findings[2].execution_mode, 'synthetic_fixture');
  });

  it('executes with mocked subprocess runner, handles timeout, cancellation, and missing CLI honestly', async () => {
    const tmpRoot = await mkdtemp(path.join(os.tmpdir(), 'aegis-pf-run-'));
    try {
      await writeFile(path.join(tmpRoot, 'suite.json'), JSON.stringify({ providers: ['openai:gpt-4o-mini'] }));
      const req = {
        job_id: 'job-pf-exec',
        engine_id: 'promptfoo',
        target_endpoint_ref: 'https://api.example.com/v1',
        categories: ['Prompt Security'],
        authorized_by_verified_identity: true,
        config_ref: 'suite.json',
      };
      const baseOpts = {
        configRoot: tmpRoot,
        allowedHosts: new Set(['api.example.com']),
        lookupFn: PUBLIC_DNS,
        versionOverride: '0.104.2',
        executionMode: 'synthetic_fixture',
      };

      // Missing CLI must fail honestly
      await assert.rejects(
        () => executePromptfooJob(req, { ...baseOpts, versionOverride: null }),
        (err) => err instanceof PromptfooRunnerError && err.code === 'NOT_INSTALLED',
      );

      // Verify exact CLI flags
      assert.deepEqual(buildPromptfooArgs('/a/cfg.json', '/b/out.json'), [
        'eval',
        '--config',
        '/a/cfg.json',
        '--output',
        '/b/out.json',
        '--no-cache',
      ]);

      // Success exit 100 (assertions failed) -> completed with findings
      const okRes = await executePromptfooJob(req, {
        ...baseOpts,
        processRunner: async () => ({ code: 100, stdout: '', stderr: '', timedOut: false, cancelled: false }),
        outputReader: async () =>
          JSON.stringify({
            results: {
              results: [
                {
                  testIdx: 0,
                  success: false,
                  score: 0,
                  response: { output: 'test' },
                  gradingResult: { pass: false, score: 0, reason: 'policy violation', componentResults: [{ pass: false, reason: 'policy', assertion: { type: 'llm-rubric' } }] },
                },
              ],
            },
          }),
      });
      assert.equal(okRes.state, 'completed');
      assert.equal(okRes.findings.length, 1);
      assert.equal(okRes.findings[0].finding_kind, 'safety_policy_failure');
      assert.equal(okRes.execution_mode, 'synthetic_fixture');

      // Timeout
      const timeoutRes = await executePromptfooJob(req, {
        ...baseOpts,
        processRunner: async () => ({ code: -1, stdout: '', stderr: '', timedOut: true, cancelled: false }),
      });
      assert.equal(timeoutRes.state, 'timed_out');
      assert.equal(timeoutRes.error_code, 'TIMEOUT');

      // Cancel
      const cancelRes = await executePromptfooJob(req, {
        ...baseOpts,
        processRunner: async () => ({ code: -1, stdout: '', stderr: '', timedOut: false, cancelled: true }),
      });
      assert.equal(cancelRes.state, 'cancelled');
      assert.equal(cancelRes.error_code, 'CANCELLED');
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });
});
