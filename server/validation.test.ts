import test from 'node:test';
import assert from 'node:assert/strict';
import { loadServerConfig } from './config';
import { openSqliteDatabase } from './db/client';
import { runMigrations } from './db/migrate';
import { seedDatabase } from './db/seed';
import { PythonGatewayClient } from './services/gatewayClient';
import { createAssessmentJob, JobExecutionError } from './services/jobManager';
import {
  CreateJobSchema,
  safeOutboundFetch,
  validateSafeExternalUrl,
  validateSafeExternalUrlWithDns,
} from './validation';

test('validateSafeExternalUrl blocks loopback, private ranges, and metadata endpoints', () => {
  assert.equal(validateSafeExternalUrl('https://gateway.example.com'), true);
  assert.equal(validateSafeExternalUrl('http://127.0.0.1:8080'), false);
  assert.equal(validateSafeExternalUrl('http://localhost:8080'), false);
  assert.equal(validateSafeExternalUrl('http://169.254.169.254/latest/meta-data'), false);
  assert.equal(validateSafeExternalUrl('http://10.0.0.5:8080'), false);
  assert.equal(validateSafeExternalUrl('ftp://gateway.example.com'), false);
  assert.equal(validateSafeExternalUrl('http://[::1]:8080'), false);
  assert.equal(validateSafeExternalUrl('http://[::ffff:127.0.0.1]:8080'), false);
  assert.equal(validateSafeExternalUrl('http://0x7f000001'), false);
  assert.equal(validateSafeExternalUrl('http://2130706433'), false);
  assert.equal(validateSafeExternalUrl('https://user:pass@gateway.example.com'), false);
});

test('validateSafeExternalUrlWithDns rejects hostnames resolving to private or metadata IPs', async () => {
  const privateResult = await validateSafeExternalUrlWithDns('https://rebind.example.com', {
    lookupFn: async () => [{ address: '169.254.169.254', family: 4 }],
  });
  assert.equal(privateResult.safe, false);

  const ipv6LocalResult = await validateSafeExternalUrlWithDns('https://v6local.example.com', {
    lookupFn: async () => [{ address: 'fd00::1', family: 6 }],
  });
  assert.equal(ipv6LocalResult.safe, false);

  const publicResult = await validateSafeExternalUrlWithDns('https://api.example.com', {
    lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  assert.equal(publicResult.safe, true);
  assert.deepEqual(publicResult.resolvedAddresses, ['93.184.216.34']);
});

test('safeOutboundFetch blocks redirect-based SSRF and strips Authorization on cross-origin redirect', async () => {
  const seenHeaders: Array<string | null> = [];
  await assert.rejects(
    () =>
      safeOutboundFetch(
        'https://start.example.com/hook',
        { headers: { Authorization: 'Bearer secret-token' } },
        {
          lookupFn: async (host) =>
            host === 'internal.example.com'
              ? [{ address: '127.0.0.1', family: 4 }]
              : [{ address: '93.184.216.34', family: 4 }],
          fetchFn: async (_url, init) => {
            seenHeaders.push(new Headers(init?.headers).get('authorization'));
            return new Response(null, {
              status: 302,
              headers: { Location: 'https://internal.example.com/secret' },
            });
          },
        },
      ),
    /SSRF_BLOCKED/,
  );
  assert.equal(seenHeaders.length, 1);

  const okRes = await safeOutboundFetch(
    'https://start.example.com/a',
    { headers: { Authorization: 'Bearer secret-token' } },
    {
      lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async (url, init) => {
        seenHeaders.push(new Headers(init?.headers).get('authorization'));
        if (String(url).includes('/a')) {
          return new Response(null, {
            status: 302,
            headers: { Location: 'https://other.example.com/b' },
          });
        }
        return new Response('ok', { status: 200 });
      },
    },
  );
  assert.equal(okRes.status, 200);
  // Cross-origin hop must not receive Authorization header
  assert.equal(seenHeaders[seenHeaders.length - 1], null);
});

test('CreateJobSchema rejects empty engine arrays and invalid engine IDs', () => {
  assert.equal(
    CreateJobSchema.safeParse({
      targetId: 'tgt-local-demo',
      mode: 'unified',
      selectedEngines: [],
      categories: ['Prompt Security'],
      moduleId: 'overview',
    }).success,
    false,
  );
  assert.equal(
    CreateJobSchema.safeParse({
      targetId: 'tgt-local-demo',
      mode: 'individual',
      selectedEngines: ['unknown_tool'],
      categories: ['Prompt Security'],
      moduleId: 'overview',
    }).success,
    false,
  );
});

test('jobManager permits local_demo targets honestly and blocks external targets when auth is unconfigured', async () => {
  const conn = openSqliteDatabase(':memory:');
  try {
    runMigrations(conn.db);
    seedDatabase(conn.db);

    const config = {
      ...loadServerConfig(),
      pythonGatewayUrl: null,
      authConfigured: false,
      externalAssessmentsPermitted: false,
    };
    const gateway = new PythonGatewayClient(config);

    // Local demo succeeds cleanly with honest unavailable status for uninstalled external engines
    const localJob = await createAssessmentJob(conn.db, config, gateway, {
      targetId: 'tgt-local-demo',
      mode: 'unified',
      selectedEngines: ['native', 'garak', 'deepeval'],
      categories: ['Prompt Security'],
      moduleId: 'unified-intelligence-core',
    });
    assert.equal(localJob.state, 'completed');
    const byEngine = new Map(localJob.engineRuns?.map((run) => [run.engineId, run.outcome]));
    assert.equal(byEngine.get('native'), 'ran');
    assert.equal(byEngine.get('garak'), 'unavailable');
    assert.equal(byEngine.get('deepeval'), 'not_covered');

    // External target MUST be blocked even though a recorded authorization row exists
    await assert.rejects(
      () =>
        createAssessmentJob(conn.db, config, gateway, {
          targetId: 'tgt-ext-sample',
          mode: 'individual',
          selectedEngines: ['promptfoo'],
          categories: ['Prompt Security'],
          moduleId: 'engines/promptfoo',
        }),
      (error: unknown) =>
        error instanceof JobExecutionError &&
        error.status === 403 &&
        error.code === 'EXTERNAL_EXECUTION_BLOCKED',
    );
  } finally {
    conn.close();
  }
});
