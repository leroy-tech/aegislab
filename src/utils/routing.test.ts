import test from 'node:test';
import assert from 'node:assert/strict';
import { buildRoutePath, parseRoute } from './routing';

test('parseRoute resolves overview, new Phase 1 sections, and aliases', () => {
  assert.deepEqual(parseRoute('/'), { sectionId: 'overview', engineId: null, findingId: null });
  assert.deepEqual(parseRoute('/unified-intelligence-core'), {
    sectionId: 'unified-intelligence-core',
    engineId: null,
    findingId: null,
  });
  assert.deepEqual(parseRoute('/cicd-devsecops'), {
    sectionId: 'cicd-devsecops',
    engineId: null,
    findingId: null,
  });
  assert.equal(parseRoute('/sentinel').sectionId, 'sentinel-investigation');
  assert.equal(parseRoute('/unknown-route-xyz').sectionId, 'overview');
});

test('parseRoute and buildRoutePath support deep links to all 5 V1 engine workspaces and findings', () => {
  for (const engine of ['promptfoo', 'garak', 'pyrit', 'deepeval', 'giskard'] as const) {
    const path = buildRoutePath({ engineId: engine });
    assert.equal(path, `/engines/${engine}`);
    assert.deepEqual(parseRoute(path), {
      sectionId: 'integration-management',
      engineId: engine,
      findingId: null,
    });
  }

  const findingPath = buildRoutePath({ findingId: 'FND-DEMO-01' });
  assert.equal(findingPath, '/findings/FND-DEMO-01');
  assert.deepEqual(parseRoute(findingPath), {
    sectionId: 'unified-intelligence-core',
    engineId: null,
    findingId: 'FND-DEMO-01',
  });
});
