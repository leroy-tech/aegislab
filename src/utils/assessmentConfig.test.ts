import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { ENGINE_DESCRIPTORS, ENGINE_IDS } from '../data/engines';
import type { TargetRecord } from '../types/domain';
import {
  getDefaultEnginesForMode,
  normalizeSelectedCategories,
  previewSuiteCoverage,
  summarizeTargetReadiness,
} from './assessmentConfig';

describe('assessmentConfig helpers', () => {
  it('selects all registered engines in unified mode and a single focused engine in individual mode', () => {
    const unified = getDefaultEnginesForMode('unified', ENGINE_IDS);
    assert.deepEqual(unified, ENGINE_IDS);

    const individual = getDefaultEnginesForMode('individual', ENGINE_IDS, 'garak');
    assert.deepEqual(individual, ['garak']);

    const fallback = getDefaultEnginesForMode('individual', ENGINE_IDS);
    assert.deepEqual(fallback, ['native']);
  });

  it('normalizes and deduplicates categories case-insensitively while preserving order', () => {
    assert.deepEqual(
      normalizeSelectedCategories([' Prompt Security ', '', 'prompt security', 'RAG Security', 'RAG SECURITY']),
      ['Prompt Security', 'RAG Security'],
    );
  });

  it('previews honest coverage outcomes without claiming external live execution', () => {
    const preview = previewSuiteCoverage(
      ['native', 'promptfoo', 'pyrit'],
      ['RAG Security'],
      ENGINE_DESCRIPTORS,
    );

    const byId = new Map(preview.map((item) => [item.engineId, item]));
    assert.equal(byId.get('native')?.status, 'covered_local');
    assert.deepEqual(byId.get('native')?.coveredCategories, ['RAG Security']);
    assert.equal(byId.get('promptfoo')?.status, 'covered_external_unavailable');
    assert.equal(byId.get('pyrit')?.status, 'not_covered');
    assert.deepEqual(byId.get('pyrit')?.coveredCategories, []);
  });

  it('distinguishes unverified reachable gateway from unavailable external workers', () => {
    const descriptors = ENGINE_DESCRIPTORS.map((engine) =>
      engine.id === 'promptfoo'
        ? { ...engine, availability: 'not_connected' as const }
        : engine,
    );
    const [item] = previewSuiteCoverage(['promptfoo'], ['Prompt Security'], descriptors);
    assert.equal(item.status, 'covered_external_unverified');
  });

  it('summarizes target readiness honestly', () => {
    assert.equal(summarizeTargetReadiness(null).permitted, false);

    const localTarget: TargetRecord = {
      id: 'tgt-local',
      workspaceId: 'ws-default',
      name: 'Local Sandbox',
      targetKind: 'local_demo',
      endpointReference: 'local://demo',
      modelFamily: 'Echo',
      description: '',
      authorizationState: 'local_demo_permitted',
      authorizationNotes: '',
      executionPermitted: true,
      executionBlockedReason: null,
      createdAt: '2026-12-29T00:00:00Z',
      updatedAt: '2026-12-29T00:00:00Z',
    };
    assert.equal(summarizeTargetReadiness(localTarget).permitted, true);
    assert.equal(summarizeTargetReadiness(localTarget).label, 'Local Demo Permitted');

    const externalTarget: TargetRecord = {
      ...localTarget,
      id: 'tgt-ext',
      targetKind: 'authorised_external',
      endpointReference: 'https://api.example.com/v1',
      authorizationState: 'recorded_pending_identity',
      executionPermitted: false,
      executionBlockedReason: 'Blocked until verified auth is configured.',
    };
    assert.equal(summarizeTargetReadiness(externalTarget).permitted, false);
    assert.equal(summarizeTargetReadiness(externalTarget).label, 'Blocked · Auth Required');
    assert.match(summarizeTargetReadiness(externalTarget).detail, /verified auth/i);
  });
});
