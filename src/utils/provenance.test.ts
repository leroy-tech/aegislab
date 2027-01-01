import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  formatExecutionModeLabel,
  formatFindingProvenanceLabel,
  formatFindingProvenanceSubtitle,
  isLiveVerifiedFinding,
  isSyntheticFinding,
} from './provenance';
import { buildSarifExport } from './operationsLifecycle';
import type { NormalizedFinding } from '../types/domain';

describe('Provenance labeling and SARIF truthfulness helpers', () => {
  it('distinguishes demonstration, synthetic_fixture, engine_live, and unrecorded legacy findings', () => {
    const demo = { provenance: 'demonstration' as const, executionMode: null };
    const synth = { provenance: 'engine_verified' as const, executionMode: 'synthetic_fixture' as const };
    const live = { provenance: 'engine_verified' as const, executionMode: 'engine_live' as const };
    const legacy = { provenance: 'engine_verified' as const, executionMode: null };

    assert.equal(isSyntheticFinding(demo), false);
    assert.equal(isSyntheticFinding(synth), true);
    assert.equal(isSyntheticFinding(live), false);
    assert.equal(isSyntheticFinding(legacy), false);

    assert.equal(isLiveVerifiedFinding(demo), false);
    assert.equal(isLiveVerifiedFinding(synth), false);
    assert.equal(isLiveVerifiedFinding(live), true);
    assert.equal(isLiveVerifiedFinding(legacy), false);

    assert.equal(formatFindingProvenanceLabel(demo), 'Demo sample');
    assert.equal(formatFindingProvenanceLabel(synth), 'Synthetic fixture');
    assert.equal(formatFindingProvenanceLabel(live), 'Engine verified (live)');
    assert.equal(formatFindingProvenanceLabel(legacy), 'Persisted (mode unrecorded)');

    assert.equal(formatFindingProvenanceSubtitle(demo), 'Demonstration Sample');
    assert.equal(formatFindingProvenanceSubtitle(synth), 'Offline Synthetic Fixture (SQLite)');
    assert.equal(formatFindingProvenanceSubtitle(live), 'Live Engine Verified (SQLite)');
    assert.equal(formatFindingProvenanceSubtitle(legacy), 'Persisted SQLite Record (Mode Unrecorded)');
  });

  it('formats execution mode honestly without defaulting null to synthetic_fixture', () => {
    assert.equal(formatExecutionModeLabel('synthetic_fixture'), 'Synthetic fixture (offline)');
    assert.equal(formatExecutionModeLabel('engine_live'), 'Live engine execution');
    assert.equal(formatExecutionModeLabel(null), 'Not recorded / orchestration only');
    assert.equal(formatExecutionModeLabel(undefined), 'Not recorded / orchestration only');
  });

  it('excludes synthetic_fixture findings from SARIF hasVerifiedLiveFindings while tagging provenanceLabel', () => {
    const synthFinding: NormalizedFinding = {
      id: 'fnd-synth-1',
      jobId: 'job-synth-1',
      engineId: 'native',
      targetId: 'tgt-local-demo',
      domain: 'Prompt Security',
      category: 'prompt_injection',
      title: 'Synthetic prompt injection finding',
      description: 'Offline synthetic fixture test failure.',
      severity: 'high',
      status: 'open',
      fingerprint: 'fp-synth-1',
      provenance: 'engine_verified',
      executionMode: 'synthetic_fixture',
      remediationSummary: 'Add prompt boundary isolation.',
      correlatedFindingIds: [],
      createdAt: '2026-06-01T00:00:00.000Z',
      updatedAt: '2026-06-01T00:00:00.000Z',
    };

    const sarifSynth = buildSarifExport([synthFinding]);
    const propsSynth = sarifSynth.runs[0].properties as Record<string, unknown>;
    assert.equal(propsSynth.hasVerifiedLiveFindings, false);
    assert.equal(propsSynth.hasSyntheticFindings, true);
    const resultProps = sarifSynth.runs[0].results[0].properties as Record<string, unknown>;
    assert.equal(resultProps.provenanceLabel, 'Synthetic fixture');
    assert.equal(resultProps.executionMode, 'synthetic_fixture');

    const liveFinding: NormalizedFinding = {
      ...synthFinding,
      id: 'fnd-live-1',
      executionMode: 'engine_live',
    };
    const sarifLive = buildSarifExport([liveFinding]);
    const propsLive = sarifLive.runs[0].properties as Record<string, unknown>;
    assert.equal(propsLive.hasVerifiedLiveFindings, true);
    assert.equal(propsLive.hasSyntheticFindings, false);
  });
});
