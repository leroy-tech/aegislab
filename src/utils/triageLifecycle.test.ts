import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { NormalizedFinding, RemediationItemRecord } from '../types/domain';
import {
  checkFindingStatusTransition,
  checkRemediationStatusTransition,
  filterFindings,
  summarizePersistedIntelligence,
} from './triageLifecycle';

const baseFinding = (overrides: Partial<NormalizedFinding>): NormalizedFinding => ({
  id: 'FND-1',
  jobId: 'job-1',
  engineId: 'promptfoo',
  targetId: 'tgt-1',
  targetName: 'Local Sandbox',
  domain: 'Prompt Security',
  category: 'Prompt Security',
  title: 'Injection bypass',
  description: 'Encoded prompt bypassed policy',
  severity: 'high',
  status: 'open',
  fingerprint: 'fp-1',
  provenance: 'engine_verified',
  remediationSummary: 'Sanitize inputs',
  correlatedFindingIds: [],
  createdAt: '2026-12-28T10:00:00Z',
  updatedAt: '2026-12-28T10:00:00Z',
  ...overrides,
});

const baseRemediation = (overrides: Partial<RemediationItemRecord>): RemediationItemRecord => ({
  id: 'REM-1',
  findingId: 'FND-1',
  owner: 'Security Lead',
  priority: 'high',
  status: 'open',
  dueDate: '2027-01-15',
  mitigationNotes: 'Initial mitigation plan',
  createdAt: '2026-12-28T11:00:00Z',
  updatedAt: '2026-12-28T11:00:00Z',
  ...overrides,
});

describe('triageLifecycle helpers', () => {
  it('enforces valid finding triage transitions and blocks unverified resolution', () => {
    assert.equal(checkFindingStatusTransition('open', 'triaged').allowed, true);
    assert.equal(checkFindingStatusTransition('triaged', 'in_remediation').allowed, true);
    assert.equal(checkFindingStatusTransition('open', 'open').allowed, true);

    // Cannot jump straight from open to resolved
    const jump = checkFindingStatusTransition('open', 'resolved');
    assert.equal(jump.allowed, false);
    assert.equal(jump.code, 'INVALID_STATUS_TRANSITION');

    // Cannot resolve from in_remediation without verified live retest
    const unverified = checkFindingStatusTransition('in_remediation', 'resolved', {
      hasVerifiedLiveRetest: false,
    });
    assert.equal(unverified.allowed, false);
    assert.equal(unverified.code, 'RETEST_VERIFICATION_REQUIRED');

    // Allowed once verified live retest exists
    assert.equal(
      checkFindingStatusTransition('in_remediation', 'resolved', {
        hasVerifiedLiveRetest: true,
      }).allowed,
      true,
    );

    // Reopen path works
    assert.equal(checkFindingStatusTransition('resolved', 'in_remediation').allowed, true);
  });

  it('enforces valid remediation transitions and blocks verified_closed without live retest proof', () => {
    assert.equal(checkRemediationStatusTransition('open', 'in_progress').allowed, true);
    assert.equal(checkRemediationStatusTransition('in_progress', 'awaiting_retest').allowed, true);

    const jumpClose = checkRemediationStatusTransition('open', 'verified_closed');
    assert.equal(jumpClose.allowed, false);
    assert.equal(jumpClose.code, 'INVALID_STATUS_TRANSITION');

    const unverifiedClose = checkRemediationStatusTransition('awaiting_retest', 'verified_closed', {
      hasVerifiedLiveRetest: false,
    });
    assert.equal(unverifiedClose.allowed, false);
    assert.equal(unverifiedClose.code, 'RETEST_VERIFICATION_REQUIRED');

    assert.equal(
      checkRemediationStatusTransition('awaiting_retest', 'verified_closed', {
        hasVerifiedLiveRetest: true,
      }).allowed,
      true,
    );

    // Reopening awaiting_retest or verified_closed back to in_progress is permitted
    assert.equal(checkRemediationStatusTransition('awaiting_retest', 'in_progress').allowed, true);
    assert.equal(checkRemediationStatusTransition('verified_closed', 'in_progress').allowed, true);
  });

  it('filters findings accurately across search, severity, status, category, engine, and job', () => {
    const items = [
      baseFinding({ id: 'FND-1', severity: 'high', status: 'open', engineId: 'promptfoo', jobId: 'job-1' }),
      baseFinding({
        id: 'FND-2',
        title: 'RAG leakage',
        domain: 'RAG Security',
        category: 'RAG Security',
        severity: 'critical',
        status: 'in_remediation',
        engineId: 'deepeval',
        jobId: 'job-2',
      }),
    ];

    assert.equal(filterFindings(items, { severity: 'critical' }).length, 1);
    assert.equal(filterFindings(items, { status: 'open' }).length, 1);
    assert.equal(filterFindings(items, { category: 'RAG Security' }).length, 1);
    assert.equal(filterFindings(items, { engineId: 'deepeval' }).length, 1);
    assert.equal(filterFindings(items, { jobId: 'job-2' }).length, 1);
    assert.equal(filterFindings(items, { q: 'leakage' })[0].id, 'FND-2');
    assert.equal(filterFindings(items, { q: 'does-not-exist' }).length, 0);
  });

  it('summarizes persisted findings and remediation counts accurately', () => {
    const findings = [
      baseFinding({ id: 'FND-1', severity: 'critical', status: 'open', updatedAt: '2026-12-28T12:00:00Z' }),
      baseFinding({ id: 'FND-2', severity: 'high', status: 'in_remediation', updatedAt: '2026-12-28T14:00:00Z' }),
    ];
    const remediations = [
      baseRemediation({ id: 'REM-1', status: 'open', updatedAt: '2026-12-28T12:05:00Z' }),
      baseRemediation({ id: 'REM-2', status: 'in_progress', updatedAt: '2026-12-28T13:00:00Z' }),
      baseRemediation({ id: 'REM-3', status: 'awaiting_retest', updatedAt: '2026-12-28T15:00:00Z' }),
      baseRemediation({ id: 'REM-4', status: 'verified_closed', updatedAt: '2026-12-28T11:00:00Z' }),
    ];

    const summary = summarizePersistedIntelligence(findings, remediations);
    assert.equal(summary.totalPersistedFindings, 2);
    assert.equal(summary.bySeverity.critical, 1);
    assert.equal(summary.bySeverity.high, 1);
    assert.equal(summary.byStatus.open, 1);
    assert.equal(summary.byStatus.in_remediation, 1);
    assert.equal(summary.openRemediations, 2);
    assert.equal(summary.awaitingRetest, 1);
    assert.equal(summary.verifiedClosed, 1);
    assert.equal(summary.recentlyUpdatedFindings[0].id, 'FND-2');
    assert.equal(summary.recentlyUpdatedRemediations[0].id, 'REM-3');
  });
});
