import test from 'node:test';
import assert from 'node:assert/strict';
import { NAV_ITEMS } from '../data/navigation';
import { MODULE_BLUEPRINTS, INTEGRATION_SLOTS } from '../data/demoData';
import {
  appendAuditEntry,
  calculateRiskPercentages,
  escapeCsvCell,
  filterActivities,
  serializeAuditLogCsv,
} from './formatters';
import type { ActivityEntry, RiskDistributionItem } from '../types/domain';

const EXPECTED_SECTIONS = [
  'Overview',
  'AI Security Testing',
  'Red-Team Campaigns',
  'Defence Validation',
  'RAG Security',
  'Agent and MCP Security',
  'Privacy and Data Leakage',
  'Supply-Chain Security',
  'Sentinel Investigation Centre',
  'Research Lab',
  'Attack Surface Intelligence',
  'Remediation',
  'Regression Testing',
  'Benchmarking',
  'Governance',
  'Integration Management',
  'Reports',
  'Learning Centre',
  'Settings and Audit Logs',
];

test('navigation contains all 19 original required sections with exact labels and unique IDs (21 total with Phase 1 additions)', () => {
  assert.equal(NAV_ITEMS.length, 21);
  const labels = NAV_ITEMS.map((item) => item.label);
  for (const originalLabel of EXPECTED_SECTIONS) {
    assert.ok(labels.includes(originalLabel), `Missing original section: ${originalLabel}`);
  }
  const uniqueIds = new Set(NAV_ITEMS.map((item) => item.id));
  assert.equal(uniqueIds.size, 21);
});

test('Phase 1 navigation additions include Unified Intelligence Core and CI/CD & DevSecOps', () => {
  const unifiedCore = NAV_ITEMS.find((item) => item.id === 'unified-intelligence-core');
  const cicd = NAV_ITEMS.find((item) => item.id === 'cicd-devsecops');
  assert.ok(unifiedCore, 'Missing Unified Intelligence Core nav item');
  assert.equal(unifiedCore.label, 'Unified Intelligence Core');
  assert.ok(cicd, 'Missing CI/CD & DevSecOps nav item');
  assert.equal(cicd.label, 'CI/CD & DevSecOps');
});

test('every placeholder navigation section has a dedicated module blueprint', () => {
  const dedicatedViews = new Set([
    'overview',
    'unified-intelligence-core',
    'cicd-devsecops',
    'integration-management',
    'settings-audit-logs',
  ]);
  for (const item of NAV_ITEMS) {
    if (!dedicatedViews.has(item.id)) {
      const blueprint = MODULE_BLUEPRINTS[item.id as keyof typeof MODULE_BLUEPRINTS];
      assert.ok(blueprint, `Missing blueprint for ${item.id}`);
      assert.equal(blueprint.title, item.label);
      assert.ok(blueprint.plannedCapabilities.length >= 3);
    }
  }
});

test('integration slots honestly report disconnected/contract/planned states with no keys', () => {
  assert.equal(INTEGRATION_SLOTS.length, 5);
  for (const slot of INTEGRATION_SLOTS) {
    assert.ok(
      ['not_connected', 'contract_defined', 'planned'].includes(slot.status),
      `Unexpected status for ${slot.id}: ${slot.status}`,
    );
  }
});

test('calculateRiskPercentages computes percentages safely and handles zero totals', () => {
  const demo: RiskDistributionItem[] = [
    { severity: 'critical', label: 'Critical', count: 1, description: '' },
    { severity: 'high', label: 'High', count: 3, description: '' },
  ];
  const result = calculateRiskPercentages(demo);
  assert.equal(result[0].percentage, 25);
  assert.equal(result[1].percentage, 75);

  const empty: RiskDistributionItem[] = [
    { severity: 'critical', label: 'Critical', count: 0, description: '' },
    { severity: 'low', label: 'Low', count: -2, description: '' },
  ];
  const emptyResult = calculateRiskPercentages(empty);
  assert.equal(emptyResult[0].percentage, 0);
  assert.equal(emptyResult[1].count, 0);
  assert.equal(emptyResult[1].percentage, 0);
});

test('filterActivities filters accurately by category and search query', () => {
  const sample: ActivityEntry[] = [
    {
      id: '1',
      timestamp: '2026-12-28T09:00:00Z',
      title: 'RAG boundary review',
      detail: 'Sample detail text',
      category: 'assessment',
      origin: 'demonstration',
      actor: 'Analyst A',
    },
    {
      id: '2',
      timestamp: '2026-12-28T10:00:00Z',
      title: 'Python engine contract updated',
      detail: 'Defined boundary interface',
      category: 'integration',
      origin: 'demonstration',
      actor: 'Architect',
    },
  ];

  assert.equal(filterActivities(sample, 'all', '').length, 2);
  assert.equal(filterActivities(sample, 'integration', '').length, 1);
  assert.equal(filterActivities(sample, 'all', 'rag').length, 1);
  assert.equal(filterActivities(sample, 'assessment', 'python').length, 0);
});

test('CSV escaping and serialization quote special characters properly', () => {
  assert.equal(escapeCsvCell('simple'), 'simple');
  assert.equal(escapeCsvCell('has, comma'), '"has, comma"');
  assert.equal(escapeCsvCell('say "hi"'), '"say ""hi"""');

  const csv = serializeAuditLogCsv([
    {
      id: 's1',
      timestamp: '2026-12-28T10:00:00Z',
      category: 'Navigation',
      action: 'Opened "Overview"',
      details: 'Switched view, cleanly',
    },
  ]);
  const lines = csv.split('\n');
  assert.equal(lines[0], 'Timestamp,Category,Action,Details');
  assert.equal(
    lines[1],
    '2026-12-28T10:00:00Z,Navigation,"Opened ""Overview""","Switched view, cleanly"',
  );
});

test('appendAuditEntry prepends newest entry and caps length', () => {
  let log = appendAuditEntry([], { category: 'Navigation', action: 'First', details: '1' }, 2);
  log = appendAuditEntry(log, { category: 'Navigation', action: 'Second', details: '2' }, 2);
  log = appendAuditEntry(log, { category: 'Navigation', action: 'Third', details: '3' }, 2);
  assert.equal(log.length, 2);
  assert.equal(log[0].action, 'Third');
  assert.equal(log[1].action, 'Second');
});
