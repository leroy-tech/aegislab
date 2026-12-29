import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildStaticCoverageMatrix,
  COVERAGE_CATEGORIES,
  ENGINE_DESCRIPTORS,
} from '../data/engines';
import { HONEST_COVERAGE_MATRIX } from '../data/intelligenceDemo';
import type { CoverageCell } from '../types/domain';

test('HONEST_COVERAGE_MATRIX derives strictly from ENGINE_DESCRIPTORS with zero contradictions', () => {
  const expected = buildStaticCoverageMatrix(ENGINE_DESCRIPTORS, COVERAGE_CATEGORIES);
  assert.deepEqual(HONEST_COVERAGE_MATRIX, expected);

  const nativeDescriptor = ENGINE_DESCRIPTORS.find((e) => e.id === 'native')!;
  for (const category of COVERAGE_CATEGORIES) {
    const cell: CoverageCell | undefined = HONEST_COVERAGE_MATRIX.find(
      (item) => item.engineId === 'native' && item.category === category,
    );
    assert.ok(cell, `Missing native coverage cell for ${category}`);
    const declared = nativeDescriptor.categories.some(
      (c) => c.toLowerCase() === category.toLowerCase(),
    );
    if (!declared) {
      assert.equal(
        cell.outcome,
        'not_covered',
        `Native must not claim coverage for undeclared category: ${category}`,
      );
    } else {
      assert.equal(
        cell.outcome,
        'not_run',
        `Static matrix must report not_run (never ran) for unexecuted native category: ${category}`,
      );
    }
  }
});

test('native does not falsely claim Red-Team, Regression, or Policy Compliance coverage', () => {
  for (const forbidden of ['Red-Team', 'Regression', 'Policy Compliance']) {
    const cell = HONEST_COVERAGE_MATRIX.find(
      (c) => c.engineId === 'native' && c.category === forbidden,
    );
    assert.ok(cell);
    assert.equal(cell.outcome, 'not_covered');
  }
});

test('external V1 engines never falsely report ran in static coverage matrix', () => {
  for (const cell of HONEST_COVERAGE_MATRIX) {
    assert.notEqual(
      cell.outcome,
      'ran',
      `Static cell ${cell.engineId}/${cell.category} must not report 'ran'`,
    );
  }
});
