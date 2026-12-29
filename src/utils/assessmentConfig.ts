import type { EngineDescriptor, EngineId, OperatingMode, TargetRecord } from '../types/domain';

export type EngineCoveragePreviewStatus =
  | 'covered_local'
  | 'covered_external_unavailable'
  | 'covered_external_unverified'
  | 'not_covered';

export interface SuiteEnginePreview {
  engineId: EngineId;
  name: string;
  status: EngineCoveragePreviewStatus;
  coveredCategories: string[];
  note: string;
}

/**
 * Returns default engine selection for the active operating mode.
 * Unified mode pre-selects all registered engines; Individual mode focuses on one engine.
 */
export function getDefaultEnginesForMode(
  mode: OperatingMode,
  allEngineIds: EngineId[],
  preferredIndividualEngine?: EngineId,
): EngineId[] {
  if (mode === 'unified') {
    return [...allEngineIds];
  }
  if (preferredIndividualEngine && allEngineIds.includes(preferredIndividualEngine)) {
    return [preferredIndividualEngine];
  }
  return allEngineIds.length > 0 ? [allEngineIds[0]] : [];
}

/**
 * Trims, filters empty strings, and deduplicates category names while preserving order.
 */
export function normalizeSelectedCategories(categories: string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const raw of categories) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(trimmed);
  }
  return result;
}

/**
 * Previews honest coverage expectations for a selected engine + category set
 * based strictly on authoritative engine descriptors and availability.
 * Never claims live execution readiness for disconnected external engines.
 */
export function previewSuiteCoverage(
  selectedEngines: EngineId[],
  selectedCategories: string[],
  descriptors: EngineDescriptor[],
): SuiteEnginePreview[] {
  const descriptorMap = new Map(descriptors.map((d) => [d.id, d]));
  const categories = normalizeSelectedCategories(selectedCategories);

  return Array.from(new Set(selectedEngines))
    .map((engineId) => descriptorMap.get(engineId))
    .filter((desc): desc is EngineDescriptor => Boolean(desc))
    .map((engine) => {
      const coveredCategories = categories.filter((cat) =>
        engine.categories.some((declared) => declared.toLowerCase() === cat.toLowerCase()),
      );

      if (coveredCategories.length === 0) {
        return {
          engineId: engine.id,
          name: engine.name,
          status: 'not_covered' as const,
          coveredCategories: [],
          note: 'Does not declare coverage for selected categories.',
        };
      }

      if (engine.id === 'native') {
        return {
          engineId: engine.id,
          name: engine.name,
          status: 'covered_local' as const,
          coveredCategories,
          note: 'Local orchestration check available (no fabricated findings).',
        };
      }

      if (engine.availability === 'not_connected') {
        return {
          engineId: engine.id,
          name: engine.name,
          status: 'covered_external_unverified' as const,
          coveredCategories,
          note: 'Gateway reachable, but external dispatch requires verified auth and worker deployment.',
        };
      }

      return {
        engineId: engine.id,
        name: engine.name,
        status: 'covered_external_unavailable' as const,
        coveredCategories,
        note: 'External worker not installed or connected; run will record unavailable.',
      };
    });
}

export function summarizeTargetReadiness(target: TargetRecord | null | undefined): {
  label: string;
  permitted: boolean;
  detail: string;
} {
  if (!target) {
    return {
      label: 'No target selected',
      permitted: false,
      detail: 'Select or register a target to run a local orchestration check.',
    };
  }
  if (target.executionPermitted) {
    return {
      label: 'Local Demo Permitted',
      permitted: true,
      detail: 'Permitted sandbox target. Runs local orchestration validation without external network calls.',
    };
  }
  return {
    label: 'Blocked · Auth Required',
    permitted: false,
    detail:
      target.executionBlockedReason ??
      'External execution remains disabled until real user authentication and permission checks are configured.',
  };
}
