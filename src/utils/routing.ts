import type { EngineId } from '../types/domain';
import type { NavSectionId } from '../types/navigation';

export interface ParsedRoute {
  sectionId: NavSectionId;
  engineId: Exclude<EngineId, 'native'> | null;
  findingId: string | null;
}

const VALID_ENGINE_IDS = new Set<Exclude<EngineId, 'native'>>([
  'promptfoo',
  'garak',
  'pyrit',
  'deepeval',
  'giskard',
]);

const VALID_SECTIONS = new Set<NavSectionId>([
  'overview',
  'unified-intelligence-core',
  'ai-security-testing',
  'red-team-campaigns',
  'defence-validation',
  'rag-security',
  'agent-mcp-security',
  'privacy-data-leakage',
  'supply-chain-security',
  'sentinel-investigation',
  'research-lab',
  'attack-surface-intel',
  'remediation',
  'regression-testing',
  'benchmarking',
  'cicd-devsecops',
  'governance',
  'integration-management',
  'reports',
  'learning-centre',
  'settings-audit-logs',
]);

export function parseRoute(pathname: string): ParsedRoute {
  const cleaned = pathname.replace(/\/+$/, '') || '/';
  if (cleaned === '/' || cleaned === '/overview') {
    return { sectionId: 'overview', engineId: null, findingId: null };
  }

  const segments = cleaned.split('/').filter(Boolean);

  if (segments[0] === 'engines' && segments[1]) {
    const candidate = segments[1].toLowerCase() as Exclude<EngineId, 'native'>;
    if (VALID_ENGINE_IDS.has(candidate)) {
      return {
        sectionId: 'integration-management',
        engineId: candidate,
        findingId: null,
      };
    }
  }

  if (segments[0] === 'findings' && segments[1]) {
    return {
      sectionId: 'unified-intelligence-core',
      engineId: null,
      findingId: decodeURIComponent(segments[1]),
    };
  }

  const aliasMap: Record<string, NavSectionId> = {
    sentinel: 'sentinel-investigation',
    cicd: 'cicd-devsecops',
    intelligence: 'unified-intelligence-core',
    settings: 'settings-audit-logs',
  };

  const direct = (aliasMap[segments[0]] ?? segments[0]) as NavSectionId;
  if (VALID_SECTIONS.has(direct)) {
    return { sectionId: direct, engineId: null, findingId: null };
  }

  return { sectionId: 'overview', engineId: null, findingId: null };
}

export function buildRoutePath(route: Partial<ParsedRoute>): string {
  if (route.engineId) {
    return `/engines/${encodeURIComponent(route.engineId)}`;
  }
  if (route.findingId) {
    return `/findings/${encodeURIComponent(route.findingId)}`;
  }
  const section = route.sectionId ?? 'overview';
  if (section === 'overview') {
    return '/';
  }
  return `/${section}`;
}
