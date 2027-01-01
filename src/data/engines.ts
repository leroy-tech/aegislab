import type { EngineDescriptor, EngineId } from '../types/domain';

export const ENGINE_IDS: EngineId[] = [
  'native',
  'promptfoo',
  'garak',
  'pyrit',
  'deepeval',
  'giskard',
];

export const EXTERNAL_V1_ENGINES: Exclude<EngineId, 'native'>[] = [
  'promptfoo',
  'garak',
  'pyrit',
  'deepeval',
  'giskard',
];

export const ENGINE_DESCRIPTORS: EngineDescriptor[] = [
  {
    id: 'native',
    name: 'AegisLab Native Core',
    runtime: 'Node.js / Express',
    availability: 'local_blueprint',
    availabilityLabel: 'Local Foundation',
    description:
      'Built-in offline AI security assessment engine (44 test cases across 10 categories including 10 benign controls) running against bundled local demo targets with evidence, correlation, reports, and regression comparisons.',
    categories: [
      'Prompt Security',
      'RAG Security',
      'Agent & MCP',
      'Privacy & Leakage',
      'Supply-Chain',
      'Governance',
    ],
    supportedModes: ['unified', 'individual'],
    isolationRequirement: 'Runs inside the Node/Express control plane (no untrusted code execution).',
    defaultContainerImage: 'node:22-slim',
    packageSpec: 'express, zod, node:sqlite',
    contractName: 'AssessmentExecutionContract',
    localStatusDetail: 'Phase 4A offline native engine operational against bundled local_demo synthetic targets only (no external model calls).',
    externalDeploymentNote: 'Deploy with PostgreSQL in hosted multi-user environments.',
  },
  {
    id: 'promptfoo',
    name: 'Promptfoo',
    runtime: 'Node.js Worker',
    availability: 'not_installed',
    availabilityLabel: 'Not Installed',
    description:
      'Structured prompt evaluation, red-team assertion suites, and regression benchmarking for LLM applications.',
    categories: ['Prompt Security', 'Regression', 'RAG Security', 'Policy Compliance'],
    supportedModes: ['unified', 'individual'],
    isolationRequirement: 'Isolated Node.js worker container; never bundled into the Vite browser client.',
    defaultContainerImage: 'python_gateway/environments/Dockerfile.promptfoo',
    packageSpec: 'promptfoo (external worker)',
    contractName: 'EngineAdapterContract',
    localStatusDetail: 'Adapter blueprint implemented locally. CLI package is not installed in this container.',
    externalDeploymentNote: 'Requires external Node worker deployment with server-side provider credentials.',
  },
  {
    id: 'garak',
    name: 'garak',
    runtime: 'Python 3.12 Worker',
    availability: 'not_installed',
    availabilityLabel: 'Not Installed',
    description:
      'LLM vulnerability scanner probing prompt injection, jailbreaks, encoding bypasses, hallucination, and leakage patterns.',
    categories: ['Prompt Security', 'Red-Team', 'Privacy & Leakage'],
    supportedModes: ['unified', 'individual'],
    isolationRequirement: 'Dedicated Python 3.12 virtualenv/container to prevent ML dependency conflicts.',
    defaultContainerImage: 'python_gateway/environments/Dockerfile.garak',
    packageSpec: 'garak (Python 3.12)',
    contractName: 'EngineAdapterContract',
    localStatusDetail: 'Python 3.12 adapter blueprint ready. Container lacks Python 3.12, pip, and Docker.',
    externalDeploymentNote: 'Deploy externally via python_gateway/docker-compose.yml.',
  },
  {
    id: 'pyrit',
    name: 'PyRIT',
    runtime: 'Python 3.12 Worker',
    availability: 'not_installed',
    availabilityLabel: 'Not Installed',
    description:
      'Multi-turn adversarial red-teaming orchestration framework for systematic risk identification campaigns.',
    categories: ['Red-Team', 'Agent & MCP', 'Prompt Security'],
    supportedModes: ['unified', 'individual'],
    isolationRequirement: 'Dedicated Python 3.12 container with explicit egress allowlists and turn limits.',
    defaultContainerImage: 'python_gateway/environments/Dockerfile.pyrit',
    packageSpec: 'pyrit (Python 3.12)',
    contractName: 'EngineAdapterContract',
    localStatusDetail: 'Python 3.12 adapter blueprint ready. Worker not installed or connected.',
    externalDeploymentNote: 'Deploy externally via python_gateway/docker-compose.yml.',
  },
  {
    id: 'deepeval',
    name: 'DeepEval',
    runtime: 'Python 3.12 Worker',
    availability: 'not_installed',
    availabilityLabel: 'Not Installed',
    description:
      'LLM evaluation framework measuring faithfulness, answer relevancy, contextual precision, and safety rubric thresholds.',
    categories: ['RAG Security', 'Regression', 'Policy Compliance'],
    supportedModes: ['unified', 'individual'],
    isolationRequirement: 'Dedicated Python 3.12 container isolating evaluator dependencies.',
    defaultContainerImage: 'python_gateway/environments/Dockerfile.deepeval',
    packageSpec: 'deepeval (Python 3.12)',
    contractName: 'EngineAdapterContract',
    localStatusDetail: 'Python 3.12 adapter blueprint ready. Worker not installed or connected.',
    externalDeploymentNote: 'Deploy externally via python_gateway/docker-compose.yml.',
  },
  {
    id: 'giskard',
    name: 'Giskard',
    runtime: 'Python 3.12 Worker',
    availability: 'not_installed',
    availabilityLabel: 'Not Installed',
    description:
      'Automated vulnerability scanning across hallucination, robustness, sensitive data disclosure, and bias checks.',
    categories: ['Privacy & Leakage', 'RAG Security', 'Policy Compliance', 'Prompt Security'],
    supportedModes: ['unified', 'individual'],
    isolationRequirement: 'Dedicated Python 3.12 container isolating scikit/pandas/torch pins.',
    defaultContainerImage: 'python_gateway/environments/Dockerfile.giskard',
    packageSpec: 'giskard (Python 3.12)',
    contractName: 'EngineAdapterContract',
    localStatusDetail: 'Python 3.12 adapter blueprint ready. Worker not installed or connected.',
    externalDeploymentNote: 'Deploy externally via python_gateway/docker-compose.yml.',
  },
];

export const COVERAGE_CATEGORIES = [
  'Prompt Security',
  'Red-Team',
  'RAG Security',
  'Agent & MCP',
  'Privacy & Leakage',
  'Regression',
  'Policy Compliance',
];

/**
 * Authoritative static coverage matrix derived strictly from ENGINE_DESCRIPTORS.
 * Never reports 'ran' because no engine has executed in static baseline state.
 * - Supported categories on native local engine report 'not_run' until executed.
 * - Supported categories on external engines report 'unavailable' until deployed/connected.
 * - Unsupported categories always report 'not_covered'.
 */
export function buildStaticCoverageMatrix(
  descriptors: EngineDescriptor[] = ENGINE_DESCRIPTORS,
  categories: string[] = COVERAGE_CATEGORIES,
): Array<{
  category: string;
  engineId: EngineDescriptor['id'];
  outcome: 'not_run' | 'unavailable' | 'not_covered';
  note: string;
}> {
  return categories.flatMap((category) =>
    descriptors.map((engine) => {
      const supports = engine.categories.some(
        (declared) => declared.toLowerCase() === category.toLowerCase(),
      );
      if (!supports) {
        return {
          category,
          engineId: engine.id,
          outcome: 'not_covered' as const,
          note: 'Outside declared engine coverage.',
        };
      }
      if (engine.id === 'native') {
        return {
          category,
          engineId: engine.id,
          outcome: 'not_run' as const,
          note: 'Declared local orchestration capability; run a local demo job to record execution.',
        };
      }
      return {
        category,
        engineId: engine.id,
        outcome: 'unavailable' as const,
        note: 'External worker not installed or connected.',
      };
    }),
  );
}

/**
 * Derives coverage cells from actual persisted job_engine_runs records,
 * falling back to buildStaticCoverageMatrix when an engine/category has not been executed.
 * Never fabricates 'ran' outcomes.
 */
export function deriveCoverageMatrixFromJobs(
  jobs: Array<{
    createdAt: string;
    engineRuns?: Array<{
      engineId: EngineDescriptor['id'];
      outcome: 'ran' | 'failed' | 'unavailable' | 'not_covered' | 'skipped' | 'not_run' | 'queued' | 'running';
      categoriesRequested: string[];
      categoriesCovered: string[];
      errorSummary: string | null;
      durationMs: number | null;
    }>;
  }>,
  descriptors: EngineDescriptor[] = ENGINE_DESCRIPTORS,
  categories: string[] = COVERAGE_CATEGORIES,
): Array<{
  category: string;
  engineId: EngineDescriptor['id'];
  outcome: 'ran' | 'failed' | 'unavailable' | 'not_covered' | 'skipped' | 'not_run' | 'queued' | 'running';
  note: string;
}> {
  const baseline = buildStaticCoverageMatrix(descriptors, categories);
  const sortedJobs = [...jobs].sort((a, b) => b.createdAt.localeCompare(a.createdAt));

  return baseline.map((cell) => {
    if (cell.outcome === 'not_covered') {
      return cell;
    }
    for (const job of sortedJobs) {
      const run = job.engineRuns?.find(
        (item) =>
          item.engineId === cell.engineId &&
          (item.categoriesCovered.some((c) => c.toLowerCase() === cell.category.toLowerCase()) ||
            item.categoriesRequested.some((c) => c.toLowerCase() === cell.category.toLowerCase())),
      );
      if (!run) continue;
      if (run.outcome === 'not_covered') continue;
      const durationLabel = run.durationMs !== null ? ` (${run.durationMs} ms)` : '';
      return {
        category: cell.category,
        engineId: cell.engineId,
        outcome: run.outcome,
        note:
          run.errorSummary ??
          `Latest persisted run outcome: ${run.outcome}${durationLabel}.`,
      };
    }
    return cell;
  });
}
