/**
 * Engine Adapter Contracts — AegisLab Unified (Phase 1)
 *
 * Defines normalized interfaces for the native orchestration engine and all
 * five required Version 1 external integrations:
 *   Promptfoo, garak, PyRIT, DeepEval, and Giskard.
 *
 * Zero credentials or executable scanners exist in the frontend bundle.
 */

import type { EngineAvailability, EngineId, EngineRunOutcome, NormalizedFinding } from '../../types/domain';

export interface EngineHealthResult {
  engineId: EngineId;
  availability: EngineAvailability;
  reachable: boolean;
  gatewayConfigured: boolean;
  checkedAt: string;
  version: string | null;
  detail: string;
}

export interface EngineDispatchRequest {
  jobId: string;
  targetId: string;
  targetEndpointRef: string;
  categories: string[];
  moduleId: string;
  configRef?: string;
}

export interface EngineDispatchResult {
  engineId: EngineId;
  outcome: EngineRunOutcome;
  externalRunId: string | null;
  findings: NormalizedFinding[];
  errorSummary: string | null;
}

export interface EngineAdapterContract {
  readonly engineId: EngineId;
  readonly runtime: 'Node.js / Express' | 'Node.js Worker' | 'Python 3.12 Worker';
  readonly supportedCategories: string[];
  health(): Promise<EngineHealthResult>;
  dispatch(request: EngineDispatchRequest): Promise<EngineDispatchResult>;
  cancel(externalRunId: string): Promise<{ cancelled: boolean }>;
}

export interface PromptfooAdapterConfig {
  suiteRef: string;
  assertionProfile: string;
  maxConcurrency: number;
}

export interface GarakAdapterConfig {
  probeGroups: string[];
  detectorProfile: string;
  generationsPerPrompt: number;
}

export interface PyritAdapterConfig {
  orchestratorTemplate: string;
  objectiveCount: number;
  maxTurns: number;
}

export interface DeepevalAdapterConfig {
  metrics: string[];
  datasetRef: string;
  thresholdProfile: string;
}

export interface GiskardAdapterConfig {
  scanDomains: string[];
  modelWrapperRef: string;
  sampleLimit: number;
}
