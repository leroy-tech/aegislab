/**
 * Unified Security Intelligence Core & CI/CD Contracts
 *
 * Cross-engine normalization, correlation, and CI/CD policy gate interfaces.
 */

import type {
  CicdPolicyRecord,
  CoverageCell,
  EngineId,
  NormalizedFinding,
  RiskSeverity,
} from '../../types/domain';

export interface CorrelationGroup {
  id: string;
  fingerprint: string;
  canonicalTitle: string;
  domain: string;
  highestSeverity: RiskSeverity;
  enginesReporting: EngineId[];
  findingIds: string[];
  deduplicatedCount: number;
}

export interface IntelligenceSummary {
  totalFindings: number;
  uniqueCorrelatedGroups: number;
  enginesConfigured: number;
  enginesReachable: number;
  coverageMatrix: CoverageCell[];
  correlationGroups: CorrelationGroup[];
  generatedAt: string;
  provenanceNote: string;
}

export interface UnifiedIntelligenceCoreContract {
  normalizeEngineOutput(payload: {
    engineId: EngineId;
    rawRef: string;
  }): Promise<NormalizedFinding[]>;
  correlateFindings(findings: NormalizedFinding[]): CorrelationGroup[];
  getCoverageMatrix(jobId?: string): Promise<CoverageCell[]>;
}

export interface CicdIntegrationContract {
  listPolicies(): Promise<CicdPolicyRecord[]>;
  evaluateReleaseGate(params: {
    policyId: string;
    jobId: string;
  }): Promise<{
    decision: 'pass' | 'block' | 'inconclusive';
    reason: string;
    missingEngines: EngineId[];
  }>;
  exportSarifPayload(jobId: string): Promise<{ version: '2.1.0'; runs: unknown[] }>;
}
