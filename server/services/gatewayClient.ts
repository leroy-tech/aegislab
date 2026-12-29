import { z } from 'zod';
import type { ServerConfig } from '../config';
import { safeOutboundFetch, validateSafeExternalUrl, type DnsLookupFn } from '../validation';

export type GatewayErrorCode =
  | 'NOT_CONFIGURED'
  | 'SSRF_BLOCKED'
  | 'TIMEOUT'
  | 'AUTH_ERROR'
  | 'ENGINE_UNAVAILABLE'
  | 'MALFORMED_RESPONSE'
  | 'HTTP_ERROR'
  | 'CONNECTION_ERROR';

export class GatewayClientError extends Error {
  readonly code: GatewayErrorCode;
  readonly status?: number;

  constructor(code: GatewayErrorCode, message: string, status?: number) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

export const GatewayHealthSchema = z.object({
  status: z.string(),
  gateway_version: z.string().optional(),
  token_configured: z.boolean().optional(),
  engines_registered: z.array(z.string()).optional(),
});

export const GatewayFindingSchema = z.object({
  id: z.string(),
  engine_id: z.enum(['promptfoo', 'garak', 'pyrit', 'deepeval', 'giskard']),
  category: z.string(),
  title: z.string(),
  description: z.string(),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'informational']),
  fingerprint: z.string(),
  remediation_summary: z.string(),
  redacted_evidence_ref: z.string().nullable().optional(),
  finding_kind: z
    .enum(['security_finding', 'safety_policy_failure', 'quality_failure', 'evaluation_failure'])
    .optional(),
  original_category: z.string().nullable().optional(),
  original_severity: z.string().nullable().optional(),
  confidence_label: z.string().nullable().optional(),
  execution_mode: z.enum(['engine_live', 'synthetic_fixture']).nullable().optional(),
  engine_version: z.string().nullable().optional(),
  evidence_excerpt: z.string().nullable().optional(),
  raw_output_sha256: z.string().nullable().optional(),
});

export const GatewayJobSchema = z.object({
  job_id: z.string(),
  engine_id: z.enum(['promptfoo', 'garak', 'pyrit', 'deepeval', 'giskard']),
  state: z.enum(['queued', 'running', 'completed', 'failed', 'cancelled', 'timed_out']),
  created_at: z.string(),
  updated_at: z.string(),
  started_at: z.string().nullable().optional(),
  completed_at: z.string().nullable().optional(),
  duration_ms: z.number().nullable().optional(),
  engine_version: z.string().nullable().optional(),
  execution_mode: z.enum(['engine_live', 'synthetic_fixture']).nullable().optional(),
  error_code: z.string().nullable().optional(),
  error_summary: z.string().nullable().optional(),
  cancellation_mode: z
    .enum(['subprocess_kill', 'task_cancel', 'cooperative', 'not_applicable'])
    .nullable()
    .optional(),
  raw_output_sha256: z.string().nullable().optional(),
  config_sha256: z.string().nullable().optional(),
  findings: z.array(GatewayFindingSchema).default([]),
});

export const GatewayResultsSchema = z.object({
  job_id: z.string(),
  engine_id: z.enum(['promptfoo', 'garak', 'pyrit', 'deepeval', 'giskard']),
  state: z.enum(['queued', 'running', 'completed', 'failed', 'cancelled', 'timed_out']),
  engine_version: z.string().nullable().optional(),
  execution_mode: z.enum(['engine_live', 'synthetic_fixture']).nullable().optional(),
  started_at: z.string().nullable().optional(),
  completed_at: z.string().nullable().optional(),
  duration_ms: z.number().nullable().optional(),
  cancellation_mode: z
    .enum(['subprocess_kill', 'task_cancel', 'cooperative', 'not_applicable'])
    .nullable()
    .optional(),
  raw_output_sha256: z.string().nullable().optional(),
  config_sha256: z.string().nullable().optional(),
  error_code: z.string().nullable().optional(),
  findings: z.array(GatewayFindingSchema).default([]),
  error_summary: z.string().nullable().optional(),
});

export type GatewayJobDTO = z.infer<typeof GatewayJobSchema>;
export type GatewayResultsDTO = z.infer<typeof GatewayResultsSchema>;

export interface GatewayHealthResponse {
  configured: boolean;
  reachable: boolean;
  detail: string;
  version?: string;
  engines?: Array<{ id: string; available: boolean; version: string | null }>;
}

export interface GatewaySubmitJobInput {
  jobId: string;
  engineId: 'promptfoo' | 'garak' | 'pyrit' | 'deepeval' | 'giskard';
  targetEndpointRef: string;
  categories: string[];
  authorizedByVerifiedIdentity: boolean;
  configRef?: string | null;
}

export interface GatewayClientOptions {
  fetchFn?: typeof fetch;
  dnsLookupFn?: DnsLookupFn;
  timeoutMs?: number;
}

export class PythonGatewayClient {
  private readonly config: ServerConfig;
  private readonly fetchFn?: typeof fetch;
  private readonly dnsLookupFn?: DnsLookupFn;
  private readonly timeoutMs: number;

  constructor(config: ServerConfig, options?: GatewayClientOptions) {
    this.config = config;
    this.fetchFn = options?.fetchFn;
    this.dnsLookupFn = options?.dnsLookupFn;
    this.timeoutMs = options?.timeoutMs ?? 5000;
  }

  isConfigured(): boolean {
    return Boolean(this.config.pythonGatewayUrl);
  }

  private buildHeaders(withJson = false): Record<string, string> {
    const headers: Record<string, string> = {};
    if (withJson) {
      headers['Content-Type'] = 'application/json';
    }
    if (this.config.pythonGatewayToken) {
      headers.Authorization = `Bearer ${this.config.pythonGatewayToken}`;
    }
    return headers;
  }

  private async requestValidated<T>(
    path: string,
    schema: z.ZodType<T>,
    init: RequestInit = {},
  ): Promise<T> {
    if (!this.config.pythonGatewayUrl) {
      throw new GatewayClientError(
        'NOT_CONFIGURED',
        'PYTHON_GATEWAY_URL is not configured. External workers remain offline.',
      );
    }

    const url = `${this.config.pythonGatewayUrl}${path}`;
    let response: Response;
    try {
      response = await safeOutboundFetch(
        url,
        {
          ...init,
          signal: AbortSignal.timeout(this.timeoutMs),
        },
        {
          fetchFn: this.fetchFn,
          lookupFn: this.dnsLookupFn,
          maxRedirects: 2,
        },
      );
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Network error';
      if (msg.startsWith('SSRF_BLOCKED:')) {
        throw new GatewayClientError('SSRF_BLOCKED', msg);
      }
      if (error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError')) {
        throw new GatewayClientError('TIMEOUT', `Gateway request timed out after ${this.timeoutMs}ms.`);
      }
      throw new GatewayClientError('CONNECTION_ERROR', 'Unable to connect to configured Python gateway.');
    }

    if (response.status === 401 || response.status === 403) {
      throw new GatewayClientError(
        'AUTH_ERROR',
        `Gateway rejected credentials or authorization (HTTP ${response.status}).`,
        response.status,
      );
    }
    if (response.status === 503) {
      throw new GatewayClientError(
        'ENGINE_UNAVAILABLE',
        'Requested engine worker is unavailable in the gateway.',
        503,
      );
    }
    if (!response.ok) {
      throw new GatewayClientError(
        'HTTP_ERROR',
        `Gateway returned HTTP ${response.status}.`,
        response.status,
      );
    }

    let raw: unknown;
    try {
      raw = await response.json();
    } catch {
      throw new GatewayClientError(
        'MALFORMED_RESPONSE',
        'Gateway returned non-JSON response payload.',
        response.status,
      );
    }

    const parsed = schema.safeParse(raw);
    if (!parsed.success) {
      throw new GatewayClientError(
        'MALFORMED_RESPONSE',
        'Gateway response failed schema validation.',
        response.status,
      );
    }
    return parsed.data;
  }

  async checkHealth(): Promise<GatewayHealthResponse> {
    if (!this.config.pythonGatewayUrl) {
      return {
        configured: false,
        reachable: false,
        detail: 'PYTHON_GATEWAY_URL is not configured. External workers remain offline.',
      };
    }

    if (!validateSafeExternalUrl(this.config.pythonGatewayUrl)) {
      return {
        configured: true,
        reachable: false,
        detail: 'Configured PYTHON_GATEWAY_URL was rejected by outbound URL safety checks.',
      };
    }

    try {
      const payload = await this.requestValidated('/health', GatewayHealthSchema, {
        headers: this.buildHeaders(false),
      });
      return {
        configured: true,
        reachable: payload.status === 'ok',
        version: payload.gateway_version,
        detail:
          payload.status === 'ok'
            ? 'External Python 3.12 gateway responded to /health (worker execution still requires deployment and auth).'
            : `Gateway reported non-ok status: ${payload.status}.`,
      };
    } catch (error) {
      const message =
        error instanceof GatewayClientError
          ? error.message
          : 'Unable to reach configured Python 3.12 gateway.';
      return {
        configured: true,
        reachable: false,
        detail: message,
      };
    }
  }

  async submitJob(input: GatewaySubmitJobInput): Promise<GatewayJobDTO> {
    return this.requestValidated('/jobs', GatewayJobSchema, {
      method: 'POST',
      headers: this.buildHeaders(true),
      body: JSON.stringify({
        job_id: input.jobId,
        engine_id: input.engineId,
        target_endpoint_ref: input.targetEndpointRef,
        categories: input.categories,
        authorized_by_verified_identity: input.authorizedByVerifiedIdentity,
        config_ref: input.configRef ?? null,
      }),
    });
  }

  async getJob(jobId: string): Promise<GatewayJobDTO> {
    return this.requestValidated(
      `/jobs/${encodeURIComponent(jobId)}`,
      GatewayJobSchema,
      { headers: this.buildHeaders(false) },
    );
  }

  async cancelJob(jobId: string): Promise<GatewayJobDTO> {
    return this.requestValidated(
      `/jobs/${encodeURIComponent(jobId)}/cancel`,
      GatewayJobSchema,
      { method: 'POST', headers: this.buildHeaders(false) },
    );
  }

  async getResults(jobId: string): Promise<GatewayResultsDTO> {
    return this.requestValidated(
      `/jobs/${encodeURIComponent(jobId)}/results`,
      GatewayResultsSchema,
      { headers: this.buildHeaders(false) },
    );
  }
}
