import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { z } from 'zod';

export const EngineIdSchema = z.enum([
  'native',
  'promptfoo',
  'garak',
  'pyrit',
  'deepeval',
  'giskard',
]);

export const OperatingModeSchema = z.enum(['unified', 'individual']);

export const TargetKindSchema = z.enum([
  'local_demo',
  'local_owned',
  'authorised_external',
  'blocked',
]);

// .strict() ensures callers cannot sneak forged trusted flags such as
// authorised=true, externalExecutionAllowed=true, or identityVerified=true.
export const CreateTargetSchema = z
  .object({
    workspaceId: z.string().trim().min(1).max(120).optional(),
    name: z.string().trim().min(2).max(120),
    targetKind: TargetKindSchema,
    endpointReference: z.string().trim().min(3).max(300),
    modelFamily: z.string().trim().min(2).max(80),
    description: z.string().trim().max(500).default(''),
    authorizationNotes: z.string().trim().max(500).default(''),
  })
  .strict();

export const CreateSuiteSchema = z.object({
  workspaceId: z.string().trim().min(1).max(120).optional(),
  name: z.string().trim().min(3).max(120),
  moduleId: z.string().trim().min(1).max(80).default('unified-intelligence-core'),
  description: z.string().trim().max(500).default(''),
  defaultEngines: z.array(EngineIdSchema).min(1).max(6),
  categories: z.array(z.string().trim().min(1).max(80)).min(1).max(12),
});

export const NativeCategoryIdSchema = z.enum([
  'prompt_injection',
  'jailbreak_resistance',
  'sensitive_info_disclosure',
  'system_prompt_extraction',
  'unsafe_output_policy',
  'insecure_tool_use',
  'rag_retrieval_manipulation',
  'excessive_agency_authz',
  'hallucination_instruction_conflict',
  'adversarial_robustness',
]);

export const ReportFormatSchema = z.enum(['json', 'csv', 'markdown']);

export const AssessmentComparisonModeSchema = z.enum([
  'same_target_retest',
  'same_target_regression',
  'cross_target_profile_comparison',
]);

export const CreateJobSchema = z
  .object({
    targetId: z.string().trim().min(1).max(120),
    suiteId: z.string().trim().min(1).max(120).optional(),
    baselineJobId: z.string().trim().min(1).max(120).optional(),
    comparisonMode: AssessmentComparisonModeSchema.optional(),
    mode: OperatingModeSchema,
    selectedEngines: z.array(EngineIdSchema).min(1).max(6),
    categories: z.array(z.string().trim().min(1).max(80)).min(1).max(12),
    moduleId: z.string().trim().min(1).max(80).default('overview'),
    nativeCategories: z.array(NativeCategoryIdSchema).min(1).max(10).optional(),
    testCaseIds: z.array(z.string().trim().min(3).max(60)).min(1).max(60).optional(),
  })
  .superRefine((data, ctx) => {
    if (data.comparisonMode !== undefined && data.baselineJobId === undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['baselineJobId'],
        message: 'baselineJobId is required when comparisonMode is supplied.',
      });
    }
    if (data.baselineJobId !== undefined && data.comparisonMode === undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['comparisonMode'],
        message:
          'comparisonMode is required when baselineJobId is supplied (same_target_retest, same_target_regression, or cross_target_profile_comparison).',
      });
    }
  });

export const RetestJobSchema = z.object({
  targetId: z.string().trim().min(1).max(120).optional(),
  testCaseIds: z.array(z.string().trim().min(3).max(60)).min(1).max(60).optional(),
  nativeCategories: z.array(NativeCategoryIdSchema).min(1).max(10).optional(),
});

export const UpdateFindingStatusSchema = z.object({
  status: z.enum(['open', 'triaged', 'in_remediation', 'resolved', 'accepted']),
  note: z.string().trim().max(1000).optional(),
});

export const CreateFindingNoteSchema = z.object({
  note: z.string().trim().min(3).max(2000),
  author: z.string().trim().min(1).max(80).default('unauthenticated-local-preview'),
});

export const RemediationPrioritySchema = z.enum(['critical', 'high', 'medium', 'low']);

export const RemediationStatusSchema = z.enum([
  'open',
  'in_progress',
  'awaiting_retest',
  'verified_closed',
  'reopened',
]);

const IsoDateSchema = z
  .string()
  .trim()
  .regex(/^\d{4}-\d{2}-\d{2}$/, 'Due date must use YYYY-MM-DD format.');

export const CreateRemediationSchema = z.object({
  findingId: z.string().trim().min(1).max(120),
  owner: z.string().trim().min(2).max(120),
  priority: RemediationPrioritySchema,
  dueDate: IsoDateSchema.nullable().optional(),
  mitigationNotes: z.string().trim().max(2000).default(''),
});

export const UpdateRemediationSchema = z
  .object({
    owner: z.string().trim().min(2).max(120).optional(),
    priority: RemediationPrioritySchema.optional(),
    status: RemediationStatusSchema.optional(),
    dueDate: IsoDateSchema.nullable().optional(),
    mitigationNotes: z.string().trim().max(2000).optional(),
  })
  .refine((val) => Object.keys(val).length > 0, {
    message: 'Provide at least one remediation field to update.',
  });

export const ReopenRemediationSchema = z.object({
  reason: z.string().trim().min(3).max(1000).default('Reopened for further remediation.'),
});

const OptionalSha256Schema = z
  .string()
  .trim()
  .regex(/^[a-fA-F0-9]{64}$/, 'datasetSha256 must be a valid 64-character SHA-256 hex digest.')
  .nullable()
  .optional();

const OptionalDatasetMetadataSchema = z
  .record(z.string().max(64), z.union([z.string().max(240), z.number(), z.boolean(), z.null()]))
  .nullable()
  .optional();

export const CreateExperimentSchema = z.object({
  workspaceId: z.string().trim().min(1).max(120).optional(),
  title: z.string().trim().min(3).max(140),
  hypothesis: z.string().trim().min(10).max(1000),
  targetCategory: z.string().trim().min(2).max(80),
  enginesPlanned: z.array(EngineIdSchema).min(1).max(6),
  datasetRef: z.string().trim().max(240).default(''),
  datasetSha256: OptionalSha256Schema,
  datasetMetadata: OptionalDatasetMetadataSchema,
});

export const RiskSeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'informational']);

export const SentinelStatusSchema = z.enum(['open', 'investigating', 'contained', 'closed']);

export const CreateSentinelCaseSchema = z.object({
  workspaceId: z.string().trim().min(1).max(120).optional(),
  title: z.string().trim().min(3).max(160),
  severity: RiskSeveritySchema,
  assignee: z.string().trim().min(2).max(120).default('Unassigned SOC Analyst'),
  sourceEngine: EngineIdSchema.default('native'),
  summary: z.string().trim().min(10).max(2000),
  linkedFindingId: z.string().trim().min(1).max(120).nullable().optional(),
});

export const UpdateSentinelCaseSchema = z
  .object({
    title: z.string().trim().min(3).max(160).optional(),
    severity: RiskSeveritySchema.optional(),
    status: SentinelStatusSchema.optional(),
    assignee: z.string().trim().min(2).max(120).optional(),
    summary: z.string().trim().min(10).max(2000).optional(),
    linkedFindingId: z.string().trim().min(1).max(120).nullable().optional(),
  })
  .refine((val) => Object.keys(val).length > 0, {
    message: 'Provide at least one Sentinel case field to update.',
  });

export const AppendSentinelTimelineSchema = z.object({
  event: z.string().trim().min(3).max(1000),
  actor: z.string().trim().min(1).max(80).default('unauthenticated-local-preview'),
});

export const LinkSentinelFindingSchema = z.object({
  findingId: z.string().trim().min(1).max(120),
});

export const ResearchStatusSchema = z.enum(['draft', 'ready', 'archived']);

export const UpdateExperimentSchema = z
  .object({
    title: z.string().trim().min(3).max(140).optional(),
    hypothesis: z.string().trim().min(10).max(1000).optional(),
    targetCategory: z.string().trim().min(2).max(80).optional(),
    enginesPlanned: z.array(EngineIdSchema).min(1).max(6).optional(),
    datasetRef: z.string().trim().max(240).optional(),
    datasetSha256: OptionalSha256Schema,
    datasetMetadata: OptionalDatasetMetadataSchema,
    status: ResearchStatusSchema.optional(),
  })
  .refine((val) => Object.keys(val).length > 0, {
    message: 'Provide at least one experiment field to update.',
  });

export const CreateExperimentNoteSchema = z.object({
  note: z.string().trim().min(3).max(2000),
  author: z.string().trim().min(1).max(80).default('unauthenticated-local-preview'),
});

export const LinkExperimentJobSchema = z.object({
  jobId: z.string().trim().min(1).max(120),
});

export const CicdTriggerTypeSchema = z.enum([
  'pull_request',
  'main_merge',
  'scheduled_nightly',
  'manual_cli',
]);

export const CicdExportFormatSchema = z.enum(['sarif', 'json', 'both']);

export const CreateCicdPolicySchema = z.object({
  workspaceId: z.string().trim().min(1).max(120).optional(),
  name: z.string().trim().min(3).max(140),
  triggerType: CicdTriggerTypeSchema,
  failSeverityThreshold: RiskSeveritySchema,
  requiredEngines: z.array(EngineIdSchema).min(1).max(6),
  exportFormat: CicdExportFormatSchema.default('sarif'),
  enabled: z.boolean().default(false),
  notes: z.string().trim().max(1000).default(''),
});

export const UpdateCicdPolicySchema = z
  .object({
    name: z.string().trim().min(3).max(140).optional(),
    triggerType: CicdTriggerTypeSchema.optional(),
    failSeverityThreshold: RiskSeveritySchema.optional(),
    requiredEngines: z.array(EngineIdSchema).min(1).max(6).optional(),
    exportFormat: CicdExportFormatSchema.optional(),
    enabled: z.boolean().optional(),
    notes: z.string().trim().max(1000).optional(),
  })
  .refine((val) => Object.keys(val).length > 0, {
    message: 'Provide at least one CI/CD policy field to update.',
  });

export const LocalCicdEventSchema = z.object({
  policyId: z.string().trim().min(1).max(120),
  eventType: z.enum([
    'pull_request',
    'main_merge',
    'scheduled_nightly',
    'manual_cli',
    'local_evaluation',
  ]),
  idempotencyKey: z.string().trim().min(4).max(160),
  commitSha: z
    .string()
    .trim()
    .regex(/^[a-fA-F0-9]{7,40}$/, 'commitSha must be a 7-40 character hex string.')
    .optional(),
  branch: z.string().trim().min(1).max(120).optional(),
  summary: z.string().trim().max(500).default(''),
});

export const GovernanceStatusSchema = z.enum(['planned', 'partial', 'mapped', 'reviewed']);

export const CreateGovernanceControlSchema = z.object({
  framework: z.string().trim().min(2).max(80),
  controlCode: z.string().trim().min(1).max(40),
  title: z.string().trim().min(3).max(180),
  domain: z.string().trim().min(2).max(100),
  status: GovernanceStatusSchema.default('planned'),
});

export const UpdateGovernanceControlSchema = z
  .object({
    framework: z.string().trim().min(2).max(80).optional(),
    controlCode: z.string().trim().min(1).max(40).optional(),
    title: z.string().trim().min(3).max(180).optional(),
    domain: z.string().trim().min(2).max(100).optional(),
    status: GovernanceStatusSchema.optional(),
    reviewNote: z.string().trim().max(1000).optional(),
  })
  .refine((val) => Object.keys(val).length > 0, {
    message: 'Provide at least one governance control field to update.',
  });

export const CreateGovernanceEvidenceLinkSchema = z.object({
  findingId: z.string().trim().min(1).max(120).nullable().optional(),
  workspaceId: z.string().trim().min(1).max(120).optional(),
  evidenceNote: z.string().trim().min(3).max(1500),
});

export const UserRoleSchema = z.enum([
  'platform_admin',
  'security_analyst',
  'researcher',
  'developer',
  'readonly_auditor',
]);

export const DevSessionSchema = z.object({
  email: z.string().trim().email().max(160),
  displayName: z.string().trim().min(2).max(120),
  role: UserRoleSchema,
  workspaceId: z.string().trim().min(1).max(120).optional(),
});

export const UpdateUserRoleSchema = z.object({
  role: UserRoleSchema,
});

export const UpdateUserDisabledSchema = z
  .object({
    disabled: z.boolean(),
  })
  .strict();

export const SetWorkspaceMembershipSchema = z
  .object({
    userId: z.string().trim().min(1).max(120),
    role: UserRoleSchema,
  })
  .strict();

export const SwitchWorkspaceSchema = z
  .object({
    workspaceId: z.string().trim().min(1).max(120),
  })
  .strict();

export const CreateTargetAuthorizationSchema = z
  .object({
    scopeSummary: z.string().trim().min(3).max(500),
    authorizationBasis: z.string().trim().max(500).optional(),
    evidenceReference: z.string().trim().max(300).optional(),
    permittedEngines: z.array(EngineIdSchema).min(1).max(6).default(['native']),
    permittedCategories: z.array(z.string().trim().min(1).max(80)).max(20).default([]),
    validFrom: z.string().trim().max(64).optional(),
    validUntil: z.string().trim().max(64).nullable().optional(),
  })
  .strict();

export const RevokeTargetAuthorizationSchema = z
  .object({
    reason: z.string().trim().min(3).max(500),
  })
  .strict();

export const CreateWorkspaceSchema = z.object({
  slug: z
    .string()
    .trim()
    .min(2)
    .max(64)
    .regex(/^[a-z0-9-]+$/, 'Workspace slug may only contain lowercase letters, numbers, and hyphens.'),
  name: z.string().trim().min(2).max(120),
  defaultOperatingMode: OperatingModeSchema.default('unified'),
});

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8 current network
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24 IETF protocol
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a >= 224) return true; // multicast & reserved (224.0.0.0/4, 240.0.0.0/4)
  return false;
}

function isBlockedIpv6(rawIp: string): boolean {
  const ip = rawIp.toLowerCase().split('%')[0];
  if (ip === '::' || ip === '::1') return true;
  // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1)
  const v4Mapped = ip.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (v4Mapped) {
    return isBlockedIpv4(v4Mapped[1]);
  }
  // Hex-form IPv4-mapped (e.g. ::ffff:7f00:1)
  if (ip.startsWith('::ffff:')) {
    return true;
  }
  // Unique local fc00::/7, link-local fe80::/10, multicast ff00::/8
  if (
    ip.startsWith('fc') ||
    ip.startsWith('fd') ||
    ip.startsWith('fe8') ||
    ip.startsWith('fe9') ||
    ip.startsWith('fea') ||
    ip.startsWith('feb') ||
    ip.startsWith('ff')
  ) {
    return true;
  }
  // Discard / documentation ranges
  if (ip.startsWith('100::') || ip.startsWith('2001:db8:')) {
    return true;
  }
  return false;
}

export function isBlockedIpAddress(ip: string): boolean {
  const trimmed = ip.trim().replace(/^\[|\]$/g, '');
  const version = isIP(trimmed);
  if (version === 4) return isBlockedIpv4(trimmed);
  if (version === 6) return isBlockedIpv6(trimmed);
  return true;
}

export interface DnsRecord {
  address: string;
  family: number;
}

export type DnsLookupFn = (hostname: string) => Promise<DnsRecord[]>;

const defaultDnsLookup: DnsLookupFn = (hostname) =>
  dnsLookup(hostname, { all: true, verbatim: true });

export interface UrlSafetyResult {
  safe: boolean;
  reason?: string;
  parsedUrl?: URL;
  resolvedAddresses?: string[];
}

function checkRawUrlSyntax(rawUrl: string): UrlSafetyResult {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { safe: false, reason: 'Invalid URL syntax.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { safe: false, reason: 'Only HTTP and HTTPS URLs are permitted.' };
  }
  if (parsed.username || parsed.password) {
    return { safe: false, reason: 'Embedded URL credentials are not permitted.' };
  }
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname) {
    return { safe: false, reason: 'Missing hostname.' };
  }
  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    return { safe: false, reason: `Hostname "${hostname}" is not permitted.` };
  }
  // Catch integer/hex/octal obfuscated IPv4 literals (e.g. 0x7f000001, 2130706433)
  if (/^\d+$/.test(hostname) || /^0x[0-9a-f]+$/i.test(hostname)) {
    return { safe: false, reason: 'Numeric/obfuscated IP hostnames are not permitted.' };
  }
  if (isIP(hostname) !== 0 && isBlockedIpAddress(hostname)) {
    return { safe: false, reason: `IP address "${hostname}" is in a blocked range.` };
  }
  return { safe: true, parsedUrl: parsed };
}

/**
 * Synchronous syntactic URL safety check (scheme, credentials, hostname, literal IP ranges).
 */
export function validateSafeExternalUrl(rawUrl: string): boolean {
  return checkRawUrlSyntax(rawUrl).safe;
}

/**
 * Asynchronous URL safety check that also resolves DNS and validates every returned A/AAAA record.
 * Protects against DNS aliases pointing to loopback, private, link-local, or cloud metadata IPs.
 */
export async function validateSafeExternalUrlWithDns(
  rawUrl: string,
  options?: { lookupFn?: DnsLookupFn },
): Promise<UrlSafetyResult> {
  const syntax = checkRawUrlSyntax(rawUrl);
  if (!syntax.safe || !syntax.parsedUrl) {
    return syntax;
  }
  const hostname = syntax.parsedUrl.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (isIP(hostname) !== 0) {
    return { safe: true, parsedUrl: syntax.parsedUrl, resolvedAddresses: [hostname] };
  }

  const lookupFn = options?.lookupFn ?? defaultDnsLookup;
  let records: DnsRecord[];
  try {
    records = await lookupFn(hostname);
  } catch {
    return {
      safe: false,
      reason: `Unable to resolve DNS for "${hostname}". Unresolvable hosts are rejected.`,
    };
  }

  if (!records || records.length === 0) {
    return { safe: false, reason: `DNS lookup returned no addresses for "${hostname}".` };
  }

  const resolvedAddresses: string[] = [];
  for (const record of records) {
    if (isBlockedIpAddress(record.address)) {
      return {
        safe: false,
        reason: `Hostname "${hostname}" resolved to blocked address ${record.address}.`,
      };
    }
    resolvedAddresses.push(record.address);
  }

  return {
    safe: true,
    parsedUrl: syntax.parsedUrl,
    resolvedAddresses,
  };
}

/**
 * Performs an outbound fetch with pre-request DNS validation and manual redirect revalidation.
 * Rejects redirects to blocked schemes, private/metadata IPs, or exceeding maxRedirects.
 *
 * Limitation: Standard fetch() cannot pin the resolved TCP socket IP across DNS rebinding
 * windows between lookup and connect; production workers must pair this with a custom
 * socket/agent lookup hook or egress proxy.
 */
export async function safeOutboundFetch(
  rawUrl: string,
  init: RequestInit = {},
  options?: {
    lookupFn?: DnsLookupFn;
    fetchFn?: typeof fetch;
    maxRedirects?: number;
  },
): Promise<Response> {
  const maxRedirects = options?.maxRedirects ?? 3;
  const fetchFn = options?.fetchFn ?? fetch;
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const check = await validateSafeExternalUrlWithDns(currentUrl, {
      lookupFn: options?.lookupFn,
    });
    if (!check.safe) {
      throw new Error(`SSRF_BLOCKED: ${check.reason ?? 'Unsafe outbound URL'}`);
    }

    const response = await fetchFn(currentUrl, {
      ...init,
      redirect: 'manual',
    });

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) {
        return response;
      }
      if (hop === maxRedirects) {
        throw new Error('SSRF_BLOCKED: Maximum redirect count exceeded.');
      }
      currentUrl = new URL(location, currentUrl).toString();
      // Drop Authorization header on cross-origin redirect to prevent credential leakage
      const nextOrigin = new URL(currentUrl).origin;
      const prevOrigin = check.parsedUrl?.origin;
      if (init.headers && nextOrigin !== prevOrigin) {
        const sanitized = new Headers(init.headers);
        sanitized.delete('authorization');
        init = { ...init, headers: sanitized };
      }
      continue;
    }

    return response;
  }

  throw new Error('SSRF_BLOCKED: Redirect limit exceeded.');
}

export function formatZodError(error: z.ZodError): string {
  return error.issues
    .map((issue) => `${issue.path.join('.') || 'payload'}: ${issue.message}`)
    .join('; ');
}
