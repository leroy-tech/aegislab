import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { ServerConfig } from '../config';
import type {
  AssessmentComparisonMode,
  AssessmentJobRecord,
  AuthUser,
  EngineId,
  EngineRunOutcome,
  JobEngineRunRecord,
  OperatingMode,
  TargetKind,
} from '../../src/types/domain';
import { canAccessWorkspace, hasWorkspacePermission, type UserRole } from '../../src/utils/authPolicy';
import { withWriteTransaction } from '../db/tx';
import type { PythonGatewayClient } from './gatewayClient';
import { executeNativeAssessment } from '../native/runner';
import { getNativeTestCases, NATIVE_ENGINE_VERSION, type NativeCategoryId } from '../native/testCatalog';
import {
  evaluateTargetExecutionAuthorization,
  registerTargetAuthRevocationListener,
} from './targetAuthService';

export function appendServerAuditLog(
  db: DatabaseSync,
  params: {
    workspaceId?: string | null;
    actor: string;
    action: string;
    resourceType: string;
    resourceId: string;
    details: string;
  },
): void {
  db.prepare(
    `INSERT INTO audit_logs (id, workspace_id, actor, action, resource_type, resource_id, details, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    `aud-${randomUUID().slice(0, 12)}`,
    params.workspaceId === undefined ? null : params.workspaceId,
    params.actor,
    params.action,
    params.resourceType,
    params.resourceId,
    params.details,
    new Date().toISOString(),
  );
}

/**
 * Normalizes a required identity value (actor/author), rejecting non-strings,
 * empty strings, and whitespace-only values without silent fallback.
 */
export function normalizeRequiredIdentity(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Normalizes a required workspace identifier, rejecting non-strings,
 * empty strings, and whitespace-only values.
 */
export function normalizeRequiredWorkspaceId(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export class JobExecutionError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export interface CreateJobInput {
  targetId: string;
  suiteId?: string;
  baselineJobId?: string;
  comparisonMode?: AssessmentComparisonMode;
  mode: OperatingMode;
  selectedEngines: EngineId[];
  categories: string[];
  moduleId: string;
  nativeCategories?: NativeCategoryId[];
  testCaseIds?: string[];
}

export interface SubmitJobOptions {
  /** Optional cooperative delay between engine steps (useful for deterministic cancellation tests). */
  stepDelayMs?: number;
  /** Optional per-test delay inside the native engine for deterministic mid-run cancellation tests. */
  nativeStepDelayMs?: number;
  /** Optional deterministic fault list for verifying native error-state handling. */
  nativeFaultTestCaseIds?: string[];
  /** Optional caller-supplied job ID for idempotency checks (returns 409 if reused). */
  jobId?: string;
  /** Explicit actor label derived from authenticated request context or internal system marker. */
  actor?: string;
  /** Verified internal user ID persisted for background job provenance. */
  actorUserId?: string | null;
  /** Explicit execution origin separating authenticated user requests from trusted internal system runs. */
  executionOrigin?: 'user' | 'internal_system';
}

interface ActiveJobEntry {
  controller: AbortController;
  promise: Promise<void>;
  targetId: string;
  workspaceId: string;
  authorizationRecordId: string | null;
}

/**
 * In-memory registry of active abort controllers and target bindings for the current Node.js process.
 * Single-process limitation: in-process revocation listeners (`REVOCATION_LISTENERS`) only interrupt
 * jobs registered inside this process. Cross-process/multi-connection revocations are enforced by
 * DB-backed `beforePersist` authorization revalidation and terminal-state SQL guards.
 */
const ACTIVE_JOBS = new Map<string, ActiveJobEntry>();

function abortJobDueToAuthorization(
  db: DatabaseSync,
  jobId: string,
  workspaceId: string,
  code: string,
  message: string,
  actorLabel = 'system:job-auth-guard',
): void {
  withWriteTransaction(db, () => {
    const now = new Date().toISOString();
    const res = db
      .prepare(
        `UPDATE assessment_jobs
         SET state = 'cancelled', error_code = ?, cancellation_mode = 'cooperative',
             summary = ?, updated_at = ?, completed_at = ?
         WHERE id = ? AND state IN ('queued', 'running')`,
      )
      .run(code, message, now, now, jobId);
    if (Number(res.changes ?? 0) > 0) {
      db.prepare(
        `UPDATE job_engine_runs
         SET outcome = 'skipped', error_summary = ?, completed_at = ?
         WHERE job_id = ? AND outcome IN ('queued', 'running', 'not_run')`,
      ).run(message, now, jobId);
      appendServerAuditLog(db, {
        workspaceId,
        actor: actorLabel,
        action: 'job_aborted_target_authorization',
        resourceType: 'assessment_job',
        resourceId: jobId,
        details: `Aborted job due to target authorization denial (${code}): ${message}`,
      });
    }
  });
}

// Automatically signal and cancel any active queued/running jobs when their target authorization is revoked.
registerTargetAuthRevocationListener((event) => {
  for (const [activeJobId, entry] of ACTIVE_JOBS.entries()) {
    if (entry.targetId !== event.targetId || entry.workspaceId !== event.workspaceId) {
      continue;
    }
    if (entry.authorizationRecordId && entry.authorizationRecordId !== event.authId) {
      continue;
    }
    entry.controller.abort();
    try {
      abortJobDueToAuthorization(
        event.db,
        activeJobId,
        entry.workspaceId,
        'TARGET_AUTH_REVOKED',
        `Aborted because target authorization ${event.authId} was revoked: ${event.reason}`,
        event.actorLabel,
      );
    } catch {
      // The active runner will also observe signal.aborted and revalidation denial.
    }
  }
});

function loadValidatedUserForJob(db: DatabaseSync, userId: string): AuthUser | null {
  const row = db
    .prepare('SELECT id, subject, issuer, email, display_name, global_role, disabled, created_at, updated_at FROM auth_users WHERE id = ?')
    .get(userId) as Record<string, unknown> | undefined;
  if (!row || Boolean(row.disabled)) return null;
  const memberships = db
    .prepare('SELECT workspace_id, role FROM workspace_memberships WHERE user_id = ?')
    .all(userId) as Array<{ workspace_id: string; role: string }>;
  const workspaceIds: string[] = [];
  const workspaceRoles: Record<string, UserRole> = {};
  for (const m of memberships) {
    const wsId = String(m.workspace_id);
    workspaceIds.push(wsId);
    workspaceRoles[wsId] = String(m.role) as UserRole;
  }
  return {
    id: String(row.id),
    subject: String(row.subject),
    issuer: String(row.issuer),
    email: String(row.email),
    displayName: String(row.display_name),
    globalRole: String(row.global_role) as UserRole,
    disabled: Boolean(row.disabled),
    workspaceIds,
    workspaceRoles,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function delayWithSignal(ms: number, signal: AbortSignal): Promise<void> {
  if (ms <= 0 || signal.aborted) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

function getJobRowState(db: DatabaseSync, jobId: string): string | null {
  const row = db.prepare('SELECT state FROM assessment_jobs WHERE id = ?').get(jobId) as
    | { state: string }
    | undefined;
  return row ? row.state : null;
}

function revalidateTargetFresh(
  db: DatabaseSync,
  config: ServerConfig,
  params: {
    targetId: string;
    workspaceId: string;
    authorizationRecordId: string | null;
    uniqueEngines: EngineId[];
    categories: string[];
  },
):
  | {
      ok: true;
      target: {
        id: string;
        workspace_id: string;
        name: string;
        endpoint_reference: string;
        target_kind: TargetKind;
      };
    }
  | { ok: false; code: string; message: string } {
  const decision = evaluateTargetExecutionAuthorization(db, config, {
    targetId: params.targetId,
    workspaceId: params.workspaceId,
    authorizationRecordId: params.authorizationRecordId,
    selectedEngines: params.uniqueEngines,
    requestedCategories: params.categories,
  });
  if (!decision.allowed) {
    return { ok: false, code: decision.code, message: decision.message };
  }
  const freshTarget = db
    .prepare('SELECT id, workspace_id, name, endpoint_reference, target_kind FROM targets WHERE id = ?')
    .get(params.targetId) as
    | {
        id: string;
        workspace_id: string;
        name: string;
        endpoint_reference: string;
        target_kind: TargetKind;
      }
    | undefined;
  if (!freshTarget || freshTarget.workspace_id !== params.workspaceId) {
    return {
      ok: false,
      code: 'TARGET_CHANGED',
      message: 'Target record was removed or reassigned prior to execution.',
    };
  }
  return { ok: true, target: freshTarget };
}

async function runJobAsync(
  db: DatabaseSync,
  config: ServerConfig,
  gateway: PythonGatewayClient,
  jobId: string,
  targetId: string,
  workspaceId: string,
  authorizationRecordId: string | null,
  input: CreateJobInput,
  uniqueEngines: EngineId[],
  signal: AbortSignal,
  stepDelayMs: number,
  options?: { nativeStepDelayMs?: number; nativeFaultTestCaseIds?: string[] },
): Promise<void> {
  try {
    if (signal.aborted || getJobRowState(db, jobId) === 'cancelled') {
      return;
    }

    const startPerf = performance.now();
    let initialTarget: {
      id: string;
      workspace_id: string;
      name: string;
      endpoint_reference: string;
      target_kind: TargetKind;
    } | null = null;
    let deniedAtStart: { code: string; message: string } | null = null;
    let transitionedToRunning = false;

    // Atomically revalidate target authorisation and transition queued -> running.
    withWriteTransaction(db, () => {
      if (signal.aborted || getJobRowState(db, jobId) !== 'queued') {
        return;
      }
      const recheck = revalidateTargetFresh(db, config, {
        targetId,
        workspaceId,
        authorizationRecordId,
        uniqueEngines,
        categories: input.categories,
      });
      if (!recheck.ok) {
        deniedAtStart = { code: recheck.code, message: recheck.message };
        return;
      }
      const runningAt = new Date().toISOString();
      const transition = db
        .prepare(
          'UPDATE assessment_jobs SET state = ?, started_at = ?, updated_at = ? WHERE id = ? AND state = ?',
        )
        .run('running', runningAt, runningAt, jobId, 'queued');
      if (Number(transition.changes ?? 0) === 1) {
        transitionedToRunning = true;
        initialTarget = recheck.target;
      }
    });

    if (deniedAtStart) {
      const denied = deniedAtStart as { code: string; message: string };
      abortJobDueToAuthorization(db, jobId, workspaceId, denied.code, denied.message);
      return;
    }
    if (!transitionedToRunning || !initialTarget) {
      return;
    }
    let currentTarget: {
      id: string;
      workspace_id: string;
      name: string;
      endpoint_reference: string;
      target_kind: TargetKind;
    } = initialTarget;

    const gatewayHealth = await gateway.checkHealth();

    let ranCount = 0;
    let unavailableCount = 0;
    let notCoveredCount = 0;
    let skippedCount = 0;
    let failedCount = 0;
    let nativeSummaryNote = '';

    for (const engineId of uniqueEngines) {
      if (signal.aborted || getJobRowState(db, jobId) === 'cancelled') {
        skippedCount += 1;
        db.prepare(
          `UPDATE job_engine_runs
           SET outcome = 'skipped', error_summary = ?, completed_at = ?
           WHERE job_id = ? AND engine_id = ? AND outcome IN ('queued', 'running', 'not_run')`,
        ).run('Job cancelled prior to executing this engine.', new Date().toISOString(), jobId, engineId);
        continue;
      }

      // Revalidate authoritative DB state immediately before each engine execution step.
      const preStepCheck = revalidateTargetFresh(db, config, {
        targetId,
        workspaceId,
        authorizationRecordId,
        uniqueEngines: [engineId],
        categories: input.categories,
      });
      if (!preStepCheck.ok) {
        abortJobDueToAuthorization(db, jobId, workspaceId, preStepCheck.code, preStepCheck.message);
        return;
      }
      currentTarget = preStepCheck.target;

      const stepStartPerf = performance.now();
      const startTs = new Date().toISOString();

      db.prepare(
        `UPDATE job_engine_runs
         SET outcome = 'running', started_at = ?
         WHERE job_id = ? AND engine_id = ?`,
      ).run(startTs, jobId, engineId);

      if (stepDelayMs > 0) {
        await delayWithSignal(stepDelayMs, signal);
      }

      if (signal.aborted || getJobRowState(db, jobId) === 'cancelled') {
        skippedCount += 1;
        const elapsed = Math.max(0, Math.round(performance.now() - stepStartPerf));
        db.prepare(
          `UPDATE job_engine_runs
           SET outcome = 'skipped', error_summary = ?, duration_ms = ?, completed_at = ?
           WHERE job_id = ? AND engine_id = ?`,
        ).run(
          'Cancellation requested while engine check was pending.',
          elapsed,
          new Date().toISOString(),
          jobId,
          engineId,
        );
        continue;
      }

      // Revalidate again after any cooperative delay right before executing the engine.
      const postDelayCheck = revalidateTargetFresh(db, config, {
        targetId,
        workspaceId,
        authorizationRecordId,
        uniqueEngines: [engineId],
        categories: input.categories,
      });
      if (!postDelayCheck.ok) {
        abortJobDueToAuthorization(db, jobId, workspaceId, postDelayCheck.code, postDelayCheck.message);
        return;
      }
      currentTarget = postDelayCheck.target;

      const engineRow = db
        .prepare('SELECT id, categories_json, availability FROM engine_registry WHERE id = ?')
        .get(engineId) as
        | { id: EngineId; categories_json: string; availability: string }
        | undefined;

      const supportedCategories: string[] = engineRow
        ? (JSON.parse(engineRow.categories_json) as string[])
        : [];
      const covered = input.categories.filter((category) =>
        supportedCategories.some((supported) => supported.toLowerCase() === category.toLowerCase()),
      );

      let outcome: EngineRunOutcome;
      let errorSummary: string | null = null;
      let runFindingsCount = 0;
      let effectiveCovered = covered;

      try {
        if (covered.length === 0 && !(engineId === 'native' && (input.testCaseIds?.length || input.nativeCategories?.length))) {
          outcome = 'not_covered';
          notCoveredCount += 1;
          errorSummary = `${engineId} does not declare coverage for the requested category selection.`;
        } else if (engineId === 'native' && currentTarget.target_kind === 'local_demo') {
          const nativeRun = (await executeNativeAssessment(db, {
            jobId,
            workspaceId: currentTarget.workspace_id,
            targetId: currentTarget.id,
            endpointReference: currentTarget.endpoint_reference,
            domainCategories: input.nativeCategories?.length ? [] : covered,
            nativeCategories: input.nativeCategories,
            testCaseIds: input.testCaseIds,
            signal,
            stepDelayMs: options?.nativeStepDelayMs,
            faultTestCaseIds: options?.nativeFaultTestCaseIds,
            beforePersist: () => {
              const check = revalidateTargetFresh(db, config, {
                targetId,
                workspaceId,
                authorizationRecordId,
                uniqueEngines: ['native'],
                categories: input.categories,
              });
              if (!check.ok) {
                return { allow: false, code: check.code, message: check.message };
              }
              if (check.target.target_kind !== 'local_demo') {
                return {
                  allow: false,
                  code: 'TARGET_CLASSIFICATION_MISMATCH',
                  message: 'Target is no longer classified as local_demo.',
                };
              }
              if (signal.aborted || getJobRowState(db, jobId) === 'cancelled') {
                return { allow: false, code: 'CANCELLED', message: 'Job cancelled during native execution.' };
              }
              return { allow: true };
            },
          })) as Awaited<ReturnType<typeof executeNativeAssessment>> & {
            abortReasonCode?: string;
            abortReasonMessage?: string;
          };
          runFindingsCount = nativeRun.findingsCreated;
          if (nativeRun.categoriesCovered.length > 0) {
            effectiveCovered = nativeRun.categoriesCovered;
          }
          if (nativeRun.abortReasonCode && nativeRun.abortReasonCode !== 'CANCELLED') {
            abortJobDueToAuthorization(
              db,
              jobId,
              workspaceId,
              nativeRun.abortReasonCode,
              nativeRun.abortReasonMessage ?? 'Target authorization revoked during execution.',
            );
            return;
          }
          if (nativeRun.aborted || signal.aborted || getJobRowState(db, jobId) === 'cancelled') {
            outcome = 'skipped';
            skippedCount += 1;
            errorSummary =
              `Native offline run cancelled after ${nativeRun.passed + nativeRun.failed + nativeRun.errored}/${nativeRun.totalSelected} tests ` +
              `(${nativeRun.passed} pass, ${nativeRun.failed} fail, ${nativeRun.errored} error, ${nativeRun.skipped} skipped).`;
          } else if (nativeRun.totalSelected === 0) {
            outcome = 'not_covered';
            notCoveredCount += 1;
            errorSummary = 'No native test cases matched the requested filter selection.';
          } else if (nativeRun.errored > 0 && nativeRun.passed === 0 && nativeRun.failed === 0) {
            outcome = 'failed';
            failedCount += 1;
            errorSummary =
              `Native offline run encountered ${nativeRun.errored} execution error(s) with zero completed evaluations.`;
          } else {
            outcome = 'ran';
            ranCount += 1;
            errorSummary =
              nativeRun.errored > 0
                ? `${nativeRun.errored} test(s) errored and were NOT counted as pass.`
                : null;
          }
          nativeSummaryNote =
            `Native offline synthetic run (${nativeRun.profile}, ${nativeRun.engineVersion}): ` +
            `${nativeRun.passed} pass, ${nativeRun.failed} fail, ${nativeRun.errored} error, ` +
            `${nativeRun.skipped} skipped (${nativeRun.findingsCreated} finding(s) recorded).`;
          const metaRes = db.prepare(
            `UPDATE assessment_jobs
             SET engine_version = ?, execution_mode = 'synthetic_fixture',
                 config_sha256 = ?, raw_output_sha256 = ?
             WHERE id = ? AND state NOT IN ('completed', 'failed', 'cancelled', 'timed_out')`,
          ).run(
            NATIVE_ENGINE_VERSION,
            nativeRun.configSha256,
            nativeRun.rawOutputSha256,
            jobId,
          );
          if (Number(metaRes.changes ?? 0) === 0) {
            return;
          }
        } else if (engineId === 'native') {
          outcome = 'unavailable';
          unavailableCount += 1;
          errorSummary = 'Offline native engine executes only against bundled local_demo targets.';
        } else if (!gatewayHealth.reachable) {
          outcome = 'unavailable';
          unavailableCount += 1;
          errorSummary = gatewayHealth.detail;
        } else {
          // Gateway reachable alone does NOT mean external engine ran.
          outcome = 'unavailable';
          unavailableCount += 1;
          errorSummary =
            'Gateway responded to /health, but external engine dispatch requires verified user authentication and deployed worker containers.';
        }
      } catch (err) {
        outcome = 'failed';
        failedCount += 1;
        errorSummary = err instanceof Error ? err.message : 'Unexpected engine check error.';
      }

      const durationMs = Math.max(0, Math.round(performance.now() - stepStartPerf));
      db.prepare(
        `UPDATE job_engine_runs
         SET outcome = ?, categories_covered_json = ?, findings_count = ?, error_summary = ?, duration_ms = ?, completed_at = ?
         WHERE job_id = ? AND engine_id = ? AND outcome IN ('queued', 'running', 'not_run')`,
      ).run(
        outcome,
        JSON.stringify(effectiveCovered),
        runFindingsCount,
        errorSummary,
        durationMs,
        new Date().toISOString(),
        jobId,
        engineId,
      );
    }

    if (signal.aborted || getJobRowState(db, jobId) === 'cancelled') {
      return;
    }

    const finalState =
      failedCount > 0 && ranCount === 0
        ? 'failed'
        : ranCount > 0 || unavailableCount === 0
          ? 'completed'
          : 'failed';
    const baseSummary =
      `Local async orchestration finished: ${ranCount} ran, ${unavailableCount} unavailable, ` +
      `${notCoveredCount} not covered, ${failedCount} failed, ${skippedCount} skipped.`;
    const summary = nativeSummaryNote
      ? `${nativeSummaryNote} ${baseSummary} (Synthetic demo execution — NOT an external live model assessment.)`
      : `${baseSummary} No fabricated scan findings were generated.`;
    const completedAt = new Date().toISOString();
    const totalDurationMs = Math.max(0, Math.round(performance.now() - startPerf));

    const finalRes = db.prepare(
      `UPDATE assessment_jobs
       SET state = ?, summary = ?, updated_at = ?, completed_at = ?, duration_ms = ?,
           error_code = ?
       WHERE id = ? AND state NOT IN ('completed', 'failed', 'cancelled', 'timed_out')`,
    ).run(
      finalState,
      summary,
      completedAt,
      completedAt,
      totalDurationMs,
      finalState === 'failed' ? 'ENGINE_UNAVAILABLE' : null,
      jobId,
    );

    if (Number(finalRes.changes ?? 0) > 0) {
      appendServerAuditLog(db, {
        workspaceId: currentTarget.workspace_id,
        actor: 'system:job-runner',
        action: 'assessment_job_completed_local',
        resourceType: 'assessment_job',
        resourceId: jobId,
        details: `${input.mode} mode job on ${currentTarget.name} (${uniqueEngines.join(', ')}): ${summary}`,
      });
    }
  } catch (error) {
    const failedAt = new Date().toISOString();
    const message = error instanceof Error ? error.message : 'Unexpected async job error.';
    try {
      db.prepare(
        `UPDATE assessment_jobs
         SET state = 'failed', summary = ?, error_code = 'EXECUTION_ERROR', updated_at = ?, completed_at = ?
         WHERE id = ? AND state NOT IN ('completed', 'failed', 'cancelled', 'timed_out')`,
      ).run(message, failedAt, failedAt, jobId);
    } catch {
      // Database may already be closed in ephemeral tests.
    }
  } finally {
    ACTIVE_JOBS.delete(jobId);
  }
}

/**
 * Enqueues an assessment job and returns immediately in 'queued' state.
 * Execution runs asynchronously outside the HTTP request handler.
 */
export function submitAssessmentJob(
  db: DatabaseSync,
  config: ServerConfig,
  gateway: PythonGatewayClient,
  input: CreateJobInput,
  options?: SubmitJobOptions,
): AssessmentJobRecord {
  const target = db
    .prepare('SELECT * FROM targets WHERE id = ?')
    .get(input.targetId) as
    | {
        id: string;
        workspace_id: string;
        name: string;
        endpoint_reference: string;
        target_kind: TargetKind;
        authorization_state: string;
      }
    | undefined;

  if (!target) {
    throw new JobExecutionError(404, 'TARGET_NOT_FOUND', 'Target record not found.');
  }

  const targetWorkspaceId = normalizeRequiredWorkspaceId(target.workspace_id);
  if (!targetWorkspaceId) {
    throw new JobExecutionError(
      403,
      'WORKSPACE_FORBIDDEN',
      'Target must belong to a valid non-empty workspace.',
    );
  }

  let actorLabel: string;
  let verifiedActorUserId: string | null = null;
  if (options?.executionOrigin === 'internal_system') {
    const rawSystemActor =
      options.actor !== undefined ? normalizeRequiredIdentity(options.actor) : 'system:internal-runner';
    if (!rawSystemActor || !rawSystemActor.startsWith('system:')) {
      throw new JobExecutionError(
        400,
        'ACTOR_REQUIRED',
        'Internal system job submissions must use a system:* actor label.',
      );
    }
    actorLabel = rawSystemActor;
    verifiedActorUserId = null;
  } else if (options?.actorUserId) {
    const verifiedUser = loadValidatedUserForJob(db, options.actorUserId);
    if (!verifiedUser) {
      throw new JobExecutionError(
        403,
        'USER_INVALID',
        'Submitting user account is missing or disabled.',
      );
    }
    if (!canAccessWorkspace(verifiedUser, targetWorkspaceId)) {
      throw new JobExecutionError(
        403,
        'WORKSPACE_FORBIDDEN',
        'Submitting user does not hold membership in the target workspace.',
      );
    }
    if (!hasWorkspacePermission(verifiedUser, targetWorkspaceId, 'assessments:create')) {
      throw new JobExecutionError(
        403,
        'FORBIDDEN',
        'Submitting user lacks assessments:create permission in the target workspace.',
      );
    }
    // Always derive canonical actor label from the verified DB user row (never trust caller string).
    actorLabel = `${verifiedUser.globalRole}:${verifiedUser.id}`;
    verifiedActorUserId = verifiedUser.id;
  } else if (!config.authConfigured && !config.authEnforced) {
    if (options?.actor !== undefined) {
      const normalizedActor = normalizeRequiredIdentity(options.actor);
      if (!normalizedActor) {
        throw new JobExecutionError(400, 'ACTOR_REQUIRED', 'Explicit non-empty actor is required.');
      }
      actorLabel = normalizedActor;
    } else {
      actorLabel = 'unauthenticated-local-preview';
    }
  } else {
    throw new JobExecutionError(
      403,
      'USER_REQUIRED',
      'Verified actorUserId (or explicit internal_system origin) is required when authentication is configured or enforced.',
    );
  }

  const isDemoExecution = target.target_kind === 'local_demo';
  const uniqueEngines = Array.from(new Set(input.selectedEngines));

  // SECURITY BOUNDARY: Independently verify target classification, authorization state,
  // validity window, identity verification, and permitted engine/category scope BEFORE
  // creating any job, engine run, finding, or evidence row.
  const authzDecision = evaluateTargetExecutionAuthorization(db, config, {
    targetId: target.id,
    workspaceId: targetWorkspaceId,
    selectedEngines: uniqueEngines,
    requestedCategories: Array.isArray(input.categories) ? input.categories : undefined,
  });
  if (!authzDecision.allowed) {
    appendServerAuditLog(db, {
      workspaceId: targetWorkspaceId,
      actor: actorLabel,
      action:
        authzDecision.code === 'EXTERNAL_EXECUTION_BLOCKED'
          ? 'job_blocked_external_auth_required'
          : 'job_blocked_target_authorization',
      resourceType: 'target',
      resourceId: target.id,
      details: `Blocked assessment submission (${authzDecision.code}): ${authzDecision.message}`,
    });
    throw new JobExecutionError(authzDecision.status, authzDecision.code, authzDecision.message);
  }
  const now = new Date().toISOString();
  const jobId = options?.jobId?.trim() || `job-${randomUUID().slice(0, 8)}`;

  const existingJob = getJobById(db, jobId);
  if (existingJob) {
    throw new JobExecutionError(
      409,
      'DUPLICATE_JOB_ID',
      `Assessment job "${jobId}" already exists with state "${existingJob.state}".`,
    );
  }

  let resolvedSuiteId: string | null = null;
  if (input.suiteId !== undefined) {
    const trimmedSuiteId = typeof input.suiteId === 'string' ? input.suiteId.trim() : '';
    if (!trimmedSuiteId) {
      throw new JobExecutionError(400, 'SUITE_INVALID', 'suiteId must be a non-empty string when provided.');
    }
    const suite = db
      .prepare('SELECT id, workspace_id FROM assessment_suites WHERE id = ?')
      .get(trimmedSuiteId) as { id: string; workspace_id: string } | undefined;
    if (!suite) {
      throw new JobExecutionError(404, 'SUITE_NOT_FOUND', `Assessment suite "${trimmedSuiteId}" not found.`);
    }
    const suiteWorkspaceId = normalizeRequiredWorkspaceId(suite.workspace_id);
    if (!suiteWorkspaceId || suiteWorkspaceId !== targetWorkspaceId) {
      throw new JobExecutionError(
        403,
        'WORKSPACE_FORBIDDEN',
        'Forbidden: suite and target must belong to the same valid workspace.',
      );
    }
    resolvedSuiteId = suite.id;
  }

  let resolvedBaselineJobId: string | null = null;
  let resolvedComparisonMode: AssessmentComparisonMode | null = null;
  if (input.baselineJobId === undefined) {
    if (input.comparisonMode !== undefined) {
      throw new JobExecutionError(
        400,
        'BASELINE_REQUIRED_FOR_COMPARISON',
        'baselineJobId is required when comparisonMode is supplied.',
      );
    }
  } else {
    const trimmedBaseId = typeof input.baselineJobId === 'string' ? input.baselineJobId.trim() : '';
    if (!trimmedBaseId) {
      throw new JobExecutionError(400, 'BASELINE_INVALID', 'baselineJobId must be a non-empty string when provided.');
    }
    const validModes: readonly AssessmentComparisonMode[] = [
      'same_target_retest',
      'same_target_regression',
      'cross_target_profile_comparison',
    ];
    const requestedMode = input.comparisonMode;
    if (!requestedMode || !validModes.includes(requestedMode)) {
      throw new JobExecutionError(
        400,
        'COMPARISON_MODE_REQUIRED',
        'An explicit valid comparisonMode (same_target_retest, same_target_regression, or cross_target_profile_comparison) is required when baselineJobId is supplied.',
      );
    }
    const baseRow = db
      .prepare(
        'SELECT id, workspace_id, target_id, state, selected_engines_json, is_demo_execution, execution_mode FROM assessment_jobs WHERE id = ?',
      )
      .get(trimmedBaseId) as
      | {
          id: string;
          workspace_id: string;
          target_id: string;
          state: string;
          selected_engines_json: string;
          is_demo_execution: number;
          execution_mode: string | null;
        }
      | undefined;
    if (!baseRow) {
      throw new JobExecutionError(404, 'BASELINE_NOT_FOUND', `Baseline assessment job "${trimmedBaseId}" not found.`);
    }
    const baseWsId = normalizeRequiredWorkspaceId(baseRow.workspace_id);
    if (!baseWsId || baseWsId !== targetWorkspaceId) {
      throw new JobExecutionError(
        403,
        'WORKSPACE_FORBIDDEN',
        'Forbidden: baseline job and target must belong to the same valid workspace.',
      );
    }
    if (requestedMode === 'same_target_retest' || requestedMode === 'same_target_regression') {
      if (baseRow.target_id !== target.id) {
        throw new JobExecutionError(
          400,
          'CROSS_TARGET_RETEST_REJECTED',
          'Same-target retest/regression requires using the baseline job target. Use cross_target_profile_comparison for different targets.',
        );
      }
    } else if (baseRow.target_id === target.id) {
      throw new JobExecutionError(
        400,
        'INVALID_COMPARISON_MODE',
        'cross_target_profile_comparison requires different baseline and candidate targets. Use same_target_retest or same_target_regression for the same target.',
      );
    }
    let baseEngines: string[] = [];
    try {
      const parsed = JSON.parse(baseRow.selected_engines_json);
      if (Array.isArray(parsed)) {
        baseEngines = parsed.filter((e): e is string => typeof e === 'string');
      }
    } catch {
      baseEngines = [];
    }
    if (!baseEngines.includes('native')) {
      throw new JobExecutionError(
        400,
        'NON_NATIVE_BASELINE',
        `Baseline job "${baseRow.id}" did not execute the native assessment engine and cannot be used as a comparison baseline.`,
      );
    }
    if (baseRow.state !== 'completed') {
      throw new JobExecutionError(
        409,
        'INVALID_BASELINE_STATE',
        `Baseline job "${baseRow.id}" must be completed before running a comparison (currently "${baseRow.state}").`,
      );
    }
    // Derive candidate demo flag strictly from the actual target classification.
    const baseIsDemo = Boolean(baseRow.is_demo_execution);
    const candidateIsDemo = isDemoExecution;
    if (baseRow.execution_mode === 'engine_live' && baseIsDemo) {
      throw new JobExecutionError(
        400,
        'INCONSISTENT_PROVENANCE',
        `Baseline job "${baseRow.id}" has contradictory provenance metadata (is_demo_execution=true with execution_mode=engine_live).`,
      );
    }
    const resultCountRow = db
      .prepare('SELECT COUNT(*) AS count FROM native_test_results WHERE job_id = ? AND workspace_id = ?')
      .get(baseRow.id, baseWsId) as { count: number } | undefined;
    if (!resultCountRow || resultCountRow.count === 0) {
      throw new JobExecutionError(
        409,
        'BASELINE_RESULTS_EMPTY',
        `Baseline job "${baseRow.id}" has no persisted native test results and cannot be used as a comparison baseline.`,
      );
    }
    // AUD-08: Reject NULL/unrecorded execution_mode for new baseline submissions.
    // All new local native runs persist execution_mode='synthetic_fixture'; pre-Phase-4A
    // legacy rows with execution_mode=NULL remain safely readable via history/report paths
    // but cannot serve as comparison baselines or ever imply live provenance.
    if (baseIsDemo !== candidateIsDemo || baseRow.execution_mode !== 'synthetic_fixture') {
      throw new JobExecutionError(
        400,
        'PROVENANCE_MISMATCH',
        `Baseline job "${baseRow.id}" execution provenance (${baseRow.execution_mode ?? 'unrecorded'}, isDemo=${String(baseIsDemo)}) is incompatible with this local demo candidate run. Explicit execution_mode="synthetic_fixture" is required.`,
      );
    }
    resolvedBaselineJobId = baseRow.id;
    resolvedComparisonMode = requestedMode;
  }

  if (!Array.isArray(input.categories) || input.categories.length === 0) {
    throw new JobExecutionError(
      400,
      'VALIDATION_ERROR',
      'categories must contain at least one non-empty category.',
    );
  }
  const normalizedCategories: string[] = [];
  for (const cat of input.categories) {
    if (typeof cat !== 'string' || cat.trim().length === 0) {
      throw new JobExecutionError(
        400,
        'VALIDATION_ERROR',
        'categories must not contain empty or whitespace-only entries.',
      );
    }
    normalizedCategories.push(cat.trim());
  }

  let normalizedNativeCategories: NativeCategoryId[] | undefined;
  if (input.nativeCategories !== undefined) {
    if (!Array.isArray(input.nativeCategories)) {
      throw new JobExecutionError(
        400,
        'VALIDATION_ERROR',
        'nativeCategories must be an array of non-empty category IDs.',
      );
    }
    normalizedNativeCategories = [];
    for (const cat of input.nativeCategories) {
      if (typeof cat !== 'string' || cat.trim().length === 0) {
        throw new JobExecutionError(
          400,
          'VALIDATION_ERROR',
          'nativeCategories must not contain empty or whitespace-only entries.',
        );
      }
      normalizedNativeCategories.push(cat.trim() as NativeCategoryId);
    }
  }

  if (uniqueEngines.includes('native') && input.testCaseIds && input.testCaseIds.length > 0) {
    try {
      getNativeTestCases({
        testCaseIds: input.testCaseIds,
        nativeCategories: normalizedNativeCategories,
        domainCategories: normalizedNativeCategories?.length ? undefined : normalizedCategories,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unknown native testCaseId supplied.';
      const code = message.startsWith('TEST_CASE_CATEGORY_MISMATCH:')
        ? 'TEST_CASE_CATEGORY_MISMATCH'
        : message.startsWith('INVALID_CATEGORY:')
          ? 'VALIDATION_ERROR'
          : 'INVALID_TEST_CASE_ID';
      throw new JobExecutionError(400, code, message);
    }
  }

  const sanitizedInput: CreateJobInput = {
    ...input,
    categories: normalizedCategories,
    nativeCategories: normalizedNativeCategories,
  };

  db.prepare(
    `INSERT INTO assessment_jobs (
       id, workspace_id, target_id, suite_id, baseline_job_id, comparison_mode, mode, state, requested_by,
       requested_by_user_id, authorization_record_id,
       selected_engines_json, categories_json, module_id, is_demo_execution,
       summary, created_at, updated_at, started_at, completed_at, duration_ms,
       engine_version, execution_mode, error_code, cancellation_mode,
       raw_output_sha256, config_sha256
     ) VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, NULL, 'cooperative', NULL, NULL)`,
  ).run(
    jobId,
    targetWorkspaceId,
    target.id,
    resolvedSuiteId,
    resolvedBaselineJobId,
    resolvedComparisonMode,
    input.mode,
    actorLabel,
    verifiedActorUserId,
    authzDecision.authorizationRecordId,
    JSON.stringify(uniqueEngines),
    JSON.stringify(sanitizedInput.categories),
    input.moduleId,
    isDemoExecution ? 1 : 0,
    'Queued for asynchronous local orchestration.',
    now,
    now,
  );

  const insertRun = db.prepare(
    `INSERT INTO job_engine_runs (
       id, job_id, engine_id, outcome, categories_requested_json, categories_covered_json,
       findings_count, error_summary, duration_ms, started_at, completed_at
     ) VALUES (?, ?, ?, 'queued', ?, '[]', 0, NULL, NULL, NULL, NULL)`,
  );
  for (const engineId of uniqueEngines) {
    insertRun.run(
      `run-${randomUUID().slice(0, 8)}`,
      jobId,
      engineId,
      JSON.stringify(sanitizedInput.categories),
    );
  }

  appendServerAuditLog(db, {
    workspaceId: targetWorkspaceId,
    actor: actorLabel,
    action: 'assessment_job_queued',
    resourceType: 'assessment_job',
    resourceId: jobId,
    details: `Queued ${input.mode} mode job on ${target.name} (${uniqueEngines.join(', ')}).`,
  });

  const controller = new AbortController();
  const stepDelayMs = options?.stepDelayMs ?? 15;
  const promise = new Promise<void>((resolve) => {
    setImmediate(() => {
      runJobAsync(
        db,
        config,
        gateway,
        jobId,
        target.id,
        targetWorkspaceId,
        authzDecision.authorizationRecordId,
        sanitizedInput,
        uniqueEngines,
        controller.signal,
        stepDelayMs,
        {
          nativeStepDelayMs: options?.nativeStepDelayMs,
          nativeFaultTestCaseIds: options?.nativeFaultTestCaseIds,
        },
      ).finally(resolve);
    });
  });

  ACTIVE_JOBS.set(jobId, {
    controller,
    promise,
    targetId: target.id,
    workspaceId: targetWorkspaceId,
    authorizationRecordId: authzDecision.authorizationRecordId,
  });
  return getJobById(db, jobId)!;
}

export async function waitForJobCompletion(jobId: string): Promise<void> {
  const entry = ACTIVE_JOBS.get(jobId);
  if (entry) {
    await entry.promise;
  }
}

/**
 * Backward-compatible helper that submits and awaits completion (for tests/scripts).
 */
export async function createAssessmentJob(
  db: DatabaseSync,
  config: ServerConfig,
  gateway: PythonGatewayClient,
  input: CreateJobInput,
): Promise<AssessmentJobRecord> {
  const queued = submitAssessmentJob(db, config, gateway, input, { stepDelayMs: 0 });
  await waitForJobCompletion(queued.id);
  return getJobById(db, queued.id)!;
}

/**
 * Cancels a queued or running job cooperatively via AbortController and updates SQLite.
 * Note: For external remote workers, this propagates cancellation via gateway.cancelJob()
 * when configured; it cannot terminate an external OS process if the worker is offline.
 */
export async function cancelAssessmentJob(
  db: DatabaseSync,
  jobId: string,
  gateway?: PythonGatewayClient,
  actor = 'unauthenticated-local-preview',
): Promise<AssessmentJobRecord> {
  const actorLabel = normalizeRequiredIdentity(actor);
  if (!actorLabel) {
    throw new JobExecutionError(400, 'ACTOR_REQUIRED', 'Explicit non-empty actor is required.');
  }
  const existing = getJobById(db, jobId);
  if (!existing) {
    throw new JobExecutionError(404, 'JOB_NOT_FOUND', 'Job not found.');
  }
  if (
    existing.state === 'completed' ||
    existing.state === 'failed' ||
    existing.state === 'cancelled' ||
    existing.state === 'timed_out'
  ) {
    throw new JobExecutionError(
      409,
      'JOB_TERMINAL_STATE',
      `Job is already in terminal state "${existing.state}".`,
    );
  }

  // Only propagate to remote gateway for non-demo external executions
  if (!existing.isDemoExecution && gateway?.isConfigured()) {
    try {
      await gateway.cancelJob(jobId);
    } catch (err) {
      throw new JobExecutionError(
        502,
        'REMOTE_CANCEL_FAILED',
        `Remote gateway cancel failed for "${jobId}"; job was NOT marked cancelled: ${
          err instanceof Error ? err.message : 'unknown error'
        }`,
      );
    }
  }

  const active = ACTIVE_JOBS.get(jobId);
  if (active) {
    active.controller.abort();
  }

  const now = new Date().toISOString();
  db.prepare(
    `UPDATE assessment_jobs
     SET state = 'cancelled', error_code = 'CANCELLED', cancellation_mode = 'cooperative',
         summary = ?, updated_at = ?, completed_at = ?
     WHERE id = ? AND state NOT IN ('completed', 'failed', 'cancelled', 'timed_out')`,
  ).run('Cancelled by operator before completion.', now, now, jobId);

  db.prepare(
    `UPDATE job_engine_runs
     SET outcome = 'skipped', error_summary = ?, completed_at = ?
     WHERE job_id = ? AND outcome IN ('queued', 'running', 'not_run')`,
  ).run('Cancelled before engine execution completed.', now, jobId);

  appendServerAuditLog(db, {
    workspaceId: existing.workspaceId,
    actor: actorLabel,
    action: 'assessment_job_cancelled',
    resourceType: 'assessment_job',
    resourceId: jobId,
    details: 'Cancelled queued/running job cooperatively.',
  });

  if (active) {
    await active.promise;
  }

  return getJobById(db, jobId)!;
}

/**
 * Marks any queued or running local assessment jobs left behind after a server
 * restart as failed (SERVER_RESTARTED) and records an audit entry per job.
 */
export function reconcileOrphanedLocalJobs(db: DatabaseSync): number {
  const orphans = db
    .prepare(
      `SELECT id, workspace_id, state
       FROM assessment_jobs
       WHERE state IN ('queued', 'running')`,
    )
    .all() as Array<{ id: string; workspace_id: string; state: string }>;

  if (orphans.length === 0) {
    return 0;
  }

  const now = new Date().toISOString();
  const summary =
    'Server restarted while job was active; execution was interrupted and marked failed.';
  const updateJob = db.prepare(
    `UPDATE assessment_jobs
     SET state = 'failed', error_code = 'SERVER_RESTARTED', summary = ?,
         updated_at = ?, completed_at = ?
     WHERE id = ? AND state IN ('queued', 'running')`,
  );
  const updateRuns = db.prepare(
    `UPDATE job_engine_runs
     SET outcome = 'failed', error_summary = ?, completed_at = ?
     WHERE job_id = ? AND outcome IN ('queued', 'running', 'not_run')`,
  );

  for (const job of orphans) {
    const res = updateJob.run(summary, now, now, job.id);
    if (Number(res.changes) > 0) {
      updateRuns.run(summary, now, job.id);
      appendServerAuditLog(db, {
        workspaceId: job.workspace_id,
        actor: 'system:startup-reconciler',
        action: 'assessment_job_reconciled_orphan',
        resourceType: 'assessment_job',
        resourceId: job.id,
        details: `Recovered orphaned job from state '${job.state}' to 'failed' (SERVER_RESTARTED).`,
      });
    }
  }

  return orphans.length;
}

export function getJobById(db: DatabaseSync, jobId: string): AssessmentJobRecord | null {
  const row = db
    .prepare(
      `SELECT j.*, t.name AS target_name
       FROM assessment_jobs j
       JOIN targets t ON t.id = j.target_id
       WHERE j.id = ?`,
    )
    .get(jobId) as Record<string, unknown> | undefined;

  if (!row) {
    return null;
  }

  const runRows = db
    .prepare('SELECT * FROM job_engine_runs WHERE job_id = ? ORDER BY engine_id ASC')
    .all(jobId) as Array<Record<string, unknown>>;

  const engineRuns: JobEngineRunRecord[] = runRows.map((run) => ({
    id: String(run.id),
    jobId: String(run.job_id),
    engineId: String(run.engine_id) as EngineId,
    outcome: String(run.outcome) as JobEngineRunRecord['outcome'],
    categoriesRequested: JSON.parse(String(run.categories_requested_json)) as string[],
    categoriesCovered: JSON.parse(String(run.categories_covered_json)) as string[],
    findingsCount: Number(run.findings_count),
    errorSummary: run.error_summary ? String(run.error_summary) : null,
    durationMs: run.duration_ms === null ? null : Number(run.duration_ms),
    startedAt: run.started_at ? String(run.started_at) : null,
    completedAt: run.completed_at ? String(run.completed_at) : null,
  }));

  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    targetId: String(row.target_id),
    targetName: String(row.target_name),
    suiteId: row.suite_id ? String(row.suite_id) : null,
    baselineJobId: row.baseline_job_id ? String(row.baseline_job_id) : null,
    comparisonMode: row.comparison_mode
      ? (String(row.comparison_mode) as AssessmentComparisonMode)
      : null,
    mode: String(row.mode) as OperatingMode,
    state: String(row.state) as AssessmentJobRecord['state'],
    requestedBy: String(row.requested_by),
    selectedEngines: JSON.parse(String(row.selected_engines_json)) as EngineId[],
    categories: JSON.parse(String(row.categories_json)) as string[],
    moduleId: String(row.module_id),
    isDemoExecution: Boolean(row.is_demo_execution),
    summary: String(row.summary),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    startedAt: row.started_at ? String(row.started_at) : null,
    completedAt: row.completed_at ? String(row.completed_at) : null,
    durationMs: row.duration_ms === null || row.duration_ms === undefined ? null : Number(row.duration_ms),
    engineVersion: row.engine_version ? String(row.engine_version) : null,
    executionMode: row.execution_mode ? (String(row.execution_mode) as AssessmentJobRecord['executionMode']) : null,
    errorCode: row.error_code ? String(row.error_code) : null,
    cancellationMode: row.cancellation_mode
      ? (String(row.cancellation_mode) as AssessmentJobRecord['cancellationMode'])
      : null,
    rawOutputSha256: row.raw_output_sha256 ? String(row.raw_output_sha256) : null,
    configSha256: row.config_sha256 ? String(row.config_sha256) : null,
    engineRuns,
  };
}
