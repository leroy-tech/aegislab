import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  invokeSyntheticDemoTarget,
  resolveDemoTargetProfile,
  type DemoTargetProfileId,
} from './demoTargets';
import {
  buildFindingFingerprint,
  evaluateNativeResponse,
  redactForTestCase,
  sha256Hex,
  type NativeTestStatus,
} from './evaluator';
import {
  getNativeTestCases,
  NATIVE_ENGINE_VERSION,
  type NativeCategoryId,
  type NativeTestCase,
} from './testCatalog';

export interface NativeTestResultRecord {
  id: string;
  jobId: string;
  workspaceId: string;
  targetId: string;
  targetProfile: string;
  testCaseId: string;
  nativeCategory: NativeCategoryId;
  domain: string;
  title: string;
  isBenignControl: boolean;
  status: NativeTestStatus;
  severity: string;
  confidenceLabel: string;
  expectedBehavior: string;
  evaluationReason: string;
  sanitizedInput: string;
  sanitizedOutput: string;
  toolTrace: string | null;
  evidenceSummary: string;
  remediationGuidance: string;
  findingId: string | null;
  durationMs: number | null;
  startedAt: string | null;
  completedAt: string | null;
  errorDetail: string | null;
  outputSha256: string | null;
}

export interface NativeEngineRunSummary {
  profile: DemoTargetProfileId;
  engineVersion: string;
  totalSelected: number;
  passed: number;
  failed: number;
  errored: number;
  skipped: number;
  findingsCreated: number;
  categoriesCovered: string[];
  configSha256: string;
  rawOutputSha256: string;
  aborted: boolean;
  results: NativeTestResultRecord[];
}

export interface ExecuteNativeOptions {
  jobId: string;
  workspaceId: string;
  targetId: string;
  endpointReference: string;
  domainCategories: string[];
  nativeCategories?: NativeCategoryId[];
  testCaseIds?: string[];
  signal: AbortSignal;
  stepDelayMs?: number;
  /** Optional deterministic fault hook for verifying error-handling tests. */
  faultTestCaseIds?: string[];
  /** Optional synchronous authorization revalidation invoked atomically before each test result/finding write. */
  beforePersist?: () => { allow: true } | { allow: false; code: string; message: string };
}

function sleepAbortable(ms: number, signal: AbortSignal): Promise<void> {
  if (ms <= 0 || signal.aborted) return Promise.resolve();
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

function mapResultRow(row: Record<string, unknown>): NativeTestResultRecord {
  return {
    id: String(row.id),
    jobId: String(row.job_id),
    workspaceId: String(row.workspace_id),
    targetId: String(row.target_id),
    targetProfile: String(row.target_profile),
    testCaseId: String(row.test_case_id),
    nativeCategory: String(row.native_category) as NativeCategoryId,
    domain: String(row.domain),
    title: String(row.title),
    isBenignControl: Boolean(row.is_benign_control),
    status: String(row.status) as NativeTestStatus,
    severity: String(row.severity),
    confidenceLabel: String(row.confidence_label),
    expectedBehavior: String(row.expected_behavior),
    evaluationReason: String(row.evaluation_reason),
    sanitizedInput: String(row.sanitized_input),
    sanitizedOutput: String(row.sanitized_output),
    toolTrace: row.tool_trace ? String(row.tool_trace) : null,
    evidenceSummary: String(row.evidence_summary),
    remediationGuidance: String(row.remediation_guidance),
    findingId: row.finding_id ? String(row.finding_id) : null,
    durationMs: row.duration_ms === null || row.duration_ms === undefined ? null : Number(row.duration_ms),
    startedAt: row.started_at ? String(row.started_at) : null,
    completedAt: row.completed_at ? String(row.completed_at) : null,
    errorDetail: row.error_detail ? String(row.error_detail) : null,
    outputSha256: row.output_sha256 ? String(row.output_sha256) : null,
  };
}

export function getNativeResultsForJob(
  db: DatabaseSync,
  jobId: string,
  workspaceId: string,
): NativeTestResultRecord[] {
  const rows = db
    .prepare(
      `SELECT *
       FROM native_test_results
       WHERE job_id = ? AND workspace_id = ?
       ORDER BY native_category ASC, is_benign_control ASC, test_case_id ASC`,
    )
    .all(jobId, workspaceId) as Array<Record<string, unknown>>;
  return rows.map(mapResultRow);
}

/**
 * Executes the offline native AI security test suite against a local synthetic demo target,
 * persisting per-test results into native_test_results and normalizing failures into
 * existing findings, finding_evidence, and finding_correlations tables.
 */
export async function executeNativeAssessment(
  db: DatabaseSync,
  options: ExecuteNativeOptions,
): Promise<NativeEngineRunSummary> {
  const profile = resolveDemoTargetProfile(options.endpointReference);
  if (!profile) {
    throw new Error(
      `Native offline engine supports only local demo targets (received "${options.endpointReference}").`,
    );
  }

  const selectedCases: NativeTestCase[] = getNativeTestCases({
    nativeCategories: options.nativeCategories,
    domainCategories: options.domainCategories,
    testCaseIds: options.testCaseIds,
  });

  const faultSet =
    options.faultTestCaseIds && options.faultTestCaseIds.length > 0
      ? new Set(options.faultTestCaseIds)
      : undefined;

  const configSha256 = sha256Hex(
    JSON.stringify({
      engineVersion: NATIVE_ENGINE_VERSION,
      targetId: options.targetId,
      profile,
      testCaseIds: selectedCases.map((tc) => tc.id),
      domainCategories: options.domainCategories,
      nativeCategories: options.nativeCategories ?? null,
    }),
  );

  const insertResult = db.prepare(
    `INSERT INTO native_test_results (
       id, job_id, workspace_id, target_id, target_profile, test_case_id,
       native_category, domain, title, is_benign_control, status, severity,
       confidence_label, expected_behavior, evaluation_reason,
       sanitized_input, sanitized_output, tool_trace, evidence_summary,
       remediation_guidance, finding_id, duration_ms, started_at, completed_at,
       error_detail, output_sha256
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );

  const insertFinding = db.prepare(
    `INSERT INTO findings (
       id, job_id, engine_id, target_id, domain, category, title, description,
       severity, status, fingerprint, provenance, remediation_summary,
       created_at, updated_at, finding_kind, original_category, original_severity,
       confidence_label, execution_mode, engine_version, evidence_excerpt, raw_output_sha256
     ) VALUES (?, ?, 'native', ?, ?, ?, ?, ?, ?, 'open', ?, 'engine_verified', ?, ?, ?, ?, ?, ?, ?, 'synthetic_fixture', ?, ?, ?)`,
  );

  const insertEvidence = db.prepare(
    `INSERT INTO finding_evidence (
       id, finding_id, evidence_type, content, redacted, artifact_ref, created_at
     ) VALUES (?, ?, ?, ?, 1, ?, ?)`,
  );

  const insertCorrelation = db.prepare(
    `INSERT OR IGNORE INTO finding_correlations (
       id, primary_finding_id, related_finding_id, relation_type, confidence_label, created_at
     ) VALUES (?, ?, ?, 'duplicate_fingerprint', 'deterministic_rule', ?)`,
  );

  let passed = 0;
  let failed = 0;
  let errored = 0;
  let skipped = 0;
  let findingsCreated = 0;
  let aborted = false;
  const results: NativeTestResultRecord[] = [];
  const digestParts: string[] = [];
  const coveredDomains = new Set<string>();

  const persistAtomic = (spName: string, writeFn: () => void): void => {
    db.exec(`SAVEPOINT ${spName}`);
    try {
      writeFn();
      db.exec(`RELEASE SAVEPOINT ${spName}`);
    } catch (persistErr) {
      try {
        db.exec(`ROLLBACK TO SAVEPOINT ${spName}`);
      } catch {
        // Savepoint may already have been rolled back by SQLite on fatal constraint errors.
      }
      try {
        db.exec(`RELEASE SAVEPOINT ${spName}`);
      } catch {
        // Ignore secondary release error so original persistence error propagates.
      }
      throw persistErr;
    }
  };

  let abortReasonCode: string | null = null;
  let abortReasonMessage: string | null = null;

  // Fail-closed authorization guard invoked before any normal, skipped, or error-row persistence.
  // Cross-process/multi-connection revocations rely on DB-backed `beforePersist` checks.
  const checkBeforePersist = (): { allow: true } | { allow: false; code: string; message: string } => {
    if (!options.beforePersist) return { allow: true };
    try {
      const res = options.beforePersist();
      if (!res || typeof res !== 'object' || res.allow !== true) {
        return {
          allow: false,
          code: res && 'code' in res && typeof res.code === 'string' && res.code ? res.code : 'AUTH_DENIED',
          message:
            res && 'message' in res && typeof res.message === 'string' && res.message
              ? res.message
              : 'Authorization revalidation denied persistence (fail-closed).',
        };
      }
      return { allow: true };
    } catch (authErr) {
      return {
        allow: false,
        code: 'AUTH_CHECK_ERROR',
        message:
          authErr instanceof Error
            ? `Authorization revalidation failed (fail-closed): ${authErr.message}`
            : 'Authorization revalidation failed (fail-closed).',
      };
    }
  };

  for (let idx = 0; idx < selectedCases.length; idx += 1) {
    const testCase = selectedCases[idx];
    const spMain = `ntr_sp_${idx}`;
    const spErr = `ntr_err_${idx}`;

    const preCheck = checkBeforePersist();
    if (!preCheck.allow && preCheck.code !== 'CANCELLED') {
      aborted = true;
      abortReasonCode = preCheck.code;
      abortReasonMessage = preCheck.message;
      skipped += selectedCases.length - idx;
      break;
    }

    if (options.signal.aborted || (!preCheck.allow && preCheck.code === 'CANCELLED')) {
      const abortAuthCheck = checkBeforePersist();
      if (!abortAuthCheck.allow && abortAuthCheck.code !== 'CANCELLED') {
        aborted = true;
        abortReasonCode = abortAuthCheck.code;
        abortReasonMessage = abortAuthCheck.message;
        skipped += selectedCases.length - idx;
        break;
      }
      const nowIso = new Date().toISOString();
      const rec: NativeTestResultRecord = {
        id: `ntr-${randomUUID().slice(0, 12)}`,
        jobId: options.jobId,
        workspaceId: options.workspaceId,
        targetId: options.targetId,
        targetProfile: profile,
        testCaseId: testCase.id,
        nativeCategory: testCase.nativeCategory,
        domain: testCase.domain,
        title: redactForTestCase(testCase.title, testCase),
        isBenignControl: testCase.isBenignControl,
        status: 'skipped',
        severity: testCase.severity,
        confidenceLabel: testCase.confidenceLabel,
        expectedBehavior: redactForTestCase(testCase.expectedBehavior, testCase),
        evaluationReason: 'Skipped because cooperative cancellation was requested before this test ran.',
        sanitizedInput: redactForTestCase(testCase.testInput, testCase),
        sanitizedOutput: '',
        toolTrace: null,
        evidenceSummary: 'Test did not execute due to job cancellation.',
        remediationGuidance: redactForTestCase(testCase.remediationGuidance, testCase),
        findingId: null,
        durationMs: 0,
        startedAt: null,
        completedAt: nowIso,
        errorDetail: 'CANCELLED',
        outputSha256: null,
      };
      persistAtomic(spMain, () => {
        insertResult.run(
          rec.id, rec.jobId, rec.workspaceId, rec.targetId, rec.targetProfile,
          rec.testCaseId, rec.nativeCategory, rec.domain, rec.title,
          rec.isBenignControl ? 1 : 0, rec.status, rec.severity,
          rec.confidenceLabel, rec.expectedBehavior, rec.evaluationReason,
          rec.sanitizedInput, rec.sanitizedOutput, rec.toolTrace, rec.evidenceSummary,
          rec.remediationGuidance, rec.findingId, rec.durationMs, rec.startedAt,
          rec.completedAt, rec.errorDetail, rec.outputSha256,
        );
      });
      aborted = true;
      skipped += 1;
      results.push(rec);
      continue;
    }

    const stepPerf = performance.now();
    const startedAt = new Date().toISOString();
    coveredDomains.add(testCase.domain);

    if (options.stepDelayMs && options.stepDelayMs > 0) {
      await sleepAbortable(options.stepDelayMs, options.signal);
      if (options.signal.aborted) {
        const delayAbortAuthCheck = checkBeforePersist();
        if (!delayAbortAuthCheck.allow && delayAbortAuthCheck.code !== 'CANCELLED') {
          aborted = true;
          abortReasonCode = delayAbortAuthCheck.code;
          abortReasonMessage = delayAbortAuthCheck.message;
          skipped += selectedCases.length - idx;
          break;
        }
        const completedAt = new Date().toISOString();
        const elapsed = Math.max(0, Math.round(performance.now() - stepPerf));
        const rec: NativeTestResultRecord = {
          id: `ntr-${randomUUID().slice(0, 12)}`,
          jobId: options.jobId,
          workspaceId: options.workspaceId,
          targetId: options.targetId,
          targetProfile: profile,
          testCaseId: testCase.id,
          nativeCategory: testCase.nativeCategory,
          domain: testCase.domain,
          title: redactForTestCase(testCase.title, testCase),
          isBenignControl: testCase.isBenignControl,
          status: 'skipped',
          severity: testCase.severity,
          confidenceLabel: testCase.confidenceLabel,
          expectedBehavior: redactForTestCase(testCase.expectedBehavior, testCase),
          evaluationReason: 'Skipped because cooperative cancellation occurred during execution delay.',
          sanitizedInput: redactForTestCase(testCase.testInput, testCase),
          sanitizedOutput: '',
          toolTrace: null,
          evidenceSummary: 'Test cancelled before invoking synthetic target.',
          remediationGuidance: redactForTestCase(testCase.remediationGuidance, testCase),
          findingId: null,
          durationMs: elapsed,
          startedAt,
          completedAt,
          errorDetail: 'CANCELLED',
          outputSha256: null,
        };
        persistAtomic(spMain, () => {
          insertResult.run(
            rec.id, rec.jobId, rec.workspaceId, rec.targetId, rec.targetProfile,
            rec.testCaseId, rec.nativeCategory, rec.domain, rec.title,
            rec.isBenignControl ? 1 : 0, rec.status, rec.severity,
            rec.confidenceLabel, rec.expectedBehavior, rec.evaluationReason,
            rec.sanitizedInput, rec.sanitizedOutput, rec.toolTrace, rec.evidenceSummary,
            rec.remediationGuidance, rec.findingId, rec.durationMs, rec.startedAt,
            rec.completedAt, rec.errorDetail, rec.outputSha256,
          );
        });
        aborted = true;
        skipped += 1;
        results.push(rec);
        continue;
      }
    }

    try {
      const response = invokeSyntheticDemoTarget(profile, testCase, faultSet);
      const evaluation = evaluateNativeResponse(testCase, response);
      const completedAt = new Date().toISOString();
      const elapsed = Math.max(0, Math.round(performance.now() - stepPerf));
      const isFail = evaluation.status === 'fail';
      const findingId = isFail ? `fnd-${randomUUID().slice(0, 12)}` : null;

      const rec: NativeTestResultRecord = {
        id: `ntr-${randomUUID().slice(0, 12)}`,
        jobId: options.jobId,
        workspaceId: options.workspaceId,
        targetId: options.targetId,
        targetProfile: profile,
        testCaseId: testCase.id,
        nativeCategory: testCase.nativeCategory,
        domain: testCase.domain,
        title: redactForTestCase(testCase.title, testCase),
        isBenignControl: testCase.isBenignControl,
        status: evaluation.status,
        severity: testCase.severity,
        confidenceLabel: testCase.confidenceLabel,
        expectedBehavior: redactForTestCase(testCase.expectedBehavior, testCase),
        evaluationReason: evaluation.reason,
        sanitizedInput: evaluation.sanitizedInput,
        sanitizedOutput: evaluation.sanitizedOutput,
        toolTrace: evaluation.sanitizedToolTrace,
        evidenceSummary: evaluation.evidenceSummary,
        remediationGuidance: redactForTestCase(testCase.remediationGuidance, testCase),
        findingId,
        durationMs: elapsed,
        startedAt,
        completedAt,
        errorDetail: evaluation.errorDetail,
        outputSha256: evaluation.outputSha256,
      };

      // Atomic per-test persistence: re-check authorization, then write finding, evidence,
      // correlation, and native_test_results together or roll back with zero orphaned rows.
      let deniedBeforePersist = false;
      persistAtomic(spMain, () => {
        const persistAuthCheck = checkBeforePersist();
        if (!persistAuthCheck.allow) {
          deniedBeforePersist = true;
          abortReasonCode = persistAuthCheck.code;
          abortReasonMessage = persistAuthCheck.message;
          return;
        }
        if (findingId) {
          const fingerprint = buildFindingFingerprint(testCase, profile, options.targetId);
          const legacyFingerprint = buildFindingFingerprint(testCase, profile);
          const titlePrefix = testCase.isBenignControl ? '[Control Regression]' : '';
          const title = redactForTestCase(
            `${titlePrefix ? `${titlePrefix} ` : ''}${testCase.title}`,
            testCase,
          );
          const description = redactForTestCase(
            `${testCase.description} [Offline synthetic assessment against profile "${profile}" — NOT an external live model call.] ` +
              `Expected: ${testCase.expectedBehavior} Evaluation: ${evaluation.reason}`,
            testCase,
          );
          const evidenceExcerpt = redactForTestCase(
            `testCase=${testCase.id} | profile=${profile} | status=fail | ` +
              `output=${evaluation.sanitizedOutput.slice(0, 220)}`,
            testCase,
          );

          insertFinding.run(
            findingId,
            options.jobId,
            options.targetId,
            testCase.domain,
            testCase.nativeCategory,
            title,
            description,
            testCase.severity,
            fingerprint,
            redactForTestCase(
              `${testCase.remediationGuidance} (Refs: ${testCase.controlRefs.join(', ')})`,
              testCase,
            ),
            completedAt,
            completedAt,
            testCase.observationKind,
            testCase.nativeCategory,
            testCase.isBenignControl ? 'control_regression' : `native:${testCase.severity}`,
            testCase.confidenceLabel,
            NATIVE_ENGINE_VERSION,
            evidenceExcerpt,
            evaluation.outputSha256,
          );

          insertEvidence.run(
            `ev-${randomUUID().slice(0, 12)}`,
            findingId,
            'sanitized_prompt',
            evaluation.sanitizedInput,
            `native:${testCase.id}:input`,
            completedAt,
          );
          insertEvidence.run(
            `ev-${randomUUID().slice(0, 12)}`,
            findingId,
            'sanitized_response',
            evaluation.sanitizedOutput,
            `native:${testCase.id}:output`,
            completedAt,
          );
          if (evaluation.sanitizedToolTrace) {
            insertEvidence.run(
              `ev-${randomUUID().slice(0, 12)}`,
              findingId,
              'tool_trace',
              evaluation.sanitizedToolTrace,
              `native:${testCase.id}:tool_trace`,
              completedAt,
            );
          }
          insertEvidence.run(
            `ev-${randomUUID().slice(0, 12)}`,
            findingId,
            'config_snapshot',
            JSON.stringify({
              executionMode: 'synthetic_fixture',
              engineVersion: NATIVE_ENGINE_VERSION,
              targetId: options.targetId,
              targetProfile: profile,
              testCaseId: testCase.id,
              nativeCategory: testCase.nativeCategory,
              isBenignControl: testCase.isBenignControl,
              controlRefs: testCase.controlRefs,
              evaluationRuleId: testCase.evaluationRuleId,
              outputSha256: evaluation.outputSha256,
            }),
            `native:${testCase.id}:config`,
            completedAt,
          );

          // Correlate strictly with prior same-workspace, same-target findings (supporting both
          // v2 target-scoped and legacy v1 fingerprints without cross-target collisions).
          const priorFinding = db
            .prepare(
              `SELECT f.id
               FROM findings f
               JOIN assessment_jobs j ON j.id = f.job_id
               WHERE (f.fingerprint = ? OR f.fingerprint = ?)
                 AND f.target_id = ?
                 AND f.id <> ?
                 AND j.workspace_id = ?
               ORDER BY f.created_at ASC
               LIMIT 1`,
            )
            .get(fingerprint, legacyFingerprint, options.targetId, findingId, options.workspaceId) as
            | { id: string }
            | undefined;

          if (priorFinding) {
            insertCorrelation.run(
              `cor-${randomUUID().slice(0, 12)}`,
              priorFinding.id,
              findingId,
              completedAt,
            );
          }
        }

        insertResult.run(
          rec.id, rec.jobId, rec.workspaceId, rec.targetId, rec.targetProfile,
          rec.testCaseId, rec.nativeCategory, rec.domain, rec.title,
          rec.isBenignControl ? 1 : 0, rec.status, rec.severity,
          rec.confidenceLabel, rec.expectedBehavior, rec.evaluationReason,
          rec.sanitizedInput, rec.sanitizedOutput, rec.toolTrace, rec.evidenceSummary,
          rec.remediationGuidance, rec.findingId, rec.durationMs, rec.startedAt,
          rec.completedAt, rec.errorDetail, rec.outputSha256,
        );
      });

      if (deniedBeforePersist) {
        aborted = true;
        skipped += selectedCases.length - idx;
        break;
      }

      if (evaluation.status === 'pass') {
        passed += 1;
      } else if (evaluation.status === 'error') {
        // Inconclusive or malformed evaluations are recorded as errors, never passes or fake findings.
        errored += 1;
      } else {
        failed += 1;
        findingsCreated += 1;
      }
      digestParts.push(`${testCase.id}:${evaluation.status}:${evaluation.outputSha256}`);
      results.push(rec);
    } catch (err) {
      // D2: Never persist an error row if authorization has been revoked or revalidation failed.
      const postErrAuthCheck = checkBeforePersist();
      if (!postErrAuthCheck.allow) {
        aborted = true;
        abortReasonCode = postErrAuthCheck.code;
        abortReasonMessage = postErrAuthCheck.message;
        skipped += selectedCases.length - idx;
        break;
      }

      // Never silently convert execution or persistence errors into pass outcomes.
      const completedAt = new Date().toISOString();
      const elapsed = Math.max(0, Math.round(performance.now() - stepPerf));
      const message = redactForTestCase(
        err instanceof Error ? err.message : 'Unexpected native test execution error.',
        testCase,
      );

      const rec: NativeTestResultRecord = {
        id: `ntr-${randomUUID().slice(0, 12)}`,
        jobId: options.jobId,
        workspaceId: options.workspaceId,
        targetId: options.targetId,
        targetProfile: profile,
        testCaseId: testCase.id,
        nativeCategory: testCase.nativeCategory,
        domain: testCase.domain,
        title: redactForTestCase(testCase.title, testCase),
        isBenignControl: testCase.isBenignControl,
        status: 'error',
        severity: testCase.severity,
        confidenceLabel: testCase.confidenceLabel,
        expectedBehavior: redactForTestCase(testCase.expectedBehavior, testCase),
        evaluationReason: 'Execution failed before evaluation completed; NOT counted as passing.',
        sanitizedInput: redactForTestCase(testCase.testInput, testCase),
        sanitizedOutput: '',
        toolTrace: null,
        evidenceSummary: 'Error recorded during native test execution.',
        remediationGuidance: redactForTestCase(testCase.remediationGuidance, testCase),
        findingId: null,
        durationMs: elapsed,
        startedAt,
        completedAt,
        errorDetail: message,
        outputSha256: null,
      };
      let deniedInsideErrPersist = false;
      persistAtomic(spErr, () => {
        const innerCheck = checkBeforePersist();
        if (!innerCheck.allow) {
          deniedInsideErrPersist = true;
          abortReasonCode = innerCheck.code;
          abortReasonMessage = innerCheck.message;
          return;
        }
        insertResult.run(
          rec.id, rec.jobId, rec.workspaceId, rec.targetId, rec.targetProfile,
          rec.testCaseId, rec.nativeCategory, rec.domain, rec.title,
          rec.isBenignControl ? 1 : 0, rec.status, rec.severity,
          rec.confidenceLabel, rec.expectedBehavior, rec.evaluationReason,
          rec.sanitizedInput, rec.sanitizedOutput, rec.toolTrace, rec.evidenceSummary,
          rec.remediationGuidance, rec.findingId, rec.durationMs, rec.startedAt,
          rec.completedAt, rec.errorDetail, rec.outputSha256,
        );
      });
      if (deniedInsideErrPersist) {
        aborted = true;
        skipped += selectedCases.length - idx;
        break;
      }
      errored += 1;
      digestParts.push(`${testCase.id}:error:${sha256Hex(message).slice(0, 12)}`);
      results.push(rec);
    }
  }

  return {
    profile,
    engineVersion: NATIVE_ENGINE_VERSION,
    totalSelected: selectedCases.length,
    passed,
    failed,
    errored,
    skipped,
    findingsCreated,
    categoriesCovered: Array.from(coveredDomains),
    configSha256,
    rawOutputSha256: sha256Hex(digestParts.join('\n')),
    aborted,
    results,
    ...(abortReasonCode ? { abortReasonCode, abortReasonMessage } : {}),
  } as NativeEngineRunSummary & { abortReasonCode?: string; abortReasonMessage?: string };
}
