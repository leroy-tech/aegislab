import { randomUUID } from 'node:crypto';
import { Router } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { ENGINE_DESCRIPTORS } from '../../src/data/engines';
import { listUserTables } from '../db/client';
import type { ServerConfig } from '../config';
import type { PythonGatewayClient } from '../services/gatewayClient';
import {
  appendServerAuditLog,
  cancelAssessmentJob,
  getJobById,
  JobExecutionError,
  submitAssessmentJob,
} from '../services/jobManager';
import {
  checkFindingStatusTransition,
  checkRemediationStatusTransition,
  summarizePersistedIntelligence,
} from '../../src/utils/triageLifecycle';
import {
  findingHasVerifiedLiveRetest,
  getFindingById,
  getRemediationById,
  listFindings,
  listRemediations,
  recordRemediationRetestAudit,
  remediationHasVerifiedLiveRetest,
} from '../services/remediationService';
import {
  CreateExperimentSchema,
  CreateFindingNoteSchema,
  CreateJobSchema,
  CreateRemediationSchema,
  CreateSuiteSchema,
  CreateTargetSchema,
  formatZodError,
  ReopenRemediationSchema,
  UpdateFindingStatusSchema,
  UpdateRemediationSchema,
  validateSafeExternalUrlWithDns,
} from '../validation';

export function createApiRouter(
  db: DatabaseSync,
  config: ServerConfig,
  gateway: PythonGatewayClient,
  options?: { dnsLookupFn?: Parameters<typeof validateSafeExternalUrlWithDns>[1] extends infer O ? O extends { lookupFn?: infer L } ? L : never : never },
): Router {
  const router = Router();

  router.get('/health', async (_req, res) => {
    const tables = listUserTables(db);
    const migRow = db
      .prepare('SELECT COUNT(*) AS count FROM schema_migrations')
      .get() as { count: number };
    const gatewayHealth = await gateway.checkHealth();

    res.json({
      status: 'ok',
      database: {
        engine: 'sqlite (node:sqlite)',
        pathLabel: config.sqliteDbPath.endsWith(':memory:') ? ':memory:' : 'local SQLite file',
        tableCount: tables.length,
        migrationsApplied: migRow.count,
      },
      auth: {
        configured: config.authConfigured,
        externalAssessmentsPermitted: config.externalAssessmentsPermitted,
        mode: 'local_demo_only_until_auth_configured',
      },
      pythonGateway: gatewayHealth,
      timestamp: new Date().toISOString(),
    });
  });

  router.get('/engines', async (_req, res) => {
    const gatewayHealth = await gateway.checkHealth();
    const rows = db
      .prepare('SELECT * FROM engine_registry ORDER BY CASE id WHEN \'native\' THEN 0 ELSE 1 END, id ASC')
      .all() as Array<Record<string, unknown>>;

    const descriptorMap = new Map(ENGINE_DESCRIPTORS.map((d) => [d.id, d]));

    const engines = rows.map((row) => {
      const id = String(row.id) as (typeof ENGINE_DESCRIPTORS)[number]['id'];
      const meta = descriptorMap.get(id)!;
      const isNative = id === 'native';
      return {
        ...meta,
        availability: isNative
          ? 'local_blueprint'
          : gatewayHealth.reachable
            ? 'not_connected'
            : 'not_installed',
        availabilityLabel: isNative
          ? 'Local Foundation'
          : gatewayHealth.reachable
            ? 'Gateway Reachable (Unverified)'
            : 'Not Installed',
        localStatusDetail: isNative ? meta.localStatusDetail : gatewayHealth.detail,
      };
    });

    res.json({
      engines,
      gatewayConfigured: gatewayHealth.configured,
      gatewayReachable: gatewayHealth.reachable,
    });
  });

  router.get('/targets', (_req, res) => {
    const rows = db
      .prepare('SELECT * FROM targets ORDER BY created_at DESC')
      .all() as Array<Record<string, unknown>>;

    const targets = rows.map((row) => {
      const kind = String(row.target_kind);
      const isLocalDemo = kind === 'local_demo';
      const executionPermitted = isLocalDemo || (config.authConfigured && config.externalAssessmentsPermitted);
      return {
        id: String(row.id),
        workspaceId: String(row.workspace_id),
        name: String(row.name),
        targetKind: kind,
        endpointReference: String(row.endpoint_reference),
        modelFamily: String(row.model_family),
        description: String(row.description),
        authorizationState: String(row.authorization_state),
        authorizationNotes: String(row.authorization_notes),
        executionPermitted,
        executionBlockedReason: executionPermitted
          ? null
          : 'Blocked until verified user authentication and permission checks are configured. Recorded authorization metadata alone does not permit external execution.',
        createdAt: String(row.created_at),
        updatedAt: String(row.updated_at),
      };
    });

    res.json({ targets });
  });

  function mapTargetRow(row: Record<string, unknown>) {
    const kind = String(row.target_kind);
    const isLocalDemo = kind === 'local_demo';
    const executionPermitted = isLocalDemo || (config.authConfigured && config.externalAssessmentsPermitted);
    return {
      id: String(row.id),
      workspaceId: String(row.workspace_id),
      name: String(row.name),
      targetKind: kind,
      endpointReference: String(row.endpoint_reference),
      modelFamily: String(row.model_family),
      description: String(row.description),
      authorizationState: String(row.authorization_state),
      authorizationNotes: String(row.authorization_notes),
      executionPermitted,
      executionBlockedReason: executionPermitted
        ? null
        : 'Blocked until verified user authentication and permission checks are configured. Recorded authorization metadata alone does not permit external execution.',
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  router.get('/workspaces', (_req, res) => {
    const rows = db
      .prepare('SELECT * FROM workspaces ORDER BY created_at ASC')
      .all() as Array<Record<string, unknown>>;
    res.json({
      workspaces: rows.map((row) => ({
        id: String(row.id),
        slug: String(row.slug),
        name: String(row.name),
        defaultOperatingMode: String(row.default_operating_mode),
        createdAt: String(row.created_at),
        updatedAt: String(row.updated_at),
      })),
    });
  });

  function mapSuiteRow(row: Record<string, unknown>) {
    return {
      id: String(row.id),
      workspaceId: String(row.workspace_id),
      name: String(row.name),
      moduleId: String(row.module_id),
      description: String(row.description),
      defaultEngines: JSON.parse(String(row.default_engines_json)) as string[],
      categories: JSON.parse(String(row.categories_json)) as string[],
      isDemoTemplate: Boolean(row.is_demo_template),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  router.get('/suites', (_req, res) => {
    const rows = db
      .prepare('SELECT * FROM assessment_suites ORDER BY is_demo_template ASC, updated_at DESC')
      .all() as Array<Record<string, unknown>>;
    res.json({ suites: rows.map(mapSuiteRow) });
  });

  router.post('/suites', (req, res) => {
    const parsed = CreateSuiteSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const { name, moduleId, description, defaultEngines, categories } = parsed.data;
    const uniqueEngines = Array.from(new Set(defaultEngines));
    const uniqueCategories = Array.from(new Set(categories));
    const id = `suite-${randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO assessment_suites (
         id, workspace_id, name, module_id, description, default_engines_json,
         categories_json, is_demo_template, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
    ).run(
      id,
      'ws-default',
      name,
      moduleId,
      description,
      JSON.stringify(uniqueEngines),
      JSON.stringify(uniqueCategories),
      now,
      now,
    );

    appendServerAuditLog(db, {
      actor: 'local-session',
      action: 'assessment_suite_created',
      resourceType: 'assessment_suite',
      resourceId: id,
      details: `Created suite "${name}" (${uniqueEngines.join(', ')}).`,
    });

    const created = db
      .prepare('SELECT * FROM assessment_suites WHERE id = ?')
      .get(id) as Record<string, unknown>;
    res.status(201).json({ suite: mapSuiteRow(created) });
  });

  router.delete('/suites/:id', (req, res) => {
    const existing = db
      .prepare('SELECT id, name, is_demo_template FROM assessment_suites WHERE id = ?')
      .get(req.params.id) as { id: string; name: string; is_demo_template: number } | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Assessment suite not found.', code: 'SUITE_NOT_FOUND' });
      return;
    }
    if (existing.is_demo_template === 1) {
      res.status(409).json({
        error: 'Built-in demonstration template suites cannot be deleted.',
        code: 'DEMO_SUITE_PROTECTED',
      });
      return;
    }
    db.prepare('DELETE FROM assessment_suites WHERE id = ?').run(existing.id);
    appendServerAuditLog(db, {
      actor: 'local-session',
      action: 'assessment_suite_deleted',
      resourceType: 'assessment_suite',
      resourceId: existing.id,
      details: `Deleted custom suite "${existing.name}".`,
    });
    res.json({ deleted: true, id: existing.id });
  });

  router.get('/targets/:id', (req, res) => {
    const row = db
      .prepare('SELECT * FROM targets WHERE id = ?')
      .get(req.params.id) as Record<string, unknown> | undefined;
    if (!row) {
      res.status(404).json({ error: 'Target not found.', code: 'TARGET_NOT_FOUND' });
      return;
    }
    res.json({ target: mapTargetRow(row) });
  });

  router.delete('/targets/:id', (req, res) => {
    const existing = db
      .prepare('SELECT id, name FROM targets WHERE id = ?')
      .get(req.params.id) as { id: string; name: string } | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Target not found.', code: 'TARGET_NOT_FOUND' });
      return;
    }
    if (existing.id === 'tgt-local-demo') {
      res.status(409).json({
        error: 'The built-in Local Demo Echo Target cannot be deleted.',
        code: 'DEFAULT_TARGET_PROTECTED',
      });
      return;
    }
    const jobRef = db
      .prepare('SELECT COUNT(*) AS count FROM assessment_jobs WHERE target_id = ?')
      .get(existing.id) as { count: number };
    if (jobRef.count > 0) {
      res.status(409).json({
        error: `Target "${existing.name}" is referenced by ${jobRef.count} persisted job(s) and cannot be deleted.`,
        code: 'TARGET_IN_USE',
      });
      return;
    }
    db.prepare('DELETE FROM targets WHERE id = ?').run(existing.id);
    appendServerAuditLog(db, {
      actor: 'local-session',
      action: 'target_deleted',
      resourceType: 'target',
      resourceId: existing.id,
      details: `Deleted unreferenced target "${existing.name}".`,
    });
    res.json({ deleted: true, id: existing.id });
  });

  router.post('/targets', async (req, res) => {
    const parsed = CreateTargetSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }

    const { name, targetKind, endpointReference, modelFamily, description, authorizationNotes } =
      parsed.data;

    if (targetKind === 'authorised_external') {
      const urlCheck = await validateSafeExternalUrlWithDns(endpointReference, {
        lookupFn: options?.dnsLookupFn,
      });
      if (!urlCheck.safe) {
        appendServerAuditLog(db, {
          actor: 'local-session:unauthenticated',
          action: 'target_registration_ssrf_blocked',
          resourceType: 'target',
          resourceId: 'rejected',
          details: `Rejected unsafe external target URL for "${name}": ${urlCheck.reason ?? 'blocked'}.`,
        });
        res.status(400).json({
          error: `Unsafe external endpoint URL rejected: ${urlCheck.reason ?? 'blocked address or scheme.'}`,
          code: 'UNSAFE_TARGET_URL',
        });
        return;
      }
    }

    const now = new Date().toISOString();
    const id = `tgt-${randomUUID().slice(0, 8)}`;
    const authState =
      targetKind === 'local_demo' ? 'local_demo_permitted' : 'recorded_pending_identity';

    db.prepare(
      `INSERT INTO targets (
         id, workspace_id, name, target_kind, endpoint_reference, model_family,
         description, authorization_state, authorization_notes, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      'ws-default',
      name,
      targetKind,
      endpointReference,
      modelFamily,
      description,
      authState,
      authorizationNotes,
      now,
      now,
    );

    if (targetKind === 'authorised_external') {
      db.prepare(
        `INSERT INTO target_authorizations (
           id, target_id, recorded_by, scope_summary, identity_verified, valid_from, valid_until, revoked_at, created_at
         ) VALUES (?, ?, ?, ?, 0, ?, NULL, NULL, ?)`,
      ).run(
        `auth-${randomUUID().slice(0, 8)}`,
        id,
        'unverified-local-entry',
        authorizationNotes || 'Recorded authorization metadata — identity NOT verified.',
        now,
        now,
      );
    }

    appendServerAuditLog(db, {
      actor: 'local-session:unauthenticated',
      action: 'target_registered',
      resourceType: 'target',
      resourceId: id,
      details: `Registered ${targetKind} target "${name}" (authorizationState=${authState}).`,
    });

    const executionPermitted = targetKind === 'local_demo';
    res.status(201).json({
      target: {
        id,
        workspaceId: 'ws-default',
        name,
        targetKind,
        endpointReference,
        modelFamily,
        description,
        authorizationState: authState,
        authorizationNotes,
        executionPermitted,
        executionBlockedReason: executionPermitted
          ? null
          : 'External execution remains disabled until real authentication and identity verification are configured.',
        createdAt: now,
        updatedAt: now,
      },
    });
  });

  router.get('/jobs', (_req, res) => {
    const idRows = db
      .prepare('SELECT id FROM assessment_jobs ORDER BY created_at DESC LIMIT 50')
      .all() as Array<{ id: string }>;
    const jobs = idRows.map((row) => getJobById(db, row.id)).filter(Boolean);
    res.json({ jobs });
  });

  router.get('/jobs/:id', (req, res) => {
    const job = getJobById(db, req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Job not found.', code: 'JOB_NOT_FOUND' });
      return;
    }
    res.json({ job });
  });

  router.post('/jobs', (req, res) => {
    const parsed = CreateJobSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }

    try {
      const job = submitAssessmentJob(db, config, gateway, parsed.data);
      res.status(202).json({ job });
    } catch (error) {
      if (error instanceof JobExecutionError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(500).json({ error: 'Unable to enqueue assessment job.', code: 'INTERNAL_ERROR' });
    }
  });

  router.post('/jobs/:id/cancel', async (req, res) => {
    try {
      const job = await cancelAssessmentJob(db, req.params.id, gateway);
      res.json({ job });
    } catch (error) {
      if (error instanceof JobExecutionError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(500).json({ error: 'Unable to cancel assessment job.', code: 'INTERNAL_ERROR' });
    }
  });

  router.get('/findings', (req, res) => {
    const queryStr = (key: string) =>
      typeof req.query[key] === 'string' && req.query[key].trim() ? req.query[key].trim() : undefined;
    const findings = listFindings(db, {
      q: queryStr('q'),
      severity: queryStr('severity'),
      status: queryStr('status'),
      category: queryStr('category'),
      engineId: queryStr('engineId'),
      jobId: queryStr('jobId'),
    });
    res.json({ findings });
  });

  router.get('/findings/:id', (req, res) => {
    const finding = getFindingById(db, req.params.id, {
      includeNotes: true,
      includeRemediations: true,
    });
    if (!finding) {
      res.status(404).json({ error: 'Finding not found.', code: 'FINDING_NOT_FOUND' });
      return;
    }
    res.json({ finding });
  });

  router.patch('/findings/:id', (req, res) => {
    const parsed = UpdateFindingStatusSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getFindingById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Finding not found.', code: 'FINDING_NOT_FOUND' });
      return;
    }
    const transition = checkFindingStatusTransition(existing.status, parsed.data.status, {
      hasVerifiedLiveRetest: findingHasVerifiedLiveRetest(db, existing.id),
    });
    if (!transition.allowed) {
      res.status(409).json({
        error: transition.reason ?? 'Invalid finding status transition.',
        code: transition.code ?? 'INVALID_STATUS_TRANSITION',
      });
      return;
    }
    const now = new Date().toISOString();
    db.prepare('UPDATE findings SET status = ?, updated_at = ? WHERE id = ?').run(
      parsed.data.status,
      now,
      existing.id,
    );
    appendServerAuditLog(db, {
      actor: 'local-session',
      action: 'finding_status_updated',
      resourceType: 'finding',
      resourceId: existing.id,
      details: `Transitioned status from ${existing.status} to ${parsed.data.status}.${
        parsed.data.note ? ` Note: ${parsed.data.note}` : ''
      }`,
    });
    if (parsed.data.note) {
      appendServerAuditLog(db, {
        actor: 'local-session',
        action: 'finding_investigation_note',
        resourceType: 'finding',
        resourceId: existing.id,
        details: parsed.data.note,
      });
    }
    const updated = getFindingById(db, existing.id, {
      includeNotes: true,
      includeRemediations: true,
    });
    res.json({ finding: updated });
  });

  router.post('/findings/:id/notes', (req, res) => {
    const parsed = CreateFindingNoteSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getFindingById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Finding not found.', code: 'FINDING_NOT_FOUND' });
      return;
    }
    appendServerAuditLog(db, {
      actor: parsed.data.author,
      action: 'finding_investigation_note',
      resourceType: 'finding',
      resourceId: existing.id,
      details: parsed.data.note,
    });
    const updated = getFindingById(db, existing.id, {
      includeNotes: true,
      includeRemediations: true,
    });
    res.status(201).json({
      note: updated?.investigationNotes?.[0] ?? null,
      finding: updated,
    });
  });

  router.get('/remediations', (req, res) => {
    const queryStr = (key: string) =>
      typeof req.query[key] === 'string' && req.query[key].trim() ? req.query[key].trim() : undefined;
    const remediations = listRemediations(db, {
      status: queryStr('status'),
      priority: queryStr('priority'),
      findingId: queryStr('findingId'),
      owner: queryStr('owner'),
      q: queryStr('q'),
    });
    res.json({ remediations });
  });

  router.get('/remediations/:id', (req, res) => {
    const remediation = getRemediationById(db, req.params.id, { includeDetails: true });
    if (!remediation) {
      res.status(404).json({ error: 'Remediation item not found.', code: 'REMEDIATION_NOT_FOUND' });
      return;
    }
    res.json({ remediation });
  });

  router.post('/remediations', (req, res) => {
    const parsed = CreateRemediationSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const finding = getFindingById(db, parsed.data.findingId);
    if (!finding) {
      res.status(404).json({ error: 'Referenced finding not found.', code: 'FINDING_NOT_FOUND' });
      return;
    }
    const id = `REM-${randomUUID().slice(0, 6).toUpperCase()}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO remediation_items (
         id, finding_id, owner, priority, status, due_date, mitigation_notes, created_at, updated_at
       ) VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?)`,
    ).run(
      id,
      finding.id,
      parsed.data.owner,
      parsed.data.priority,
      parsed.data.dueDate ?? null,
      parsed.data.mitigationNotes,
      now,
      now,
    );

    appendServerAuditLog(db, {
      actor: 'local-session',
      action: 'remediation_created',
      resourceType: 'remediation_item',
      resourceId: id,
      details: `Created remediation for finding ${finding.id} (owner=${parsed.data.owner}, priority=${parsed.data.priority}${
        parsed.data.dueDate ? `, due=${parsed.data.dueDate}` : ''
      }).`,
    });

    // Move finding from open/triaged into in_remediation — never auto-resolve.
    if (finding.status === 'open' || finding.status === 'triaged') {
      db.prepare('UPDATE findings SET status = ?, updated_at = ? WHERE id = ?').run(
        'in_remediation',
        now,
        finding.id,
      );
      appendServerAuditLog(db, {
        actor: 'local-session',
        action: 'finding_status_updated',
        resourceType: 'finding',
        resourceId: finding.id,
        details: `Transitioned status from ${finding.status} to in_remediation upon creating remediation ${id}.`,
      });
    }

    const created = getRemediationById(db, id, { includeDetails: true });
    res.status(201).json({ remediation: created });
  });

  router.patch('/remediations/:id', (req, res) => {
    const parsed = UpdateRemediationSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getRemediationById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Remediation item not found.', code: 'REMEDIATION_NOT_FOUND' });
      return;
    }

    const nextStatus = parsed.data.status ?? existing.status;
    if (parsed.data.status && parsed.data.status !== existing.status) {
      const transition = checkRemediationStatusTransition(existing.status, parsed.data.status, {
        hasVerifiedLiveRetest: remediationHasVerifiedLiveRetest(db, existing.id),
      });
      if (!transition.allowed) {
        res.status(409).json({
          error: transition.reason ?? 'Invalid remediation status transition.',
          code: transition.code ?? 'INVALID_STATUS_TRANSITION',
        });
        return;
      }
    }

    const nextOwner = parsed.data.owner ?? existing.owner;
    const nextPriority = parsed.data.priority ?? existing.priority;
    const nextDueDate = parsed.data.dueDate !== undefined ? parsed.data.dueDate : existing.dueDate;
    const nextNotes =
      parsed.data.mitigationNotes !== undefined
        ? parsed.data.mitigationNotes
        : existing.mitigationNotes;
    const now = new Date().toISOString();

    db.prepare(
      `UPDATE remediation_items
       SET owner = ?, priority = ?, status = ?, due_date = ?, mitigation_notes = ?, updated_at = ?
       WHERE id = ?`,
    ).run(nextOwner, nextPriority, nextStatus, nextDueDate, nextNotes, now, existing.id);

    const changedFields: string[] = [];
    if (nextOwner !== existing.owner) changedFields.push(`owner=${nextOwner}`);
    if (nextPriority !== existing.priority) changedFields.push(`priority=${nextPriority}`);
    if (nextDueDate !== existing.dueDate) changedFields.push(`dueDate=${nextDueDate ?? 'none'}`);
    if (nextNotes !== existing.mitigationNotes) changedFields.push('mitigationNotes=updated');

    if (nextStatus !== existing.status) {
      appendServerAuditLog(db, {
        actor: 'local-session',
        action: 'remediation_status_updated',
        resourceType: 'remediation_item',
        resourceId: existing.id,
        details: `Transitioned status from ${existing.status} to ${nextStatus}.${
          changedFields.length > 0 ? ` Changes: ${changedFields.join(', ')}.` : ''
        }`,
      });
    } else if (changedFields.length > 0) {
      appendServerAuditLog(db, {
        actor: 'local-session',
        action: 'remediation_updated',
        resourceType: 'remediation_item',
        resourceId: existing.id,
        details: `Updated fields: ${changedFields.join(', ')}.`,
      });
    }

    const updated = getRemediationById(db, existing.id, { includeDetails: true });
    res.json({ remediation: updated });
  });

  router.post('/remediations/:id/retest', (req, res) => {
    const existing = getRemediationById(db, req.params.id, { includeDetails: true });
    if (!existing || !existing.finding) {
      res.status(404).json({ error: 'Remediation item not found.', code: 'REMEDIATION_NOT_FOUND' });
      return;
    }
    if (existing.status !== 'awaiting_retest') {
      res.status(409).json({
        error: `Remediation must be in "Awaiting Retest" status before requesting a retest (currently "${existing.status}").`,
        code: 'INVALID_STATUS_TRANSITION',
      });
      return;
    }

    try {
      const job = submitAssessmentJob(db, config, gateway, {
        targetId: existing.finding.targetId,
        mode: 'individual',
        selectedEngines: [existing.finding.engineId],
        categories: [existing.finding.category],
        moduleId: `remediation-retest:${existing.id}`,
      });
      recordRemediationRetestAudit(
        db,
        existing.id,
        job.id,
        `Requested retest check for finding ${existing.finding.id} on engine ${existing.finding.engineId} (local orchestration only; cannot verify external fix).`,
      );
      const updated = getRemediationById(db, existing.id, { includeDetails: true });
      res.status(202).json({ job, remediation: updated });
    } catch (error) {
      if (error instanceof JobExecutionError) {
        appendServerAuditLog(db, {
          actor: 'local-session',
          action: 'remediation_retest_blocked',
          resourceType: 'remediation_item',
          resourceId: existing.id,
          details: `Retest blocked for finding ${existing.finding.id}: ${error.code} — ${error.message}`,
        });
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(500).json({ error: 'Unable to enqueue retest check.', code: 'INTERNAL_ERROR' });
    }
  });

  router.post('/remediations/:id/reopen', (req, res) => {
    const parsed = ReopenRemediationSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getRemediationById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Remediation item not found.', code: 'REMEDIATION_NOT_FOUND' });
      return;
    }
    if (existing.status !== 'awaiting_retest' && existing.status !== 'verified_closed') {
      res.status(409).json({
        error: `Only "Awaiting Retest" or "Verified Closed" remediations can be reopened (currently "${existing.status}").`,
        code: 'INVALID_STATUS_TRANSITION',
      });
      return;
    }
    const now = new Date().toISOString();
    db.prepare('UPDATE remediation_items SET status = ?, updated_at = ? WHERE id = ?').run(
      'in_progress',
      now,
      existing.id,
    );
    appendServerAuditLog(db, {
      actor: 'local-session',
      action: 'remediation_reopened',
      resourceType: 'remediation_item',
      resourceId: existing.id,
      details: `Reopened remediation from ${existing.status} to in_progress. Reason: ${parsed.data.reason}`,
    });

    const finding = getFindingById(db, existing.findingId);
    if (finding && (finding.status === 'resolved' || finding.status === 'accepted')) {
      db.prepare('UPDATE findings SET status = ?, updated_at = ? WHERE id = ?').run(
        'in_remediation',
        now,
        finding.id,
      );
      appendServerAuditLog(db, {
        actor: 'local-session',
        action: 'finding_status_updated',
        resourceType: 'finding',
        resourceId: finding.id,
        details: `Reopened finding from ${finding.status} to in_remediation with remediation ${existing.id}.`,
      });
    }

    const updated = getRemediationById(db, existing.id, { includeDetails: true });
    res.json({ remediation: updated });
  });

  router.get('/intelligence/summary', (_req, res) => {
    const findings = listFindings(db);
    const remediations = listRemediations(db);
    res.json({ summary: summarizePersistedIntelligence(findings, remediations) });
  });

  router.get('/sentinel/cases', (_req, res) => {
    const rows = db
      .prepare('SELECT * FROM sentinel_cases ORDER BY updated_at DESC')
      .all() as Array<Record<string, unknown>>;
    res.json({
      cases: rows.map((row) => ({
        id: String(row.id),
        title: String(row.title),
        severity: String(row.severity),
        status: String(row.status),
        assignee: String(row.assignee),
        sourceEngine: String(row.source_engine),
        summary: String(row.summary),
        linkedFindingId: row.linked_finding_id ? String(row.linked_finding_id) : null,
        provenance: String(row.provenance),
        timeline: JSON.parse(String(row.timeline_json)),
        updatedAt: String(row.updated_at),
      })),
    });
  });

  router.get('/research/experiments', (_req, res) => {
    const rows = db
      .prepare('SELECT * FROM research_experiments ORDER BY updated_at DESC')
      .all() as Array<Record<string, unknown>>;
    res.json({
      experiments: rows.map((row) => ({
        id: String(row.id),
        title: String(row.title),
        hypothesis: String(row.hypothesis),
        targetCategory: String(row.target_category),
        enginesPlanned: JSON.parse(String(row.engines_planned_json)),
        status: String(row.status),
        datasetRef: String(row.dataset_ref),
        provenance: String(row.provenance),
        updatedAt: String(row.updated_at),
      })),
    });
  });

  router.post('/research/experiments', (req, res) => {
    const parsed = CreateExperimentSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const id = `EXP-${randomUUID().slice(0, 6).toUpperCase()}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO research_experiments (
         id, workspace_id, title, hypothesis, target_category, engines_planned_json,
         status, dataset_ref, provenance, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'draft', ?, 'backend_persisted', ?, ?)`,
    ).run(
      id,
      'ws-default',
      parsed.data.title,
      parsed.data.hypothesis,
      parsed.data.targetCategory,
      JSON.stringify(parsed.data.enginesPlanned),
      parsed.data.datasetRef,
      now,
      now,
    );
    appendServerAuditLog(db, {
      actor: 'local-session',
      action: 'research_experiment_created',
      resourceType: 'research_experiment',
      resourceId: id,
      details: `Created experiment "${parsed.data.title}".`,
    });
    res.status(201).json({
      experiment: {
        id,
        title: parsed.data.title,
        hypothesis: parsed.data.hypothesis,
        targetCategory: parsed.data.targetCategory,
        enginesPlanned: parsed.data.enginesPlanned,
        status: 'draft',
        datasetRef: parsed.data.datasetRef,
        provenance: 'backend_persisted',
        updatedAt: now,
      },
    });
  });

  router.get('/cicd/policies', (_req, res) => {
    const rows = db
      .prepare('SELECT * FROM cicd_policies ORDER BY updated_at DESC')
      .all() as Array<Record<string, unknown>>;
    res.json({
      policies: rows.map((row) => ({
        id: String(row.id),
        name: String(row.name),
        triggerType: String(row.trigger_type),
        failSeverityThreshold: String(row.fail_severity_threshold),
        requiredEngines: JSON.parse(String(row.required_engines_json)),
        exportFormat: String(row.export_format),
        enabled: Boolean(row.enabled),
        notes: String(row.notes),
        updatedAt: String(row.updated_at),
      })),
    });
  });

  router.get('/audit', (_req, res) => {
    const rows = db
      .prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 100')
      .all() as Array<Record<string, unknown>>;
    res.json({
      logs: rows.map((row) => ({
        id: String(row.id),
        timestamp: String(row.created_at),
        actor: String(row.actor),
        action: String(row.action),
        resourceType: String(row.resource_type),
        resourceId: String(row.resource_id),
        details: String(row.details),
      })),
    });
  });

  return router;
}
