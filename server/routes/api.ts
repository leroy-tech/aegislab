import { randomUUID } from 'node:crypto';
import { Router } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { ENGINE_DESCRIPTORS } from '../../src/data/engines';
import { listUserTables } from '../db/client';
import { withWriteTransaction } from '../db/tx';
import { getAuthPostureLabel, type ServerConfig } from '../config';
import type { PythonGatewayClient } from '../services/gatewayClient';
import {
  appendServerAuditLog,
  cancelAssessmentJob,
  getJobById,
  JobExecutionError,
  normalizeRequiredWorkspaceId,
  submitAssessmentJob,
} from '../services/jobManager';
import { DEMO_TARGET_PROFILES } from '../native/demoTargets';
import { getNativeResultsForJob } from '../native/runner';
import {
  NATIVE_CATEGORIES,
  NATIVE_ENGINE_VERSION,
  NATIVE_TEST_CASES,
} from '../native/testCatalog';
import {
  buildNativeJobReport,
  compareNativeJobResults,
  ORCHESTRATION_REPORT_DISCLAIMER,
  renderReportCsv,
  renderReportMarkdown,
  SYNTHETIC_REPORT_DISCLAIMER,
} from '../native/reporting';
import {
  checkFindingStatusTransition,
  checkRemediationStatusTransition,
  summarizePersistedIntelligence,
} from '../../src/utils/triageLifecycle';
import {
  appendFindingInvestigationNote,
  findingHasVerifiedLiveRetest,
  getFindingById,
  getRemediationById,
  listFindings,
  listFindingsPage,
  listJobFindingsForReport,
  listRemediations,
  listRemediationsPage,
  recordRemediationRetestAudit,
  remediationHasVerifiedLiveRetest,
  withReadSnapshot,
} from '../services/remediationService';
import {
  buildSarifExport,
  checkResearchStatusTransition,
  checkSentinelStatusTransition,
} from '../../src/utils/operationsLifecycle';
import {
  appendResearchExperimentNote,
  appendSentinelTimelineEntry,
  computeCicdPayloadSha256,
  evaluatePolicyAgainstDatabase,
  getCicdPolicyById,
  getGovernanceControlById,
  getPhase2COperationsSummary,
  getResearchExperimentById,
  getSentinelCaseById,
  linkResearchExperimentJob,
  linkSentinelCaseFinding,
  listCicdPolicies,
  listCicdWebhookEvents,
  listGovernanceControls,
  listResearchExperiments,
  listSentinelCases,
  recordCicdEventAtomic,
  WorkspaceInvariantError,
} from '../services/operationsService';
import {
  AuthServiceError,
  createDevLocalSession,
  createSession,
  getAuthStatusSnapshot,
  listUsers,
  removeWorkspaceMembership,
  resolveOidcUser,
  revokeSession,
  rotateSession,
  setUserDisabled,
  setWorkspaceMembershipRole,
  switchSessionWorkspace,
  updateUserRole,
} from '../services/authService';
import {
  completeOidcCallback,
  OIDC_BINDING_COOKIE_NAME,
  OidcError,
  startOidcLoginTransaction,
} from '../services/oidcService';
import {
  approveTargetAuthorization,
  createTargetAuthorizationRecord,
  evaluateTargetExecutionAuthorization,
  getLatestTargetAuthorization,
  getTargetAuthorizationById,
  listTargetAuthorizations,
  revokeTargetAuthorization,
  TargetAuthError,
} from '../services/targetAuthService';
import {
  assertWorkspaceAccess,
  attachAuthContext,
  buildClearOidcBindingCookieHeader,
  buildClearSessionCookieHeader,
  buildOidcBindingCookieHeader,
  buildSessionCookieHeader,
  createAuthRateLimiter,
  getActorLabel,
  getActorUserId,
  getAuthorizedWorkspaceIds,
  parseCookies,
  requireAuth,
  requirePermission,
  resolveCreationWorkspaceId,
} from '../middleware/authRbac';
import {
  SignedWebhookPayloadSchema,
  verifyWebhookRequest,
  WEBHOOK_IDEMPOTENCY_HEADER,
  WEBHOOK_SIGNATURE_HEADER,
  WEBHOOK_TIMESTAMP_HEADER,
} from '../services/webhookSecurity';
import {
  AppendSentinelTimelineSchema,
  CreateCicdPolicySchema,
  CreateExperimentNoteSchema,
  CreateExperimentSchema,
  CreateFindingNoteSchema,
  CreateGovernanceControlSchema,
  CreateGovernanceEvidenceLinkSchema,
  CreateJobSchema,
  CreateRemediationSchema,
  CreateSentinelCaseSchema,
  CreateSuiteSchema,
  CreateTargetAuthorizationSchema,
  AssessmentComparisonModeSchema,
  ReportFormatSchema,
  RetestJobSchema,
  CreateTargetSchema,
  CreateWorkspaceSchema,
  DevSessionSchema,
  formatZodError,
  LinkExperimentJobSchema,
  LinkSentinelFindingSchema,
  LocalCicdEventSchema,
  ReopenRemediationSchema,
  RevokeTargetAuthorizationSchema,
  SwitchWorkspaceSchema,
  UpdateCicdPolicySchema,
  UpdateExperimentSchema,
  UpdateFindingStatusSchema,
  UpdateGovernanceControlSchema,
  UpdateRemediationSchema,
  UpdateSentinelCaseSchema,
  UpdateUserDisabledSchema,
  UpdateUserRoleSchema,
  validateSafeExternalUrlWithDns,
} from '../validation';

export function createApiRouter(
  db: DatabaseSync,
  config: ServerConfig,
  gateway: PythonGatewayClient,
  options?: { dnsLookupFn?: Parameters<typeof validateSafeExternalUrlWithDns>[1] extends infer O ? O extends { lookupFn?: infer L } ? L : never : never },
): Router {
  const router = Router();

  // Ensure nosniff is consistently applied to every API response (including errors
  // and standalone router mounts outside server.ts).
  router.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });

  // Resolve cookie/Bearer session and validate Origin/CSRF on cookie mutations.
  router.use(attachAuthContext(db, config));

  router.get('/health', async (_req, res) => {
    const tables = listUserTables(db);
    const migRow = db
      .prepare('SELECT COUNT(*) AS count FROM schema_migrations')
      .get() as { count: number };
    const fkIssues = db.prepare('PRAGMA foreign_key_check').all() as Array<unknown>;
    const gatewayHealth = await gateway.checkHealth();

    res.json({
      status: 'ok',
      database: {
        engine: 'sqlite (node:sqlite)',
        pathLabel: config.sqliteDbPath.endsWith(':memory:') ? ':memory:' : 'local SQLite file',
        tableCount: tables.length,
        migrationsApplied: migRow.count,
        foreignKeysOk: fkIssues.length === 0,
      },
      auth: {
        configured: config.authConfigured,
        enforced: config.authEnforced,
        oidcConfigured: config.oidc.configured,
        oidcPartialConfigured: config.oidcPartialConfigured,
        devAuthEnabled: config.devAuthEnabled,
        trustProxyEnabled: Boolean(config.trustProxy),
        externalAssessmentsPermitted: config.externalAssessmentsPermitted,
        mode: getAuthPostureLabel(config),
      },
      webhook: {
        enabled: config.webhook.enabled,
        configured: config.webhook.configured,
        invalidConfig: Boolean(config.webhookInvalidConfigReason),
        maxSkewSeconds: config.webhook.maxSkewSeconds,
        maxPayloadBytes: config.webhook.maxPayloadBytes,
      },
      pythonGateway: gatewayHealth,
      timestamp: new Date().toISOString(),
    });
  });

  // ---------- Authentication & RBAC ----------

  const makeAuthRateLimiter = (keyPrefix: string) =>
    createAuthRateLimiter({
      maxRequests: config.authRateLimitMax ?? 30,
      windowMs: config.authRateLimitWindowMs ?? 60_000,
      keyPrefix,
      trustProxy: config.trustProxy,
    });
  const oidcLoginRateLimiter = makeAuthRateLimiter('auth-oidc-login');
  const oidcCallbackRateLimiter = makeAuthRateLimiter('auth-oidc-callback');
  const devSessionRateLimiter = makeAuthRateLimiter('auth-dev-session');
  const switchWorkspaceRateLimiter = makeAuthRateLimiter('auth-switch-workspace');
  const rotateSessionRateLimiter = makeAuthRateLimiter('auth-rotate-session');
  const logoutRateLimiter = makeAuthRateLimiter('auth-logout');

  router.get('/auth/status', (req, res) => {
    res.json({
      ...getAuthStatusSnapshot(config, {
        authenticated: req.auth.authenticated,
        user: req.auth.user,
        session: req.auth.session,
        activeWorkspaceId: req.auth.activeWorkspaceId,
      }),
      sessionIdleTimeoutMinutes: config.sessionIdleTimeoutMinutes,
      sessionExpiresAt: req.auth.session?.expiresAt ?? null,
    });
  });

  router.get('/auth/me', requireAuth(db), (req, res) => {
    res.json({
      ...getAuthStatusSnapshot(config, {
        authenticated: req.auth.authenticated,
        user: req.auth.user,
        session: req.auth.session,
        activeWorkspaceId: req.auth.activeWorkspaceId,
      }),
      sessionIdleTimeoutMinutes: config.sessionIdleTimeoutMinutes,
      sessionExpiresAt: req.auth.session?.expiresAt ?? null,
    });
  });

  router.get('/auth/oidc/login', oidcLoginRateLimiter, async (req, res) => {
    if (!config.oidc.configured) {
      res.status(503).json({
        error:
          'OIDC identity provider is not configured. Supply OIDC_ISSUER_URL, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, and OIDC_REDIRECT_URI.',
        code: 'OIDC_NOT_CONFIGURED',
      });
      return;
    }
    const returnTo = typeof req.query.returnTo === 'string' ? req.query.returnTo : '/';
    try {
      const tx = await startOidcLoginTransaction(
        db,
        config,
        { returnTo },
        { lookupFn: options?.dnsLookupFn },
      );
      res.setHeader('Set-Cookie', buildOidcBindingCookieHeader(tx.browserBindingToken, req, config));
      if (req.query.redirect === 'true') {
        res.redirect(302, tx.authorizationUrl);
        return;
      }
      res.json({
        authorizationEndpoint: tx.authorizationUrl,
        codeChallengeMethod: 'S256',
        expiresAt: tx.expiresAt,
      });
    } catch (error) {
      if (error instanceof OidcError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(502).json({
        error: 'Unable to initiate OIDC authentication flow.',
        code: 'OIDC_INIT_FAILED',
      });
    }
  });

  router.get('/auth/oidc/callback', oidcCallbackRateLimiter, async (req, res) => {
    res.setHeader('Set-Cookie', buildClearOidcBindingCookieHeader(req, config));
    const cookies = parseCookies(req.headers.cookie);
    const bindingToken = cookies.get(OIDC_BINDING_COOKIE_NAME) ?? null;

    try {
      const { identity, returnTo } = await completeOidcCallback(
        db,
        config,
        {
          code: typeof req.query.code === 'string' ? req.query.code : null,
          state: typeof req.query.state === 'string' ? req.query.state : null,
          error: typeof req.query.error === 'string' ? req.query.error : null,
          browserBindingToken: bindingToken,
        },
        { lookupFn: options?.dnsLookupFn },
      );

      const user = resolveOidcUser(db, identity);
      if (user.globalRole !== 'platform_admin' && user.workspaceIds.length === 0) {
        res.status(403).json({
          error:
            'Your verified account does not yet hold membership in any workspace. Ask a platform administrator to assign workspace access.',
          code: 'WORKSPACE_MEMBERSHIP_REQUIRED',
        });
        return;
      }

      const activeWorkspaceId =
        user.workspaceIds[0] ??
        (
          db.prepare('SELECT id FROM workspaces ORDER BY created_at ASC LIMIT 1').get() as
            | { id: string }
            | undefined
        )?.id;
      if (!activeWorkspaceId) {
        res.status(403).json({
          error: 'No active workspace is available for this account.',
          code: 'WORKSPACE_FORBIDDEN',
        });
        return;
      }

      // Atomically rotate any existing session on login so a failed createSession never logs out the user.
      const created = withWriteTransaction(db, () => {
        const prevSession = req.auth.session;
        if (prevSession) {
          revokeSession(db, prevSession.id, `${user.globalRole}:${user.id}`, 'reauthenticated');
        }
        return createSession(db, config, {
          userId: user.id,
          activeWorkspaceId,
          authProvider: 'oidc',
          rotatedFromSessionId: prevSession?.id ?? null,
          ipAddress: req.ip ?? null,
          userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null,
        });
      });

      res.setHeader('Set-Cookie', [
        buildClearOidcBindingCookieHeader(req, config),
        buildSessionCookieHeader(created.rawToken, req, config),
      ]);

      if (typeof req.headers.accept === 'string' && req.headers.accept.includes('text/html')) {
        res.redirect(302, returnTo);
        return;
      }
      res.status(200).json({
        ...getAuthStatusSnapshot(config, {
          authenticated: true,
          user: created.user,
          session: created.session,
          activeWorkspaceId: created.session.activeWorkspaceId,
        }),
        sessionIdleTimeoutMinutes: config.sessionIdleTimeoutMinutes,
        sessionExpiresAt: created.session.expiresAt,
        returnTo,
      });
    } catch (error) {
      if (error instanceof OidcError || error instanceof AuthServiceError) {
        appendServerAuditLog(db, {
          workspaceId: null,
          actor: 'system:oidc-flow',
          action: 'oidc_callback_rejected',
          resourceType: 'oidc_transaction',
          resourceId: error.code,
          details: `Rejected OIDC callback (${error.code}).`,
        });
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(500).json({
        error: 'Unable to complete OIDC authentication callback.',
        code: 'OIDC_CALLBACK_FAILED',
      });
    }
  });

  router.post('/auth/dev-session', devSessionRateLimiter, (req, res) => {
    if (config.isProduction || !config.devAuthEnabled) {
      res.status(403).json({
        error:
          'Development-only local sessions are disabled. Configure a real OIDC identity provider.',
        code: 'DEV_AUTH_DISABLED',
      });
      return;
    }
    const parsed = DevSessionSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    try {
      const created = withWriteTransaction(db, () => {
        const nextSession = createDevLocalSession(db, config, parsed.data);
        if (req.auth.session) {
          revokeSession(
            db,
            req.auth.session.id,
            `${nextSession.user.globalRole}:${nextSession.user.id}`,
            'reauthenticated',
          );
        }
        return nextSession;
      });
      res.setHeader('Set-Cookie', buildSessionCookieHeader(created.rawToken, req, config));
      res.status(201).json({
        ...getAuthStatusSnapshot(config, {
          authenticated: true,
          user: created.user,
          session: created.session,
          activeWorkspaceId: created.session.activeWorkspaceId,
        }),
        sessionIdleTimeoutMinutes: config.sessionIdleTimeoutMinutes,
        sessionExpiresAt: created.session.expiresAt,
      });
    } catch (error) {
      if (error instanceof AuthServiceError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(500).json({ error: 'Unable to create local dev session.', code: 'INTERNAL_ERROR' });
    }
  });

  router.post('/auth/switch-workspace', switchWorkspaceRateLimiter, requireAuth(db), (req, res) => {
    const parsed = SwitchWorkspaceSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    try {
      const rotated = switchSessionWorkspace(db, config, {
        session: req.auth.session!,
        user: req.auth.user!,
        workspaceId: parsed.data.workspaceId,
        ipAddress: req.ip ?? null,
        userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null,
      });
      res.setHeader('Set-Cookie', buildSessionCookieHeader(rotated.rawToken, req, config));
      res.json({
        ...getAuthStatusSnapshot(config, {
          authenticated: true,
          user: rotated.user,
          session: rotated.session,
          activeWorkspaceId: rotated.session.activeWorkspaceId,
        }),
        sessionIdleTimeoutMinutes: config.sessionIdleTimeoutMinutes,
        sessionExpiresAt: rotated.session.expiresAt,
      });
    } catch (error) {
      if (error instanceof AuthServiceError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(500).json({ error: 'Unable to switch workspace.', code: 'INTERNAL_ERROR' });
    }
  });

  router.post('/auth/rotate-session', rotateSessionRateLimiter, requireAuth(db), (req, res) => {
    try {
      const rotated = rotateSession(db, config, {
        previousSession: req.auth.session!,
        ipAddress: req.ip ?? null,
        userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null,
        actorLabel: getActorLabel(req),
      });
      res.setHeader('Set-Cookie', buildSessionCookieHeader(rotated.rawToken, req, config));
      res.json({
        ...getAuthStatusSnapshot(config, {
          authenticated: true,
          user: rotated.user,
          session: rotated.session,
          activeWorkspaceId: rotated.session.activeWorkspaceId,
        }),
        sessionIdleTimeoutMinutes: config.sessionIdleTimeoutMinutes,
        sessionExpiresAt: rotated.session.expiresAt,
      });
    } catch (error) {
      if (error instanceof AuthServiceError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(500).json({ error: 'Unable to rotate session.', code: 'INTERNAL_ERROR' });
    }
  });

  router.post('/auth/logout', logoutRateLimiter, (req, res) => {
    if (req.auth.session) {
      revokeSession(db, req.auth.session.id, getActorLabel(req));
    }
    res.setHeader('Set-Cookie', buildClearSessionCookieHeader(req, config));
    res.json({ loggedOut: true });
  });

  router.get(
    '/auth/users',
    requirePermission(db, config, 'users:admin', { alwaysRequireAuth: true }),
    (_req, res) => {
      res.json({ users: listUsers(db) });
    },
  );

  router.patch(
    '/auth/users/:id/disabled',
    requirePermission(db, config, 'users:admin', { alwaysRequireAuth: true }),
    (req, res) => {
      const parsed = UpdateUserDisabledSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
        return;
      }
      try {
        const updated = setUserDisabled(db, {
          actorUser: req.auth.user!,
          targetUserId: req.params.id,
          disabled: parsed.data.disabled,
        });
        res.json({ user: updated });
      } catch (error) {
        if (error instanceof AuthServiceError) {
          res.status(error.status).json({ error: error.message, code: error.code });
          return;
        }
        res.status(500).json({ error: 'Unable to update user status.', code: 'INTERNAL_ERROR' });
      }
    },
  );

  router.patch(
    '/auth/users/:id/role',
    requirePermission(db, config, 'users:admin', { alwaysRequireAuth: true }),
    (req, res) => {
      const parsed = UpdateUserRoleSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
        return;
      }
      try {
        const updated = updateUserRole(db, {
          actorUser: req.auth.user!,
          targetUserId: req.params.id,
          nextRole: parsed.data.role,
        });
        res.json({ user: updated });
      } catch (error) {
        if (error instanceof AuthServiceError) {
          res.status(error.status).json({ error: error.message, code: error.code });
          return;
        }
        res.status(500).json({ error: 'Unable to update user role.', code: 'INTERNAL_ERROR' });
      }
    },
  );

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

  router.get('/targets', requirePermission(db, config, 'targets:read'), (req, res) => {
    const allowedWs = getAuthorizedWorkspaceIds(req, config, 'targets:read');
    let rows: Array<Record<string, unknown>>;
    if (Array.isArray(allowedWs)) {
      if (allowedWs.length === 0) {
        res.json({ targets: [] });
        return;
      }
      const placeholders = allowedWs.map(() => '?').join(', ');
      rows = db
        .prepare(`SELECT * FROM targets WHERE workspace_id IN (${placeholders}) ORDER BY created_at DESC`)
        .all(...allowedWs) as Array<Record<string, unknown>>;
    } else {
      rows = db
        .prepare('SELECT * FROM targets ORDER BY created_at DESC')
        .all() as Array<Record<string, unknown>>;
    }

    res.json({ targets: rows.map(mapTargetRow) });
  });

  function mapTargetRow(row: Record<string, unknown>) {
    const id = String(row.id);
    const workspaceId = String(row.workspace_id);
    const kind = String(row.target_kind);
    const latestAuthorization = getLatestTargetAuthorization(db, id, workspaceId);
    const decision = evaluateTargetExecutionAuthorization(db, config, {
      targetId: id,
      workspaceId,
      selectedEngines: ['native'],
    });
    return {
      id,
      workspaceId,
      name: String(row.name),
      targetKind: kind,
      endpointReference: String(row.endpoint_reference),
      modelFamily: String(row.model_family),
      description: String(row.description),
      authorizationState: String(row.authorization_state),
      authorizationNotes: String(row.authorization_notes),
      executionPermitted: decision.allowed,
      executionBlockedReason: decision.allowed ? null : decision.message,
      latestAuthorization,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  router.get('/workspaces', requirePermission(db, config, 'targets:read'), (req, res) => {
    const rows = db
      .prepare('SELECT * FROM workspaces ORDER BY created_at ASC')
      .all() as Array<Record<string, unknown>>;
    const filtered =
      req.auth.authenticated && req.auth.user && req.auth.user.globalRole !== 'platform_admin'
        ? rows.filter((row) => req.auth.user!.workspaceIds.includes(String(row.id)))
        : rows;
    res.json({
      workspaces: filtered.map((row) => ({
        id: String(row.id),
        slug: String(row.slug),
        name: String(row.name),
        defaultOperatingMode: String(row.default_operating_mode),
        createdAt: String(row.created_at),
        updatedAt: String(row.updated_at),
      })),
    });
  });

  router.post(
    '/workspaces',
    requirePermission(db, config, 'workspaces:admin', { alwaysRequireAuth: true }),
    (req, res) => {
      const parsed = CreateWorkspaceSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
        return;
      }
      const dup = db
        .prepare('SELECT id FROM workspaces WHERE slug = ?')
        .get(parsed.data.slug) as { id: string } | undefined;
      if (dup) {
        res.status(409).json({
          error: `Workspace slug "${parsed.data.slug}" already exists.`,
          code: 'DUPLICATE_WORKSPACE',
        });
        return;
      }
      const id = `ws-${randomUUID().slice(0, 8)}`;
      const now = new Date().toISOString();
      db.prepare(
        `INSERT INTO workspaces (id, slug, name, default_operating_mode, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      ).run(id, parsed.data.slug, parsed.data.name, parsed.data.defaultOperatingMode, now, now);
      appendServerAuditLog(db, {
        workspaceId: id,
        actor: getActorLabel(req),
        action: 'workspace_created',
        resourceType: 'workspace',
        resourceId: id,
        details: `Created workspace "${parsed.data.name}" (${parsed.data.slug}).`,
      });
      res.status(201).json({
        workspace: {
          id,
          slug: parsed.data.slug,
          name: parsed.data.name,
          defaultOperatingMode: parsed.data.defaultOperatingMode,
          createdAt: now,
          updatedAt: now,
        },
      });
    },
  );

  router.patch(
    '/workspaces/:id/members/:userId',
    requirePermission(db, config, 'users:admin', { alwaysRequireAuth: true }),
    (req, res) => {
      const parsed = UpdateUserRoleSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
        return;
      }
      const ws = db
        .prepare('SELECT id FROM workspaces WHERE id = ?')
        .get(req.params.id) as { id: string } | undefined;
      if (!ws) {
        res.status(404).json({ error: 'Workspace not found.', code: 'WORKSPACE_NOT_FOUND' });
        return;
      }
      try {
        const updated = setWorkspaceMembershipRole(db, {
          actorUser: req.auth.user!,
          workspaceId: ws.id,
          targetUserId: req.params.userId,
          role: parsed.data.role,
        });
        res.json({ user: updated });
      } catch (error) {
        if (error instanceof AuthServiceError) {
          res.status(error.status).json({ error: error.message, code: error.code });
          return;
        }
        res.status(500).json({ error: 'Unable to update workspace membership.', code: 'INTERNAL_ERROR' });
      }
    },
  );

  router.delete(
    '/workspaces/:id/members/:userId',
    requirePermission(db, config, 'users:admin', { alwaysRequireAuth: true }),
    (req, res) => {
      const ws = db
        .prepare('SELECT id FROM workspaces WHERE id = ?')
        .get(req.params.id) as { id: string } | undefined;
      if (!ws) {
        res.status(404).json({ error: 'Workspace not found.', code: 'WORKSPACE_NOT_FOUND' });
        return;
      }
      try {
        const updated = removeWorkspaceMembership(db, {
          actorUser: req.auth.user!,
          workspaceId: ws.id,
          targetUserId: req.params.userId,
        });
        res.json({ user: updated });
      } catch (error) {
        if (error instanceof AuthServiceError) {
          res.status(error.status).json({ error: error.message, code: error.code });
          return;
        }
        res.status(500).json({ error: 'Unable to remove workspace membership.', code: 'INTERNAL_ERROR' });
      }
    },
  );

  // ---------- Target Authorization Lifecycle ----------

  router.get('/targets/:id/authorizations', requirePermission(db, config, 'targets:read'), (req, res) => {
    const targetRow = db
      .prepare('SELECT id, workspace_id FROM targets WHERE id = ?')
      .get(req.params.id) as { id: string; workspace_id: string } | undefined;
    if (!targetRow) {
      res.status(404).json({ error: 'Target not found.', code: 'TARGET_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, targetRow.workspace_id, 'targets:read')) {
      return;
    }
    res.json({
      authorizations: listTargetAuthorizations(db, {
        targetId: targetRow.id,
        workspaceIds: [targetRow.workspace_id],
      }),
    });
  });

  router.post('/targets/:id/authorizations', requirePermission(db, config, 'targets:manage'), (req, res) => {
    const parsed = CreateTargetAuthorizationSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const targetRow = db
      .prepare('SELECT id, workspace_id FROM targets WHERE id = ?')
      .get(req.params.id) as { id: string; workspace_id: string } | undefined;
    if (!targetRow) {
      res.status(404).json({ error: 'Target not found.', code: 'TARGET_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, targetRow.workspace_id, 'targets:manage')) {
      return;
    }
    try {
      const record = createTargetAuthorizationRecord(db, {
        targetId: targetRow.id,
        workspaceId: targetRow.workspace_id,
        actorLabel: getActorLabel(req),
        actorUserId: getActorUserId(req),
        scopeSummary: parsed.data.scopeSummary,
        authorizationBasis: parsed.data.authorizationBasis,
        evidenceReference: parsed.data.evidenceReference,
        permittedEngines: parsed.data.permittedEngines,
        permittedCategories: parsed.data.permittedCategories,
        validFrom: parsed.data.validFrom,
        validUntil: parsed.data.validUntil,
      });
      res.status(201).json({ authorization: record });
    } catch (error) {
      if (error instanceof TargetAuthError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(500).json({ error: 'Unable to record target authorization.', code: 'INTERNAL_ERROR' });
    }
  });

  router.post(
    '/target-authorizations/:authId/approve',
    requirePermission(db, config, 'targets:manage', { alwaysRequireAuth: true }),
    (req, res) => {
      const existing = getTargetAuthorizationById(db, req.params.authId);
      if (!existing) {
        res.status(404).json({ error: 'Target authorization record not found.', code: 'TARGET_AUTH_NOT_FOUND' });
        return;
      }
      if (!assertWorkspaceAccess(db, config, req, res, existing.workspaceId, 'targets:manage')) {
        return;
      }
      try {
        const approved = approveTargetAuthorization(db, config, {
          authId: existing.id,
          actorUser: req.auth.user!,
          authProvider: req.auth.session!.authProvider,
          workspaceId: existing.workspaceId,
        });
        res.json({ authorization: approved });
      } catch (error) {
        if (error instanceof TargetAuthError) {
          res.status(error.status).json({ error: error.message, code: error.code });
          return;
        }
        res.status(500).json({ error: 'Unable to approve target authorization.', code: 'INTERNAL_ERROR' });
      }
    },
  );

  router.post(
    '/target-authorizations/:authId/revoke',
    requirePermission(db, config, 'targets:manage', { alwaysRequireAuth: true }),
    (req, res) => {
      const parsed = RevokeTargetAuthorizationSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
        return;
      }
      const existing = getTargetAuthorizationById(db, req.params.authId);
      if (!existing) {
        res.status(404).json({ error: 'Target authorization record not found.', code: 'TARGET_AUTH_NOT_FOUND' });
        return;
      }
      if (!assertWorkspaceAccess(db, config, req, res, existing.workspaceId, 'targets:manage')) {
        return;
      }
      try {
        const revoked = revokeTargetAuthorization(db, {
          authId: existing.id,
          actorLabel: getActorLabel(req),
          actorUserId: getActorUserId(req),
          workspaceId: existing.workspaceId,
          reason: parsed.data.reason,
        });
        res.json({ authorization: revoked });
      } catch (error) {
        if (error instanceof TargetAuthError) {
          res.status(error.status).json({ error: error.message, code: error.code });
          return;
        }
        res.status(500).json({ error: 'Unable to revoke target authorization.', code: 'INTERNAL_ERROR' });
      }
    },
  );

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

  router.get('/suites', requirePermission(db, config, 'assessments:read'), (req, res) => {
    const allowedWs = getAuthorizedWorkspaceIds(req, config, 'assessments:read');
    let rows: Array<Record<string, unknown>>;
    if (Array.isArray(allowedWs)) {
      if (allowedWs.length === 0) {
        res.json({ suites: [] });
        return;
      }
      const placeholders = allowedWs.map(() => '?').join(', ');
      rows = db
        .prepare(
          `SELECT * FROM assessment_suites WHERE workspace_id IN (${placeholders}) ORDER BY is_demo_template ASC, updated_at DESC`,
        )
        .all(...allowedWs) as Array<Record<string, unknown>>;
    } else {
      rows = db
        .prepare('SELECT * FROM assessment_suites ORDER BY is_demo_template ASC, updated_at DESC')
        .all() as Array<Record<string, unknown>>;
    }
    res.json({ suites: rows.map(mapSuiteRow) });
  });

  router.post('/suites', requirePermission(db, config, 'assessments:create'), (req, res) => {
    const parsed = CreateSuiteSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const workspaceId = resolveCreationWorkspaceId(
      db,
      config,
      req,
      res,
      'assessments:create',
      parsed.data.workspaceId,
    );
    if (!workspaceId) return;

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
      workspaceId,
      name,
      moduleId,
      description,
      JSON.stringify(uniqueEngines),
      JSON.stringify(uniqueCategories),
      now,
      now,
    );

    appendServerAuditLog(db, {
      workspaceId,
      actor: getActorLabel(req),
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

  router.delete('/suites/:id', requirePermission(db, config, 'assessments:create'), (req, res) => {
    const existing = db
      .prepare('SELECT id, workspace_id, name, is_demo_template FROM assessment_suites WHERE id = ?')
      .get(req.params.id) as
      | { id: string; workspace_id: string; name: string; is_demo_template: number }
      | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Assessment suite not found.', code: 'SUITE_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, existing.workspace_id, 'assessments:create')) {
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
      workspaceId: existing.workspace_id,
      actor: getActorLabel(req),
      action: 'assessment_suite_deleted',
      resourceType: 'assessment_suite',
      resourceId: existing.id,
      details: `Deleted custom suite "${existing.name}".`,
    });
    res.json({ deleted: true, id: existing.id });
  });

  router.get('/targets/:id', requirePermission(db, config, 'targets:read'), (req, res) => {
    const row = db
      .prepare('SELECT * FROM targets WHERE id = ?')
      .get(req.params.id) as Record<string, unknown> | undefined;
    if (!row) {
      res.status(404).json({ error: 'Target not found.', code: 'TARGET_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, String(row.workspace_id), 'targets:read')) {
      return;
    }
    res.json({ target: mapTargetRow(row) });
  });

  router.delete('/targets/:id', requirePermission(db, config, 'targets:manage'), (req, res) => {
    const existing = db
      .prepare('SELECT id, workspace_id, name FROM targets WHERE id = ?')
      .get(req.params.id) as { id: string; workspace_id: string; name: string } | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Target not found.', code: 'TARGET_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, existing.workspace_id, 'targets:manage')) {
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
      workspaceId: existing.workspace_id,
      actor: getActorLabel(req),
      action: 'target_deleted',
      resourceType: 'target',
      resourceId: existing.id,
      details: `Deleted unreferenced target "${existing.name}".`,
    });
    res.json({ deleted: true, id: existing.id });
  });

  router.post('/targets', requirePermission(db, config, 'targets:manage'), async (req, res) => {
    const parsed = CreateTargetSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const workspaceId = resolveCreationWorkspaceId(
      db,
      config,
      req,
      res,
      'targets:manage',
      parsed.data.workspaceId,
    );
    if (!workspaceId) return;

    const { name, targetKind, endpointReference, modelFamily, description, authorizationNotes } =
      parsed.data;

    if (targetKind === 'authorised_external') {
      const urlCheck = await validateSafeExternalUrlWithDns(endpointReference, {
        lookupFn: options?.dnsLookupFn,
      });
      if (!urlCheck.safe) {
        appendServerAuditLog(db, {
          workspaceId,
          actor: getActorLabel(req),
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
      targetKind === 'local_demo'
        ? 'local_demo_permitted'
        : targetKind === 'blocked'
          ? 'blocked'
          : 'recorded_pending_identity';

    const actorLabel = getActorLabel(req);
    const actorUserId = getActorUserId(req);
    const targetRow = withWriteTransaction(db, () => {
      db.prepare(
        `INSERT INTO targets (
           id, workspace_id, name, target_kind, endpoint_reference, model_family,
           description, authorization_state, authorization_notes, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        id,
        workspaceId,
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

      if (targetKind !== 'local_demo') {
        const authStatus = targetKind === 'blocked' ? 'blocked' : 'pending';
        db.prepare(
          `INSERT INTO target_authorizations (
             id, target_id, workspace_id, recorded_by, authorizing_user_id, target_classification,
             authorization_status, scope_summary, authorization_basis, evidence_reference,
             permitted_engines_json, permitted_categories_json, identity_verified,
             valid_from, valid_until, approved_at, revoked_at, revoked_by, revocation_reason,
             audit_provenance_json, created_at, updated_at
           ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, '', '', '["native"]', '[]', 0, ?, NULL, NULL, NULL, NULL, NULL, ?, ?, ?)`,
        ).run(
          `auth-${randomUUID().slice(0, 8)}`,
          id,
          workspaceId,
          actorLabel,
          targetKind,
          authStatus,
          authorizationNotes ||
            (targetKind === 'blocked'
              ? 'Target explicitly classified as blocked.'
              : 'Recorded authorization metadata — approval and identity verification required.'),
          now,
          JSON.stringify({ createdBy: actorLabel, createdByUserId: actorUserId, stage: '4b.1.1' }),
          now,
          now,
        );
      }

      appendServerAuditLog(db, {
        workspaceId,
        actor: actorLabel,
        action: 'target_registered',
        resourceType: 'target',
        resourceId: id,
        details: `Registered ${targetKind} target "${name}" (authorizationState=${authState}).`,
      });

      return db.prepare('SELECT * FROM targets WHERE id = ?').get(id) as Record<string, unknown>;
    });
    res.status(201).json({ target: mapTargetRow(targetRow) });
  });

  router.get('/jobs', requirePermission(db, config, 'assessments:read'), (req, res) => {
    const allowedWs = getAuthorizedWorkspaceIds(req, config, 'assessments:read');
    let idRows: Array<{ id: string }>;
    if (Array.isArray(allowedWs)) {
      if (allowedWs.length === 0) {
        res.json({ jobs: [] });
        return;
      }
      const placeholders = allowedWs.map(() => '?').join(', ');
      idRows = db
        .prepare(
          `SELECT id FROM assessment_jobs WHERE workspace_id IN (${placeholders}) ORDER BY created_at DESC LIMIT 50`,
        )
        .all(...allowedWs) as Array<{ id: string }>;
    } else {
      idRows = db
        .prepare('SELECT id FROM assessment_jobs ORDER BY created_at DESC LIMIT 50')
        .all() as Array<{ id: string }>;
    }
    const jobs = idRows.map((row) => getJobById(db, row.id)).filter(Boolean);
    res.json({ jobs });
  });

  router.get('/jobs/:id', requirePermission(db, config, 'assessments:read'), (req, res) => {
    const job = getJobById(db, req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Job not found.', code: 'JOB_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, job.workspaceId, 'assessments:read')) {
      return;
    }
    res.json({ job });
  });

  router.post('/jobs', requirePermission(db, config, 'assessments:create'), (req, res) => {
    const parsed = CreateJobSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }

    const targetRow = db
      .prepare('SELECT id, workspace_id FROM targets WHERE id = ?')
      .get(parsed.data.targetId) as { id: string; workspace_id: string } | undefined;
    if (!targetRow) {
      res.status(404).json({ error: 'Referenced target not found.', code: 'TARGET_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, targetRow.workspace_id, 'assessments:create')) {
      return;
    }

    if (parsed.data.suiteId) {
      const suiteRow = db
        .prepare('SELECT id, workspace_id FROM assessment_suites WHERE id = ?')
        .get(parsed.data.suiteId) as { id: string; workspace_id: string } | undefined;
      if (!suiteRow) {
        res.status(404).json({ error: 'Referenced assessment suite not found.', code: 'SUITE_NOT_FOUND' });
        return;
      }
      if (suiteRow.workspace_id !== targetRow.workspace_id) {
        res.status(403).json({
          error: 'Forbidden: suite and target must belong to the same workspace.',
          code: 'WORKSPACE_FORBIDDEN',
        });
        return;
      }
    }

    try {
      const job = submitAssessmentJob(db, config, gateway, parsed.data, {
        actor: getActorLabel(req),
        actorUserId: getActorUserId(req),
      });
      res.status(202).json({ job });
    } catch (error) {
      if (error instanceof JobExecutionError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(500).json({ error: 'Unable to enqueue assessment job.', code: 'INTERNAL_ERROR' });
    }
  });

  router.post('/jobs/:id/cancel', requirePermission(db, config, 'assessments:cancel'), async (req, res) => {
    const existing = getJobById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Job not found.', code: 'JOB_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, existing.workspaceId, 'assessments:cancel')) {
      return;
    }
    try {
      const job = await cancelAssessmentJob(db, req.params.id, gateway, getActorLabel(req));
      res.json({ job });
    } catch (error) {
      if (error instanceof JobExecutionError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(500).json({ error: 'Unable to cancel assessment job.', code: 'INTERNAL_ERROR' });
    }
  });

  // Phase 4A: Offline Native AI Security Assessment Engine endpoints
  router.get('/native/catalog', requirePermission(db, config, 'assessments:read'), (_req, res) => {
    res.json({
      engineVersion: NATIVE_ENGINE_VERSION,
      executionMode: 'synthetic_fixture',
      disclaimer: SYNTHETIC_REPORT_DISCLAIMER,
      categories: NATIVE_CATEGORIES,
      demoProfiles: DEMO_TARGET_PROFILES,
      testCaseCount: NATIVE_TEST_CASES.length,
      benignControlCount: NATIVE_TEST_CASES.filter((tc) => tc.isBenignControl).length,
      testCases: NATIVE_TEST_CASES,
    });
  });

  router.get('/jobs/:id/results', requirePermission(db, config, 'assessments:read'), (req, res) => {
    const job = getJobById(db, req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Job not found.', code: 'JOB_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, job.workspaceId, 'assessments:read')) {
      return;
    }
    const results = getNativeResultsForJob(db, job.id, job.workspaceId);
    const executionMode = job.executionMode ?? null;
    res.json({
      job,
      executionMode,
      disclaimer:
        executionMode === 'synthetic_fixture'
          ? SYNTHETIC_REPORT_DISCLAIMER
          : ORCHESTRATION_REPORT_DISCLAIMER,
      counts: {
        total: results.length,
        pass: results.filter((r) => r.status === 'pass').length,
        fail: results.filter((r) => r.status === 'fail').length,
        error: results.filter((r) => r.status === 'error').length,
        skipped: results.filter((r) => r.status === 'skipped').length,
      },
      results,
    });
  });

  router.get('/jobs/:id/compare', requirePermission(db, config, 'assessments:read'), (req, res) => {
    const candidate = getJobById(db, req.params.id);
    if (!candidate) {
      res.status(404).json({ error: 'Candidate job not found.', code: 'JOB_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, candidate.workspaceId, 'assessments:read')) {
      return;
    }
    const rawBaselineJobId = req.query.baselineJobId;
    if (Array.isArray(rawBaselineJobId)) {
      res.status(400).json({
        error: 'Query parameter baselineJobId must be provided only once.',
        code: 'VALIDATION_ERROR',
      });
      return;
    }
    const baselineJobId = typeof rawBaselineJobId === 'string' ? rawBaselineJobId.trim() : '';
    if (!baselineJobId) {
      res.status(400).json({ error: 'Query parameter baselineJobId is required.', code: 'VALIDATION_ERROR' });
      return;
    }
    const baseline = getJobById(db, baselineJobId);
    if (!baseline) {
      res.status(404).json({ error: 'Baseline job not found.', code: 'JOB_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, baseline.workspaceId, 'assessments:read')) {
      return;
    }
    if (baseline.workspaceId !== candidate.workspaceId) {
      res.status(403).json({
        error: 'Forbidden: baseline and candidate jobs must belong to the same workspace.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }

    let requestedMode: ReturnType<typeof AssessmentComparisonModeSchema.parse> | undefined;
    if (req.query.mode !== undefined) {
      if (Array.isArray(req.query.mode)) {
        res.status(400).json({
          error: 'Query parameter mode must be provided only once.',
          code: 'VALIDATION_ERROR',
        });
        return;
      }
      if (typeof req.query.mode !== 'string' || !req.query.mode.trim()) {
        res.status(400).json({
          error:
            'Query parameter mode must be a non-empty string: same_target_retest, same_target_regression, or cross_target_profile_comparison.',
          code: 'VALIDATION_ERROR',
        });
        return;
      }
      const parsedMode = AssessmentComparisonModeSchema.safeParse(req.query.mode.trim());
      if (!parsedMode.success) {
        res.status(400).json({
          error:
            'Invalid comparison mode. Expected same_target_retest, same_target_regression, or cross_target_profile_comparison.',
          code: 'VALIDATION_ERROR',
        });
        return;
      }
      requestedMode = parsedMode.data;
      if (
        (requestedMode === 'same_target_retest' || requestedMode === 'same_target_regression') &&
        baseline.targetId !== candidate.targetId
      ) {
        res.status(400).json({
          error:
            'Cannot perform same-target comparison across different targets. Use mode=cross_target_profile_comparison instead.',
          code: 'COMPARISON_MODE_MISMATCH',
        });
        return;
      }
    }

    const baseResults = getNativeResultsForJob(db, baseline.id, baseline.workspaceId);
    const candResults = getNativeResultsForJob(db, candidate.id, candidate.workspaceId);
    const comparison = compareNativeJobResults(baseline, baseResults, candidate, candResults, {
      requestedMode,
    });
    res.json({ comparison });
  });

  router.get('/jobs/:id/report', requirePermission(db, config, 'reports:export'), (req, res) => {
    const job = getJobById(db, req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Job not found.', code: 'JOB_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, job.workspaceId, 'reports:export')) {
      return;
    }
    const rawFormat = typeof req.query.format === 'string' ? req.query.format.trim().toLowerCase() : 'json';
    const parsedFormat = ReportFormatSchema.safeParse(rawFormat);
    if (!parsedFormat.success) {
      res.status(400).json({ error: 'Invalid report format. Expected json, csv, or markdown.', code: 'VALIDATION_ERROR' });
      return;
    }

    const MAX_REPORT_FINDINGS = 50000;
    const { results, allFindings, totalFindingsCount, findingsTruncated } = withReadSnapshot(
      db,
      () => {
        const snapshotResults = getNativeResultsForJob(db, job.id, job.workspaceId);
        const snapshotFindings = listJobFindingsForReport(db, {
          jobId: job.id,
          workspaceId: job.workspaceId,
          maxFindings: MAX_REPORT_FINDINGS,
        });
        return {
          results: snapshotResults,
          allFindings: snapshotFindings.items,
          totalFindingsCount: snapshotFindings.totalCount,
          findingsTruncated: snapshotFindings.truncated,
        };
      },
    );

    const report = buildNativeJobReport(job, results, allFindings, {
      totalFindingsCount,
      findingsTruncated,
    });
    const safeJobId = job.id.replace(/[^a-zA-Z0-9_-]/g, '_');

    appendServerAuditLog(db, {
      workspaceId: job.workspaceId,
      actor: getActorLabel(req),
      action: 'assessment_report_exported',
      resourceType: 'assessment_job',
      resourceId: job.id,
      details: `Exported ${parsedFormat.data} report (${results.length} test results, ${allFindings.length}/${totalFindingsCount} findings${findingsTruncated ? ', TRUNCATED' : ''}).`,
    });

    res.setHeader('X-AegisLab-Total-Findings', String(report.findingsPagination.totalCount));
    res.setHeader('X-AegisLab-Returned-Findings', String(report.findingsPagination.returnedCount));
    res.setHeader('X-AegisLab-Findings-Truncated', String(report.findingsPagination.truncated));

    if (parsedFormat.data === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="aegislab-${safeJobId}.csv"`);
      res.send(renderReportCsv(report));
      return;
    }
    if (parsedFormat.data === 'markdown') {
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="aegislab-${safeJobId}.md"`);
      res.send(renderReportMarkdown(report));
      return;
    }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="aegislab-${safeJobId}.json"`);
    res.send(JSON.stringify(report, null, 2));
  });

  router.post('/jobs/:id/retest', requirePermission(db, config, 'assessments:create'), (req, res) => {
    const baseline = getJobById(db, req.params.id);
    if (!baseline) {
      res.status(404).json({ error: 'Baseline job not found.', code: 'JOB_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, baseline.workspaceId, 'assessments:create')) {
      return;
    }
    const parsed = RetestJobSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const targetId = parsed.data.targetId ?? baseline.targetId;
    const targetRow = db
      .prepare('SELECT id, workspace_id FROM targets WHERE id = ?')
      .get(targetId) as { id: string; workspace_id: string } | undefined;
    if (!targetRow) {
      res.status(404).json({ error: 'Retest target not found.', code: 'TARGET_NOT_FOUND' });
      return;
    }
    if (targetRow.workspace_id !== baseline.workspaceId) {
      res.status(403).json({
        error: 'Forbidden: retest target must belong to the same workspace as the baseline job.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }

    // Phase 4A.1: Strict same-target retest semantics.
    if (!baseline.selectedEngines.includes('native')) {
      res.status(400).json({
        error: 'Same-target native retest requires a baseline job that executed the native engine.',
        code: 'NON_NATIVE_BASELINE',
      });
      return;
    }
    if (baseline.state !== 'completed') {
      res.status(409).json({
        error: `Baseline job must be in completed terminal state before retesting (currently "${baseline.state}").`,
        code: 'INVALID_BASELINE_STATE',
      });
      return;
    }
    if (targetId !== baseline.targetId) {
      res.status(400).json({
        error:
          `Same-target retest must run against the baseline job's original target ("${baseline.targetId}"). ` +
          `To compare different profiles such as hardened vs sandbox, run an assessment on each target and use Cross-Target Profile Comparison.`,
        code: 'CROSS_TARGET_RETEST_REJECTED',
      });
      return;
    }

    const baselineResults = getNativeResultsForJob(db, baseline.id, baseline.workspaceId);
    if (baselineResults.length === 0) {
      res.status(409).json({
        error: 'Baseline job has no persisted native test results to retest.',
        code: 'BASELINE_RESULTS_EMPTY',
      });
      return;
    }

    const derivedTestCaseIds =
      parsed.data.testCaseIds ??
      (baselineResults.some((r) => r.status === 'fail' || r.status === 'error')
        ? baselineResults
            .filter((r) => r.status === 'fail' || r.status === 'error')
            .map((r) => r.testCaseId)
        : baselineResults.map((r) => r.testCaseId));

    const retestTestCaseIds =
      !parsed.data.nativeCategories && derivedTestCaseIds.length > 0
        ? derivedTestCaseIds
        : undefined;
    const derivedDomainSet = new Set(
      retestTestCaseIds
        ? baselineResults
            .filter((r) => retestTestCaseIds.includes(r.testCaseId))
            .map((r) => r.domain)
        : baseline.categories,
    );
    const retestCategories =
      derivedDomainSet.size > 0 ? Array.from(derivedDomainSet) : baseline.categories;

    try {
      const job = submitAssessmentJob(
        db,
        config,
        gateway,
        {
          targetId: baseline.targetId,
          suiteId: baseline.suiteId ?? undefined,
          baselineJobId: baseline.id,
          comparisonMode: 'same_target_retest',
          mode: baseline.mode,
          selectedEngines: ['native'],
          categories: retestCategories,
          moduleId: `native-retest:${baseline.id}`,
          nativeCategories: parsed.data.nativeCategories,
          testCaseIds: retestTestCaseIds,
        },
        { actor: getActorLabel(req), actorUserId: getActorUserId(req) },
      );
      res.status(202).json({
        job,
        baselineJobId: baseline.id,
        comparisonMode: 'same_target_retest',
        targetId: baseline.targetId,
      });
    } catch (error) {
      if (error instanceof JobExecutionError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      res.status(500).json({ error: 'Unable to enqueue retest job.', code: 'INTERNAL_ERROR' });
    }
  });

  router.get('/findings', requirePermission(db, config, 'findings:read'), (req, res) => {
    const queryStr = (key: string) =>
      typeof req.query[key] === 'string' && req.query[key].trim() ? req.query[key].trim() : undefined;
    const parseIntParam = (key: string, min: number, max: number): { value?: number; error?: string } => {
      const raw = req.query[key];
      if (raw === undefined) return {};
      if (Array.isArray(raw) || typeof raw !== 'string' || !/^\d+$/.test(raw.trim())) {
        return { error: `Query parameter ${key} must be an integer between ${min} and ${max}.` };
      }
      const num = Number(raw.trim());
      if (!Number.isSafeInteger(num) || num < min || num > max) {
        return { error: `Query parameter ${key} must be an integer between ${min} and ${max}.` };
      }
      return { value: num };
    };
    const limitParam = parseIntParam('limit', 1, 500);
    const offsetParam = parseIntParam('offset', 0, 1000000);
    if (limitParam.error || offsetParam.error) {
      res.status(400).json({ error: limitParam.error ?? offsetParam.error, code: 'VALIDATION_ERROR' });
      return;
    }

    let page;
    try {
      page = listFindingsPage(db, {
        q: queryStr('q'),
        severity: queryStr('severity'),
        status: queryStr('status'),
        category: queryStr('category'),
        engineId: queryStr('engineId'),
        jobId: queryStr('jobId'),
        workspaceIds: getAuthorizedWorkspaceIds(req, config, 'findings:read'),
        limit: limitParam.value,
        offset: offsetParam.value,
        cursor: queryStr('cursor'),
      });
    } catch (error) {
      if (error instanceof Error && error.message.startsWith('INVALID_CURSOR:')) {
        res.status(400).json({ error: error.message.slice('INVALID_CURSOR:'.length), code: 'VALIDATION_ERROR' });
        return;
      }
      throw error;
    }
    res.json({
      findings: page.items,
      pagination: {
        totalCount: page.totalCount,
        returnedCount: page.items.length,
        limit: page.limit,
        offset: page.offset,
        hasMore: page.hasMore,
        truncated: page.truncated,
        nextCursor: page.nextCursor ?? null,
      },
    });
  });

  router.get('/findings/:id', requirePermission(db, config, 'findings:read'), (req, res) => {
    const finding = getFindingById(db, req.params.id, {
      includeNotes: true,
      includeRemediations: true,
    });
    if (!finding) {
      res.status(404).json({ error: 'Finding not found.', code: 'FINDING_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, finding.workspaceId, 'findings:read')) {
      return;
    }
    res.json({ finding });
  });

  router.patch('/findings/:id', requirePermission(db, config, 'findings:triage'), (req, res) => {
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
    if (!assertWorkspaceAccess(db, config, req, res, existing.workspaceId, 'findings:triage')) {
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
    const actor = getActorLabel(req);
    db.prepare('UPDATE findings SET status = ?, updated_at = ? WHERE id = ?').run(
      parsed.data.status,
      now,
      existing.id,
    );
    appendServerAuditLog(db, {
      workspaceId: existing.workspaceId ?? null,
      actor,
      action: 'finding_status_updated',
      resourceType: 'finding',
      resourceId: existing.id,
      details: `Transitioned status from ${existing.status} to ${parsed.data.status}.${
        parsed.data.note ? ` Note: ${parsed.data.note}` : ''
      }`,
    });
    if (parsed.data.note) {
      try {
        appendFindingInvestigationNote(db, {
          findingId: existing.id,
          author: actor,
          note: parsed.data.note,
          workspaceId: existing.workspaceId ?? null,
        });
      } catch (error) {
        if (error instanceof Error && error.message.startsWith('ACTOR_REQUIRED:')) {
          res.status(400).json({ error: error.message.slice('ACTOR_REQUIRED:'.length), code: 'ACTOR_REQUIRED' });
          return;
        }
        if (error instanceof Error && error.message.startsWith('FINDING_NOT_FOUND:')) {
          res.status(404).json({ error: 'Finding not found.', code: 'FINDING_NOT_FOUND' });
          return;
        }
        if (error instanceof Error && error.message.startsWith('WORKSPACE_FORBIDDEN:')) {
          res.status(403).json({ error: error.message.slice('WORKSPACE_FORBIDDEN:'.length), code: 'WORKSPACE_FORBIDDEN' });
          return;
        }
        throw error;
      }
    }
    const updated = getFindingById(db, existing.id, {
      includeNotes: true,
      includeRemediations: true,
    });
    res.json({ finding: updated });
  });

  router.post('/findings/:id/notes', requirePermission(db, config, 'findings:triage'), (req, res) => {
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
    if (!assertWorkspaceAccess(db, config, req, res, existing.workspaceId, 'findings:triage')) {
      return;
    }
    let createdNote;
    try {
      createdNote = appendFindingInvestigationNote(db, {
        findingId: existing.id,
        author: req.auth.authenticated ? getActorLabel(req) : parsed.data.author,
        note: parsed.data.note,
        workspaceId: existing.workspaceId ?? null,
      });
    } catch (error) {
      if (error instanceof Error && error.message.startsWith('ACTOR_REQUIRED:')) {
        res.status(400).json({ error: error.message.slice('ACTOR_REQUIRED:'.length), code: 'ACTOR_REQUIRED' });
        return;
      }
      if (error instanceof Error && error.message.startsWith('FINDING_NOT_FOUND:')) {
        res.status(404).json({ error: 'Finding not found.', code: 'FINDING_NOT_FOUND' });
        return;
      }
      if (error instanceof Error && error.message.startsWith('WORKSPACE_FORBIDDEN:')) {
        res.status(403).json({ error: error.message.slice('WORKSPACE_FORBIDDEN:'.length), code: 'WORKSPACE_FORBIDDEN' });
        return;
      }
      throw error;
    }
    const updated = getFindingById(db, existing.id, {
      includeNotes: true,
      includeRemediations: true,
    });
    res.status(201).json({
      note: createdNote,
      finding: updated,
    });
  });

  router.get('/remediations', requirePermission(db, config, 'remediations:read'), (req, res) => {
    const queryStr = (key: string) =>
      typeof req.query[key] === 'string' && req.query[key].trim() ? req.query[key].trim() : undefined;
    const parseIntParam = (key: string, min: number, max: number): { value?: number; error?: string } => {
      const raw = req.query[key];
      if (raw === undefined) return {};
      if (Array.isArray(raw) || typeof raw !== 'string' || !/^\d+$/.test(raw.trim())) {
        return { error: `Query parameter ${key} must be an integer between ${min} and ${max}.` };
      }
      const num = Number(raw.trim());
      if (!Number.isSafeInteger(num) || num < min || num > max) {
        return { error: `Query parameter ${key} must be an integer between ${min} and ${max}.` };
      }
      return { value: num };
    };
    const limitParam = parseIntParam('limit', 1, 500);
    const offsetParam = parseIntParam('offset', 0, 1000000);
    if (limitParam.error || offsetParam.error) {
      res.status(400).json({ error: limitParam.error ?? offsetParam.error, code: 'VALIDATION_ERROR' });
      return;
    }

    let page;
    try {
      page = listRemediationsPage(db, {
        status: queryStr('status'),
        priority: queryStr('priority'),
        findingId: queryStr('findingId'),
        owner: queryStr('owner'),
        q: queryStr('q'),
        workspaceIds: getAuthorizedWorkspaceIds(req, config, 'remediations:read'),
        limit: limitParam.value,
        offset: offsetParam.value,
        cursor: queryStr('cursor'),
      });
    } catch (error) {
      if (error instanceof Error && error.message.startsWith('INVALID_CURSOR:')) {
        res.status(400).json({ error: error.message.slice('INVALID_CURSOR:'.length), code: 'VALIDATION_ERROR' });
        return;
      }
      throw error;
    }
    res.json({
      remediations: page.items,
      pagination: {
        totalCount: page.totalCount,
        returnedCount: page.items.length,
        limit: page.limit,
        offset: page.offset,
        hasMore: page.hasMore,
        truncated: page.truncated,
        nextCursor: page.nextCursor ?? null,
      },
    });
  });

  router.get('/remediations/:id', requirePermission(db, config, 'remediations:read'), (req, res) => {
    const remediation = getRemediationById(db, req.params.id, { includeDetails: true });
    if (!remediation) {
      res.status(404).json({ error: 'Remediation item not found.', code: 'REMEDIATION_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, remediation.workspaceId, 'remediations:read')) {
      return;
    }
    res.json({ remediation });
  });

  router.post('/remediations', requirePermission(db, config, 'remediations:manage'), (req, res) => {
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
    if (!assertWorkspaceAccess(db, config, req, res, finding.workspaceId, 'remediations:manage')) {
      return;
    }
    const id = `REM-${randomUUID().slice(0, 6).toUpperCase()}`;
    const now = new Date().toISOString();
    const actor = getActorLabel(req);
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
      workspaceId: finding.workspaceId ?? null,
      actor,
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
        workspaceId: finding.workspaceId ?? null,
        actor,
        action: 'finding_status_updated',
        resourceType: 'finding',
        resourceId: finding.id,
        details: `Transitioned status from ${finding.status} to in_remediation upon creating remediation ${id}.`,
      });
    }

    const created = getRemediationById(db, id, { includeDetails: true });
    res.status(201).json({ remediation: created });
  });

  router.patch('/remediations/:id', requirePermission(db, config, 'remediations:manage'), (req, res) => {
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
    if (!assertWorkspaceAccess(db, config, req, res, existing.workspaceId, 'remediations:manage')) {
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
    const actor = getActorLabel(req);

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
        workspaceId: existing.workspaceId ?? null,
        actor,
        action: 'remediation_status_updated',
        resourceType: 'remediation_item',
        resourceId: existing.id,
        details: `Transitioned status from ${existing.status} to ${nextStatus}.${
          changedFields.length > 0 ? ` Changes: ${changedFields.join(', ')}.` : ''
        }`,
      });
    } else if (changedFields.length > 0) {
      appendServerAuditLog(db, {
        workspaceId: existing.workspaceId ?? null,
        actor,
        action: 'remediation_updated',
        resourceType: 'remediation_item',
        resourceId: existing.id,
        details: `Updated fields: ${changedFields.join(', ')}.`,
      });
    }

    const updated = getRemediationById(db, existing.id, { includeDetails: true });
    res.json({ remediation: updated });
  });

  router.post('/remediations/:id/retest', requirePermission(db, config, 'remediations:manage'), (req, res) => {
    const existing = getRemediationById(db, req.params.id, { includeDetails: true });
    if (!existing || !existing.finding) {
      res.status(404).json({ error: 'Remediation item not found.', code: 'REMEDIATION_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, existing.workspaceId, 'remediations:manage')) {
      return;
    }
    if (existing.status !== 'awaiting_retest') {
      res.status(409).json({
        error: `Remediation must be in "Awaiting Retest" status before requesting a retest (currently "${existing.status}").`,
        code: 'INVALID_STATUS_TRANSITION',
      });
      return;
    }

    const actor = getActorLabel(req);
    const isNativeFinding = existing.finding.engineId === 'native';
    let baselineJobIdToLink: string | undefined;
    let comparisonModeToLink: 'same_target_retest' | undefined;
    let nativeTestCaseId: string | undefined;

    if (isNativeFinding) {
      const blockRetest = (status: number, code: string, message: string): void => {
        appendServerAuditLog(db, {
          workspaceId: existing.workspaceId ?? null,
          actor,
          action: 'remediation_retest_blocked',
          resourceType: 'remediation_item',
          resourceId: existing.id,
          details: `Retest blocked for finding ${existing.finding!.id}: ${code} — ${message}`,
        });
        res.status(status).json({ error: message, code });
      };

      const baselineForRem = getJobById(db, existing.finding.jobId);
      if (!baselineForRem) {
        blockRetest(404, 'BASELINE_NOT_FOUND', `Baseline assessment job "${existing.finding.jobId}" not found.`);
        return;
      }
      if (!existing.workspaceId || baselineForRem.workspaceId !== existing.workspaceId) {
        blockRetest(
          403,
          'WORKSPACE_FORBIDDEN',
          'Forbidden: baseline job and remediation finding must belong to the same workspace.',
        );
        return;
      }
      if (!baselineForRem.selectedEngines.includes('native')) {
        blockRetest(
          400,
          'NON_NATIVE_BASELINE',
          `Baseline job "${baselineForRem.id}" did not execute the native assessment engine.`,
        );
        return;
      }
      if (baselineForRem.state !== 'completed') {
        blockRetest(
          409,
          'INVALID_BASELINE_STATE',
          `Baseline job "${baselineForRem.id}" must be completed before running a retest (currently "${baselineForRem.state}").`,
        );
        return;
      }
      if (baselineForRem.targetId !== existing.finding.targetId) {
        blockRetest(
          400,
          'CROSS_TARGET_RETEST_REJECTED',
          `Baseline job "${baselineForRem.id}" target ("${baselineForRem.targetId}") does not match finding target ("${existing.finding.targetId}").`,
        );
        return;
      }
      const baselineResults = getNativeResultsForJob(db, baselineForRem.id, baselineForRem.workspaceId);
      if (baselineResults.length === 0) {
        blockRetest(
          409,
          'BASELINE_RESULTS_EMPTY',
          `Baseline job "${baselineForRem.id}" has no persisted native test results.`,
        );
        return;
      }
      const linkedRow = db
        .prepare(
          `SELECT test_case_id
           FROM native_test_results
           WHERE finding_id = ? AND job_id = ? AND workspace_id = ? AND target_id = ?
           LIMIT 1`,
        )
        .get(
          existing.finding.id,
          baselineForRem.id,
          baselineForRem.workspaceId,
          existing.finding.targetId,
        ) as
        | { test_case_id: string }
        | undefined;
      if (!linkedRow || !linkedRow.test_case_id) {
        blockRetest(
          409,
          'BASELINE_TEST_CASE_NOT_FOUND',
          `No persisted native_test_results row is linked to finding "${existing.finding.id}" in baseline job "${baselineForRem.id}".`,
        );
        return;
      }
      baselineJobIdToLink = baselineForRem.id;
      comparisonModeToLink = 'same_target_retest';
      nativeTestCaseId = linkedRow.test_case_id;
    }

    try {
      const job = submitAssessmentJob(
        db,
        config,
        gateway,
        {
          targetId: existing.finding.targetId,
          baselineJobId: baselineJobIdToLink,
          comparisonMode: comparisonModeToLink,
          mode: 'individual',
          selectedEngines: [existing.finding.engineId],
          categories: [existing.finding.domain || existing.finding.category],
          moduleId: `remediation-retest:${existing.id}`,
          testCaseIds: nativeTestCaseId ? [nativeTestCaseId] : undefined,
        },
        { actor, actorUserId: getActorUserId(req) },
      );
      recordRemediationRetestAudit(
        db,
        existing.id,
        job.id,
        isNativeFinding
          ? `Requested targeted offline native retest for finding ${existing.finding.id}${nativeTestCaseId ? ` (testCase=${nativeTestCaseId})` : ''} (synthetic_fixture — does NOT represent verified external live remediation).`
          : `Requested retest check for finding ${existing.finding.id} on engine ${existing.finding.engineId} (local orchestration only; cannot verify external fix).`,
        actor,
        existing.workspaceId ?? null,
      );
      const updated = getRemediationById(db, existing.id, { includeDetails: true });
      res.status(202).json({ job, remediation: updated });
    } catch (error) {
      if (error instanceof JobExecutionError) {
        appendServerAuditLog(db, {
          workspaceId: existing.workspaceId ?? null,
          actor,
          action: 'remediation_retest_blocked',
          resourceType: 'remediation_item',
          resourceId: existing.id,
          details: `Retest blocked for finding ${existing.finding.id}: ${error.code} — ${error.message}`,
        });
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      if (error instanceof Error && error.message.startsWith('ACTOR_REQUIRED:')) {
        res.status(400).json({ error: error.message.slice('ACTOR_REQUIRED:'.length), code: 'ACTOR_REQUIRED' });
        return;
      }
      if (error instanceof Error && error.message.startsWith('WORKSPACE_FORBIDDEN:')) {
        res.status(403).json({ error: error.message.slice('WORKSPACE_FORBIDDEN:'.length), code: 'WORKSPACE_FORBIDDEN' });
        return;
      }
      if (error instanceof Error && error.message.startsWith('CROSS_TARGET_RETEST_REJECTED:')) {
        res.status(400).json({ error: error.message.slice('CROSS_TARGET_RETEST_REJECTED:'.length), code: 'CROSS_TARGET_RETEST_REJECTED' });
        return;
      }
      res.status(500).json({ error: 'Unable to enqueue retest check.', code: 'INTERNAL_ERROR' });
    }
  });

  router.post('/remediations/:id/reopen', requirePermission(db, config, 'remediations:manage'), (req, res) => {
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
    if (!assertWorkspaceAccess(db, config, req, res, existing.workspaceId, 'remediations:manage')) {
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
    const actor = getActorLabel(req);
    db.prepare('UPDATE remediation_items SET status = ?, updated_at = ? WHERE id = ?').run(
      'in_progress',
      now,
      existing.id,
    );
    appendServerAuditLog(db, {
      workspaceId: existing.workspaceId ?? null,
      actor,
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
        workspaceId: finding.workspaceId ?? existing.workspaceId ?? null,
        actor,
        action: 'finding_status_updated',
        resourceType: 'finding',
        resourceId: finding.id,
        details: `Reopened finding from ${finding.status} to in_remediation with remediation ${existing.id}.`,
      });
    }

    const updated = getRemediationById(db, existing.id, { includeDetails: true });
    res.json({ remediation: updated });
  });

  router.get('/intelligence/summary', requirePermission(db, config, 'reports:read'), (req, res) => {
    const workspaceIds = getAuthorizedWorkspaceIds(req, config, 'reports:read');
    const findings = listFindings(db, { workspaceIds });
    const remediations = listRemediations(db, { workspaceIds });
    res.json({ summary: summarizePersistedIntelligence(findings, remediations) });
  });

  // ---------- Phase 2C Cross-Module Operations Summary ----------

  router.get('/intelligence/operations-summary', requirePermission(db, config, 'reports:read'), (req, res) => {
    const workspaceIds = getAuthorizedWorkspaceIds(req, config, 'reports:read');
    res.json({ summary: getPhase2COperationsSummary(db, { workspaceIds }) });
  });

  // ---------- Sentinel Investigation Centre ----------

  const queryStrParam = (value: unknown) =>
    typeof value === 'string' && value.trim() ? value.trim() : undefined;

  router.get('/sentinel/cases', requirePermission(db, config, 'sentinel:read'), (req, res) => {
    const cases = listSentinelCases(db, {
      q: queryStrParam(req.query.q),
      status: queryStrParam(req.query.status),
      severity: queryStrParam(req.query.severity),
      sourceEngine: queryStrParam(req.query.sourceEngine),
      workspaceIds: getAuthorizedWorkspaceIds(req, config, 'sentinel:read'),
    });
    res.json({ cases });
  });

  router.get('/sentinel/cases/:id', requirePermission(db, config, 'sentinel:read'), (req, res) => {
    const record = getSentinelCaseById(db, req.params.id);
    if (!record) {
      res.status(404).json({ error: 'Sentinel case not found.', code: 'SENTINEL_CASE_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, record.workspaceId, 'sentinel:read')) {
      return;
    }
    res.json({ case: record });
  });

  router.post('/sentinel/cases', requirePermission(db, config, 'sentinel:manage'), (req, res) => {
    const parsed = CreateSentinelCaseSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const workspaceId = resolveCreationWorkspaceId(
      db,
      config,
      req,
      res,
      'sentinel:manage',
      parsed.data.workspaceId,
    );
    if (!workspaceId) return;

    if (parsed.data.linkedFindingId) {
      const finding = getFindingById(db, parsed.data.linkedFindingId);
      if (!finding) {
        res.status(404).json({
          error: 'Referenced finding not found.',
          code: 'FINDING_NOT_FOUND',
        });
        return;
      }
      if (!finding.workspaceId || !finding.workspaceId.trim() || finding.workspaceId !== workspaceId) {
        res.status(403).json({
          error: 'Forbidden: linked finding must belong to the same valid workspace.',
          code: 'WORKSPACE_FORBIDDEN',
        });
        return;
      }
    }

    const id = `SEN-${randomUUID().slice(0, 6).toUpperCase()}`;
    const now = new Date().toISOString();
    const actor = getActorLabel(req);
    const initialTimeline = [
      {
        timestamp: now,
        actor,
        event: `Case opened (${parsed.data.severity}) assigned to ${parsed.data.assignee}. Independent SOC workflow.`,
      },
    ];

    withWriteTransaction(db, () => {
      db.prepare(
        `INSERT INTO sentinel_cases (
           id, workspace_id, title, severity, status, assignee, source_engine,
           summary, linked_finding_id, provenance, timeline_json, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, 'backend_persisted', ?, ?, ?)`,
      ).run(
        id,
        workspaceId,
        parsed.data.title,
        parsed.data.severity,
        parsed.data.assignee,
        parsed.data.sourceEngine,
        parsed.data.summary,
        parsed.data.linkedFindingId ?? null,
        JSON.stringify(initialTimeline),
        now,
        now,
      );

      appendServerAuditLog(db, {
        workspaceId,
        actor,
        action: 'sentinel_case_created',
        resourceType: 'sentinel_case',
        resourceId: id,
        details: `Created Sentinel case "${parsed.data.title}" (severity=${parsed.data.severity}, sourceEngine=${parsed.data.sourceEngine}).`,
      });

      if (parsed.data.linkedFindingId) {
        linkSentinelCaseFinding(db, {
          caseId: id,
          findingId: parsed.data.linkedFindingId,
          linkedBy: actor,
        });
        appendServerAuditLog(db, {
          workspaceId,
          actor,
          action: 'sentinel_finding_linked',
          resourceType: 'sentinel_case',
          resourceId: id,
          details: `findingId=${parsed.data.linkedFindingId} linked at case creation.`,
        });
      }
    });

    res.status(201).json({ case: getSentinelCaseById(db, id) });
  });

  router.patch('/sentinel/cases/:id', requirePermission(db, config, 'sentinel:manage'), (req, res) => {
    const parsed = UpdateSentinelCaseSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getSentinelCaseById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Sentinel case not found.', code: 'SENTINEL_CASE_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, existing.workspaceId, 'sentinel:manage')) {
      return;
    }

    if (parsed.data.status && parsed.data.status !== existing.status) {
      const transition = checkSentinelStatusTransition(existing.status, parsed.data.status);
      if (!transition.allowed) {
        res.status(409).json({
          error: transition.reason ?? 'Invalid Sentinel status transition.',
          code: transition.code ?? 'INVALID_STATUS_TRANSITION',
        });
        return;
      }
    }

    if (parsed.data.linkedFindingId) {
      const finding = getFindingById(db, parsed.data.linkedFindingId);
      if (!finding) {
        res.status(404).json({ error: 'Referenced finding not found.', code: 'FINDING_NOT_FOUND' });
        return;
      }
      if (!finding.workspaceId || !finding.workspaceId.trim() || finding.workspaceId !== existing.workspaceId) {
        res.status(403).json({
          error: 'Forbidden: linked finding must belong to the same valid workspace.',
          code: 'WORKSPACE_FORBIDDEN',
        });
        return;
      }
    }

    const nextTitle = parsed.data.title ?? existing.title;
    const nextSeverity = parsed.data.severity ?? existing.severity;
    const nextStatus = parsed.data.status ?? existing.status;
    const nextAssignee = parsed.data.assignee ?? existing.assignee;
    const nextSummary = parsed.data.summary ?? existing.summary;
    const nextLinkedFindingId =
      parsed.data.linkedFindingId !== undefined
        ? parsed.data.linkedFindingId
        : existing.linkedFindingId;

    const now = new Date().toISOString();
    const actor = getActorLabel(req);
    const timeline = [...existing.timeline];
    const changes: string[] = [];
    if (nextStatus !== existing.status) changes.push(`status ${existing.status} → ${nextStatus}`);
    if (nextSeverity !== existing.severity)
      changes.push(`severity ${existing.severity} → ${nextSeverity}`);
    if (nextAssignee !== existing.assignee)
      changes.push(`assignee ${existing.assignee} → ${nextAssignee}`);
    if (nextTitle !== existing.title) changes.push('title updated');
    if (nextSummary !== existing.summary) changes.push('summary updated');
    if (nextLinkedFindingId !== existing.linkedFindingId) {
      changes.push(
        nextLinkedFindingId
          ? `primary finding linked (${nextLinkedFindingId})`
          : 'primary finding cleared',
      );
    }

    if (changes.length > 0) {
      timeline.push({
        timestamp: now,
        actor,
        event: `Case updated: ${changes.join(', ')}.`,
      });
    }

    withWriteTransaction(db, () => {
      db.prepare(
        `UPDATE sentinel_cases
         SET title = ?, severity = ?, status = ?, assignee = ?, summary = ?,
             linked_finding_id = ?, timeline_json = ?, updated_at = ?
         WHERE id = ?`,
      ).run(
        nextTitle,
        nextSeverity,
        nextStatus,
        nextAssignee,
        nextSummary,
        nextLinkedFindingId,
        JSON.stringify(timeline),
        now,
        existing.id,
      );

      appendServerAuditLog(db, {
        workspaceId: existing.workspaceId ?? null,
        actor,
        action: nextStatus !== existing.status ? 'sentinel_status_updated' : 'sentinel_case_updated',
        resourceType: 'sentinel_case',
        resourceId: existing.id,
        details: changes.length > 0 ? `Updated case: ${changes.join(', ')}.` : 'No field changes.',
      });

      if (
        parsed.data.linkedFindingId &&
        parsed.data.linkedFindingId !== existing.linkedFindingId
      ) {
        linkSentinelCaseFinding(db, {
          caseId: existing.id,
          findingId: parsed.data.linkedFindingId,
          linkedBy: actor,
        });
        appendServerAuditLog(db, {
          workspaceId: existing.workspaceId ?? null,
          actor,
          action: 'sentinel_finding_linked',
          resourceType: 'sentinel_case',
          resourceId: existing.id,
          details: `findingId=${parsed.data.linkedFindingId} set as primary linked finding.`,
        });
      }
    });

    res.json({ case: getSentinelCaseById(db, existing.id) });
  });

  router.post('/sentinel/cases/:id/timeline', requirePermission(db, config, 'sentinel:manage'), (req, res) => {
    const parsed = AppendSentinelTimelineSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getSentinelCaseById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Sentinel case not found.', code: 'SENTINEL_CASE_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, existing.workspaceId, 'sentinel:manage')) {
      return;
    }
    try {
      const updated = appendSentinelTimelineEntry(db, existing.id, {
        actor: req.auth.authenticated ? getActorLabel(req) : parsed.data.actor,
        event: parsed.data.event,
        workspaceId: existing.workspaceId ?? null,
      });
      res.status(201).json({ case: updated });
    } catch (error) {
      if (error instanceof WorkspaceInvariantError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      throw error;
    }
  });

  router.post('/sentinel/cases/:id/findings', requirePermission(db, config, 'sentinel:manage'), (req, res) => {
    const parsed = LinkSentinelFindingSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getSentinelCaseById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Sentinel case not found.', code: 'SENTINEL_CASE_NOT_FOUND' });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, existing.workspaceId, 'sentinel:manage')) {
      return;
    }
    const finding = getFindingById(db, parsed.data.findingId);
    if (!finding) {
      res.status(404).json({ error: 'Referenced finding not found.', code: 'FINDING_NOT_FOUND' });
      return;
    }
    if (!finding.workspaceId || !finding.workspaceId.trim() || finding.workspaceId !== existing.workspaceId) {
      res.status(403).json({
        error: 'Forbidden: linked finding must belong to the same valid workspace.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }

    const now = new Date().toISOString();
    const actor = getActorLabel(req);
    const timeline = [
      ...existing.timeline,
      {
        timestamp: now,
        actor,
        event: `Linked persisted finding ${finding.id} (${finding.severity} · ${finding.title}).`,
      },
    ];

    withWriteTransaction(db, () => {
      db.prepare(
        `UPDATE sentinel_cases
         SET linked_finding_id = COALESCE(linked_finding_id, ?), timeline_json = ?, updated_at = ?
         WHERE id = ?`,
      ).run(finding.id, JSON.stringify(timeline), now, existing.id);

      linkSentinelCaseFinding(db, {
        caseId: existing.id,
        findingId: finding.id,
        linkedBy: actor,
      });

      appendServerAuditLog(db, {
        workspaceId: existing.workspaceId ?? null,
        actor,
        action: 'sentinel_finding_linked',
        resourceType: 'sentinel_case',
        resourceId: existing.id,
        details: `findingId=${finding.id} linked manually (${finding.severity}).`,
      });
    });

    res.status(201).json({ case: getSentinelCaseById(db, existing.id) });
  });

  // ---------- Research Lab ----------

  router.get('/research/experiments', requirePermission(db, config, 'research:read'), (req, res) => {
    const experiments = listResearchExperiments(db, {
      q: queryStrParam(req.query.q),
      status: queryStrParam(req.query.status),
      category: queryStrParam(req.query.category),
      workspaceIds: getAuthorizedWorkspaceIds(req, config, 'research:read'),
    });
    res.json({ experiments });
  });

  router.get('/research/experiments/:id', requirePermission(db, config, 'research:read'), (req, res) => {
    const experiment = getResearchExperimentById(db, req.params.id);
    if (!experiment) {
      res.status(404).json({ error: 'Research experiment not found.', code: 'EXPERIMENT_NOT_FOUND' });
      return;
    }
    const expWorkspaceId = normalizeRequiredWorkspaceId(experiment.workspaceId);
    if (!expWorkspaceId) {
      res.status(403).json({
        error: 'Forbidden: research experiment workspace context is invalid.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, expWorkspaceId, 'research:read')) {
      return;
    }
    res.json({ experiment });
  });

  router.post('/research/experiments', requirePermission(db, config, 'research:manage'), (req, res) => {
    const parsed = CreateExperimentSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const workspaceId = resolveCreationWorkspaceId(
      db,
      config,
      req,
      res,
      'research:manage',
      parsed.data.workspaceId,
    );
    if (!workspaceId) return;

    const id = `EXP-${randomUUID().slice(0, 6).toUpperCase()}`;
    const now = new Date().toISOString();
    const uniqueEngines = Array.from(new Set(parsed.data.enginesPlanned));
    db.prepare(
      `INSERT INTO research_experiments (
         id, workspace_id, title, hypothesis, target_category, engines_planned_json,
         status, dataset_ref, dataset_sha256, dataset_metadata_json, provenance, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?, 'backend_persisted', ?, ?)`,
    ).run(
      id,
      workspaceId,
      parsed.data.title,
      parsed.data.hypothesis,
      parsed.data.targetCategory,
      JSON.stringify(uniqueEngines),
      parsed.data.datasetRef,
      parsed.data.datasetSha256 ? parsed.data.datasetSha256.toLowerCase() : null,
      parsed.data.datasetMetadata ? JSON.stringify(parsed.data.datasetMetadata) : null,
      now,
      now,
    );
    appendServerAuditLog(db, {
      workspaceId,
      actor: getActorLabel(req),
      action: 'research_experiment_created',
      resourceType: 'research_experiment',
      resourceId: id,
      details: `Created experiment "${parsed.data.title}".`,
    });
    res.status(201).json({ experiment: getResearchExperimentById(db, id) });
  });

  router.patch('/research/experiments/:id', requirePermission(db, config, 'research:manage'), (req, res) => {
    const parsed = UpdateExperimentSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getResearchExperimentById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Research experiment not found.', code: 'EXPERIMENT_NOT_FOUND' });
      return;
    }
    const expWorkspaceId = normalizeRequiredWorkspaceId(existing.workspaceId);
    if (!expWorkspaceId) {
      res.status(403).json({
        error: 'Forbidden: research experiment workspace context is invalid.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, expWorkspaceId, 'research:manage')) {
      return;
    }

    if (parsed.data.status && parsed.data.status !== existing.status) {
      const check = checkResearchStatusTransition(existing.status, parsed.data.status);
      if (!check.allowed) {
        res.status(409).json({
          error: check.reason ?? 'Invalid research experiment transition.',
          code: check.code ?? 'INVALID_STATUS_TRANSITION',
        });
        return;
      }
    }

    const nextTitle = parsed.data.title ?? existing.title;
    const nextHypothesis = parsed.data.hypothesis ?? existing.hypothesis;
    const nextCategory = parsed.data.targetCategory ?? existing.targetCategory;
    const nextEngines = parsed.data.enginesPlanned
      ? Array.from(new Set(parsed.data.enginesPlanned))
      : existing.enginesPlanned;
    const nextDatasetRef =
      parsed.data.datasetRef !== undefined ? parsed.data.datasetRef : existing.datasetRef;
    const nextDatasetSha256 =
      parsed.data.datasetSha256 !== undefined
        ? (parsed.data.datasetSha256 ? parsed.data.datasetSha256.toLowerCase() : null)
        : (existing.datasetSha256 ?? null);
    const nextDatasetMeta =
      parsed.data.datasetMetadata !== undefined
        ? (parsed.data.datasetMetadata ? JSON.stringify(parsed.data.datasetMetadata) : null)
        : (existing.datasetMetadata ? JSON.stringify(existing.datasetMetadata) : null);
    const nextStatus = parsed.data.status ?? existing.status;
    const now = new Date().toISOString();

    db.prepare(
      `UPDATE research_experiments
       SET title = ?, hypothesis = ?, target_category = ?, engines_planned_json = ?,
           dataset_ref = ?, dataset_sha256 = ?, dataset_metadata_json = ?, status = ?, updated_at = ?
       WHERE id = ?`,
    ).run(
      nextTitle,
      nextHypothesis,
      nextCategory,
      JSON.stringify(nextEngines),
      nextDatasetRef,
      nextDatasetSha256,
      nextDatasetMeta,
      nextStatus,
      now,
      existing.id,
    );

    appendServerAuditLog(db, {
      workspaceId: existing.workspaceId ?? null,
      actor: getActorLabel(req),
      action:
        nextStatus !== existing.status
          ? 'research_experiment_status_updated'
          : 'research_experiment_updated',
      resourceType: 'research_experiment',
      resourceId: existing.id,
      details:
        nextStatus !== existing.status
          ? `Transitioned status from ${existing.status} to ${nextStatus}.`
          : `Updated research experiment metadata (${nextTitle}).`,
    });

    res.json({ experiment: getResearchExperimentById(db, existing.id) });
  });

  router.post('/research/experiments/:id/notes', requirePermission(db, config, 'research:manage'), (req, res) => {
    const parsed = CreateExperimentNoteSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getResearchExperimentById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Research experiment not found.', code: 'EXPERIMENT_NOT_FOUND' });
      return;
    }
    const expWorkspaceId = normalizeRequiredWorkspaceId(existing.workspaceId);
    if (!expWorkspaceId) {
      res.status(403).json({
        error: 'Forbidden: research experiment workspace context is invalid.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, expWorkspaceId, 'research:manage')) {
      return;
    }

    try {
      const createdNote = appendResearchExperimentNote(db, {
        experimentId: existing.id,
        author: req.auth.authenticated ? getActorLabel(req) : parsed.data.author,
        note: parsed.data.note,
        workspaceId: expWorkspaceId,
      });

      const updated = getResearchExperimentById(db, existing.id);
      res.status(201).json({ note: createdNote, experiment: updated });
    } catch (error) {
      if (error instanceof WorkspaceInvariantError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      throw error;
    }
  });

  router.post('/research/experiments/:id/jobs', requirePermission(db, config, 'research:manage'), (req, res) => {
    const parsed = LinkExperimentJobSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getResearchExperimentById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Research experiment not found.', code: 'EXPERIMENT_NOT_FOUND' });
      return;
    }
    const expWorkspaceId = normalizeRequiredWorkspaceId(existing.workspaceId);
    if (!expWorkspaceId) {
      res.status(403).json({
        error: 'Forbidden: research experiment workspace context is invalid.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, expWorkspaceId, 'research:manage')) {
      return;
    }
    const job = getJobById(db, parsed.data.jobId);
    if (!job) {
      res.status(404).json({ error: 'Referenced assessment job not found.', code: 'JOB_NOT_FOUND' });
      return;
    }
    if (job.workspaceId !== expWorkspaceId) {
      res.status(403).json({
        error: 'Forbidden: linked job must belong to the same workspace.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }

    linkResearchExperimentJob(db, {
      experimentId: existing.id,
      jobId: job.id,
      linkedBy: getActorLabel(req),
    });
    appendServerAuditLog(db, {
      workspaceId: existing.workspaceId ?? null,
      actor: getActorLabel(req),
      action: 'research_experiment_job_linked',
      resourceType: 'research_experiment',
      resourceId: existing.id,
      details: `jobId=${job.id} linked (state=${job.state}, executionMode=${job.executionMode ?? 'not_recorded'}).`,
    });
    db.prepare('UPDATE research_experiments SET updated_at = ? WHERE id = ?').run(
      new Date().toISOString(),
      existing.id,
    );

    res.status(201).json({ experiment: getResearchExperimentById(db, existing.id) });
  });

  // ---------- CI/CD & DevSecOps ----------

  router.get('/cicd/policies', requirePermission(db, config, 'cicd:read'), (req, res) => {
    const workspaceIds = getAuthorizedWorkspaceIds(req, config, 'cicd:read');
    res.json({ policies: listCicdPolicies(db, { workspaceIds }) });
  });

  router.get('/cicd/policies/:id', requirePermission(db, config, 'cicd:read'), (req, res) => {
    const policy = getCicdPolicyById(db, req.params.id);
    if (!policy) {
      res.status(404).json({ error: 'CI/CD policy not found.', code: 'POLICY_NOT_FOUND' });
      return;
    }
    const policyWorkspaceId = normalizeRequiredWorkspaceId(policy.workspaceId);
    if (!policyWorkspaceId) {
      res.status(403).json({
        error: 'Forbidden: CI/CD policy workspace context is invalid.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, policyWorkspaceId, 'cicd:read')) {
      return;
    }
    res.json({
      policy,
      events: listCicdWebhookEvents(db, policy.id, {
        workspaceIds: [policyWorkspaceId],
      }),
    });
  });

  router.post('/cicd/policies', requirePermission(db, config, 'cicd:manage'), (req, res) => {
    const parsed = CreateCicdPolicySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const workspaceId = resolveCreationWorkspaceId(
      db,
      config,
      req,
      res,
      'cicd:manage',
      parsed.data.workspaceId,
    );
    if (!workspaceId) return;

    const id = `POL-${randomUUID().slice(0, 6).toUpperCase()}`;
    const now = new Date().toISOString();
    const uniqueEngines = Array.from(new Set(parsed.data.requiredEngines));

    db.prepare(
      `INSERT INTO cicd_policies (
         id, workspace_id, name, trigger_type, fail_severity_threshold, required_engines_json,
         export_format, enabled, notes, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      workspaceId,
      parsed.data.name,
      parsed.data.triggerType,
      parsed.data.failSeverityThreshold,
      JSON.stringify(uniqueEngines),
      parsed.data.exportFormat,
      parsed.data.enabled ? 1 : 0,
      parsed.data.notes,
      now,
      now,
    );

    appendServerAuditLog(db, {
      workspaceId,
      actor: getActorLabel(req),
      action: 'cicd_policy_created',
      resourceType: 'cicd_policy',
      resourceId: id,
      details: `Created policy "${parsed.data.name}" (threshold=${parsed.data.failSeverityThreshold}, enabled=${parsed.data.enabled}).`,
    });

    res.status(201).json({ policy: getCicdPolicyById(db, id) });
  });

  router.patch('/cicd/policies/:id', requirePermission(db, config, 'cicd:manage'), (req, res) => {
    const parsed = UpdateCicdPolicySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getCicdPolicyById(db, req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'CI/CD policy not found.', code: 'POLICY_NOT_FOUND' });
      return;
    }
    const existingWorkspaceId = normalizeRequiredWorkspaceId(existing.workspaceId);
    if (!existingWorkspaceId) {
      res.status(403).json({
        error: 'Forbidden: CI/CD policy workspace context is invalid.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, existingWorkspaceId, 'cicd:manage')) {
      return;
    }

    const nextName = parsed.data.name ?? existing.name;
    const nextTrigger = parsed.data.triggerType ?? existing.triggerType;
    const nextThreshold = parsed.data.failSeverityThreshold ?? existing.failSeverityThreshold;
    const nextEngines = parsed.data.requiredEngines
      ? Array.from(new Set(parsed.data.requiredEngines))
      : existing.requiredEngines;
    const nextFormat = parsed.data.exportFormat ?? existing.exportFormat;
    const nextEnabled = parsed.data.enabled !== undefined ? parsed.data.enabled : existing.enabled;
    const nextNotes = parsed.data.notes !== undefined ? parsed.data.notes : existing.notes;
    const now = new Date().toISOString();

    db.prepare(
      `UPDATE cicd_policies
       SET name = ?, trigger_type = ?, fail_severity_threshold = ?, required_engines_json = ?,
           export_format = ?, enabled = ?, notes = ?, updated_at = ?
       WHERE id = ?`,
    ).run(
      nextName,
      nextTrigger,
      nextThreshold,
      JSON.stringify(nextEngines),
      nextFormat,
      nextEnabled ? 1 : 0,
      nextNotes,
      now,
      existing.id,
    );

    appendServerAuditLog(db, {
      workspaceId: existing.workspaceId ?? null,
      actor: getActorLabel(req),
      action: 'cicd_policy_updated',
      resourceType: 'cicd_policy',
      resourceId: existing.id,
      details: `Updated policy "${nextName}" (enabled=${nextEnabled}, threshold=${nextThreshold}).`,
    });

    res.json({ policy: getCicdPolicyById(db, existing.id) });
  });

  router.post('/cicd/policies/:id/evaluate', requirePermission(db, config, 'cicd:manage'), (req, res) => {
    const policy = getCicdPolicyById(db, req.params.id);
    if (!policy) {
      res.status(404).json({ error: 'CI/CD policy not found.', code: 'POLICY_NOT_FOUND' });
      return;
    }
    const policyWorkspaceId = normalizeRequiredWorkspaceId(policy.workspaceId);
    if (!policyWorkspaceId) {
      res.status(403).json({
        error: 'Forbidden: CI/CD policy workspace context is invalid.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, policyWorkspaceId, 'cicd:manage')) {
      return;
    }
    const evaluation = evaluatePolicyAgainstDatabase(db, policy);
    // Local evaluation intentionally allows evaluating disabled policies and records
    // duplicates under 'cicd_local_event_replayed' (distinct from external webhook intake).
    const result = recordCicdEventAtomic(db, {
      policy,
      eventType: 'local_evaluation',
      idempotencyKey: `local-eval-${policy.id}-${randomUUID()}`,
      payloadSha256: computeCicdPayloadSha256({
        policyId: policy.id,
        threshold: policy.failSeverityThreshold,
        requiredEngines: policy.requiredEngines,
        matchingFindingIds: evaluation.matchingFindingIds,
        unavailableEngines: evaluation.unavailableEngines,
        evaluatedAt: evaluation.evaluatedAt,
      }),
      decision: evaluation.decision,
      details: `Local gate evaluation for "${policy.name}": ${evaluation.decision}. ${evaluation.reason}`,
      actor: getActorLabel(req),
      source: 'local_evaluation',
      duplicateAuditAction: 'cicd_local_event_replayed',
    });
    if (result.status === 'duplicate') {
      res.status(409).json({
        error:
          result.sameWorkspace && result.existingEventId
            ? `Duplicate event rejected: idempotency key already recorded as ${result.existingEventId}.`
            : 'Conflict: request could not be recorded with the supplied idempotency key.',
        code: 'DUPLICATE_EVENT',
      });
      return;
    }

    res.json({ evaluation, event: result.event });
  });

  router.get('/cicd/events', requirePermission(db, config, 'cicd:read'), (req, res) => {
    const policyId = queryStrParam(req.query.policyId);
    const workspaceIds = getAuthorizedWorkspaceIds(req, config, 'cicd:read');
    if (policyId) {
      const policy = getCicdPolicyById(db, policyId);
      if (!policy) {
        res.status(404).json({ error: 'CI/CD policy not found.', code: 'POLICY_NOT_FOUND' });
        return;
      }
      const policyWorkspaceId = normalizeRequiredWorkspaceId(policy.workspaceId);
      if (!policyWorkspaceId) {
        res.status(403).json({
          error: 'Forbidden: CI/CD policy workspace context is invalid.',
          code: 'WORKSPACE_FORBIDDEN',
        });
        return;
      }
      if (!assertWorkspaceAccess(db, config, req, res, policyWorkspaceId, 'cicd:read')) {
        return;
      }
    }
    res.json({ events: listCicdWebhookEvents(db, policyId, { workspaceIds }) });
  });

  router.post('/cicd/events/local', requirePermission(db, config, 'cicd:manage'), (req, res) => {
    const parsed = LocalCicdEventSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const policy = getCicdPolicyById(db, parsed.data.policyId);
    if (!policy) {
      res.status(404).json({ error: 'CI/CD policy not found.', code: 'POLICY_NOT_FOUND' });
      return;
    }
    const policyWorkspaceId = normalizeRequiredWorkspaceId(policy.workspaceId);
    if (!policyWorkspaceId) {
      res.status(403).json({
        error: 'Forbidden: CI/CD policy workspace context is invalid.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }
    if (!assertWorkspaceAccess(db, config, req, res, policyWorkspaceId, 'cicd:manage')) {
      return;
    }

    const evaluation = evaluatePolicyAgainstDatabase(db, policy);
    const payloadSha256 = computeCicdPayloadSha256({
      ...parsed.data,
      localEvaluationMode: 'local_demo_only',
    });
    // Local demo events record duplicates under 'cicd_local_event_replayed'
    // (kept separate from external 'cicd_external_webhook_replayed' audit entries).
    const result = recordCicdEventAtomic(db, {
      policy,
      eventType: parsed.data.eventType,
      idempotencyKey: parsed.data.idempotencyKey,
      payloadSha256,
      decision: evaluation.decision,
      details: `Local demo event "${parsed.data.eventType}" (key=${parsed.data.idempotencyKey}) evaluated to ${evaluation.decision}. External webhook auth remains unconfigured.`,
      actor: getActorLabel(req),
      source: 'local_event',
      duplicateAuditAction: 'cicd_local_event_replayed',
    });
    if (result.status === 'duplicate') {
      res.status(409).json({
        error:
          result.sameWorkspace && result.existingEventId
            ? `Duplicate event rejected: idempotency key "${parsed.data.idempotencyKey}" already recorded as ${result.existingEventId}.`
            : 'Conflict: request could not be recorded with the supplied idempotency key.',
        code: 'DUPLICATE_EVENT',
      });
      return;
    }

    res.status(201).json({ event: result.event, evaluation });
  });

  // External webhook intake: blocked until HMAC verification is configured,
  // and strictly HMAC-SHA256 verified with raw-Buffer body, canonical idempotency-bound signature,
  // timestamp replay protection, disabled-policy rejection, and atomic idempotency when enabled.
  router.post('/cicd/webhooks', (req, res) => {
    const verification = verifyWebhookRequest({
      rawBody: req.body,
      signatureHeader:
        typeof req.headers[WEBHOOK_SIGNATURE_HEADER] === 'string'
          ? req.headers[WEBHOOK_SIGNATURE_HEADER]
          : undefined,
      timestampHeader:
        typeof req.headers[WEBHOOK_TIMESTAMP_HEADER] === 'string'
          ? req.headers[WEBHOOK_TIMESTAMP_HEADER]
          : undefined,
      idempotencyKeyHeader:
        typeof req.headers[WEBHOOK_IDEMPOTENCY_HEADER] === 'string'
          ? req.headers[WEBHOOK_IDEMPOTENCY_HEADER]
          : undefined,
      webhookConfig: config.webhook,
    });

    if (!verification.ok) {
      appendServerAuditLog(db, {
        workspaceId: null,
        actor: 'external-webhook',
        action:
          verification.code === 'EXTERNAL_WEBHOOK_BLOCKED'
            ? 'cicd_external_webhook_blocked'
            : 'cicd_external_webhook_rejected',
        resourceType: 'cicd_webhook',
        resourceId: verification.code,
        details: `Rejected webhook intake (${verification.code}): ${verification.error}`,
      });
      res.status(verification.status).json({
        error: verification.error,
        code: verification.code,
      });
      return;
    }

    const rawBody = req.body as Buffer;
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawBody.toString('utf8'));
    } catch {
      appendServerAuditLog(db, {
        workspaceId: null,
        actor: 'external-webhook',
        action: 'cicd_external_webhook_rejected',
        resourceType: 'cicd_webhook',
        resourceId: 'INVALID_JSON',
        details: 'Rejected signed webhook with malformed JSON body.',
      });
      res.status(400).json({ error: 'Malformed JSON webhook payload.', code: 'INVALID_JSON' });
      return;
    }

    const parsedPayload = SignedWebhookPayloadSchema.safeParse(parsedJson);
    if (!parsedPayload.success) {
      appendServerAuditLog(db, {
        workspaceId: null,
        actor: 'external-webhook',
        action: 'cicd_external_webhook_rejected',
        resourceType: 'cicd_webhook',
        resourceId: 'VALIDATION_ERROR',
        details: `Rejected signed webhook payload schema failure: ${formatZodError(parsedPayload.error)}`,
      });
      res.status(400).json({ error: formatZodError(parsedPayload.error), code: 'VALIDATION_ERROR' });
      return;
    }

    const policy = getCicdPolicyById(db, parsedPayload.data.policyId);
    if (!policy) {
      appendServerAuditLog(db, {
        workspaceId: null,
        actor: 'external-webhook:hmac-verified',
        action: 'cicd_external_webhook_rejected',
        resourceType: 'cicd_webhook',
        resourceId: 'POLICY_NOT_FOUND',
        details: 'Rejected HMAC-verified webhook targeting an unknown CI/CD policy.',
      });
      res.status(404).json({ error: 'Referenced CI/CD policy not found.', code: 'POLICY_NOT_FOUND' });
      return;
    }
    const webhookPolicyWs = normalizeRequiredWorkspaceId(policy.workspaceId);
    if (!webhookPolicyWs) {
      appendServerAuditLog(db, {
        workspaceId: null,
        actor: 'external-webhook:hmac-verified',
        action: 'cicd_external_webhook_rejected',
        resourceType: 'cicd_policy',
        resourceId: policy.id,
        details: 'Rejected HMAC-verified webhook targeting a CI/CD policy with invalid workspace context.',
      });
      res.status(403).json({
        error: 'Forbidden: CI/CD policy workspace context is invalid.',
        code: 'WORKSPACE_FORBIDDEN',
      });
      return;
    }
    if (!policy.enabled) {
      appendServerAuditLog(db, {
        workspaceId: policy.workspaceId ?? null,
        actor: 'external-webhook',
        action: 'cicd_external_webhook_rejected',
        resourceType: 'cicd_policy',
        resourceId: policy.id,
        details: `Rejected HMAC-verified webhook targeting disabled policy "${policy.name}".`,
      });
      res.status(409).json({
        error: `CI/CD policy "${policy.name}" is disabled and cannot accept webhook events.`,
        code: 'POLICY_DISABLED',
      });
      return;
    }

    const evaluation = evaluatePolicyAgainstDatabase(db, policy);
    let result;
    try {
      result = recordCicdEventAtomic(db, {
        policy,
        eventType: parsedPayload.data.eventType,
        idempotencyKey: verification.idempotencyKey,
        payloadSha256: verification.payloadSha256,
        decision: evaluation.decision,
        actor: 'external-webhook:hmac-verified',
        source: 'external_webhook',
        requireEnabledPolicy: true,
        auditAction: 'cicd_signed_webhook_accepted',
        duplicateAuditAction: 'cicd_external_webhook_replayed',
        details: `Accepted HMAC-verified webhook "${parsedPayload.data.eventType}" for policy "${policy.name}" (decision=${evaluation.decision}).`,
      });
    } catch (error) {
      if (error instanceof WorkspaceInvariantError) {
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      throw error;
    }
    if (result.status === 'duplicate') {
      res.status(409).json({
        error:
          result.sameWorkspace && result.existingEventId
            ? `Duplicate webhook rejected: idempotency key already recorded as ${result.existingEventId}.`
            : 'Conflict: request could not be recorded with the supplied idempotency key.',
        code: 'DUPLICATE_EVENT',
      });
      return;
    }

    res.status(201).json({ event: result.event, evaluation });
  });

  router.get('/cicd/sarif', requirePermission(db, config, 'reports:export'), (req, res) => {
    const findings = listFindings(db, {
      workspaceIds: getAuthorizedWorkspaceIds(req, config, 'reports:export'),
    });
    res.json(buildSarifExport(findings));
  });

  // ---------- Governance & Compliance ----------

  router.get('/governance/controls', requirePermission(db, config, 'governance:read'), (req, res) => {
    const allowedWs = getAuthorizedWorkspaceIds(req, config, 'governance:read');
    const controls = listGovernanceControls(db, {
      q: queryStrParam(req.query.q),
      framework: queryStrParam(req.query.framework),
      domain: queryStrParam(req.query.domain),
      status: queryStrParam(req.query.status),
      workspaceIds: allowedWs,
    });
    res.json({ controls });
  });

  router.get('/governance/controls/:id', requirePermission(db, config, 'governance:read'), (req, res) => {
    const allowedWs = getAuthorizedWorkspaceIds(req, config, 'governance:read');
    const control = getGovernanceControlById(db, req.params.id, { workspaceIds: allowedWs });
    if (!control) {
      res.status(404).json({ error: 'Governance control not found.', code: 'CONTROL_NOT_FOUND' });
      return;
    }
    res.json({ control });
  });

  router.post(
    '/governance/controls',
    requirePermission(db, config, 'governance:manage', { globalAdminOnly: true }),
    (req, res) => {
      const parsed = CreateGovernanceControlSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
        return;
      }
      const dup = db
        .prepare('SELECT id FROM governance_controls WHERE framework = ? AND control_code = ?')
        .get(parsed.data.framework, parsed.data.controlCode) as { id: string } | undefined;
      if (dup) {
        res.status(409).json({
          error: `Control "${parsed.data.framework} ${parsed.data.controlCode}" already exists (${dup.id}).`,
          code: 'DUPLICATE_CONTROL',
        });
        return;
      }

      const id = `GOV-${randomUUID().slice(0, 6).toUpperCase()}`;
      const now = new Date().toISOString();

      db.prepare(
        `INSERT INTO governance_controls (id, framework, control_code, title, domain, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        id,
        parsed.data.framework,
        parsed.data.controlCode,
        parsed.data.title,
        parsed.data.domain,
        parsed.data.status,
        now,
      );

      appendServerAuditLog(db, {
        workspaceId: null,
        actor: getActorLabel(req),
        action: 'governance_control_created',
        resourceType: 'governance_control',
        resourceId: id,
        details: `Created control ${parsed.data.framework} ${parsed.data.controlCode} (status=${parsed.data.status}).`,
      });

      const allowedWs = getAuthorizedWorkspaceIds(req, config, 'governance:read');
      res.status(201).json({ control: getGovernanceControlById(db, id, { workspaceIds: allowedWs }) });
    },
  );

  router.patch(
    '/governance/controls/:id',
    requirePermission(db, config, 'governance:manage', { globalAdminOnly: true }),
    (req, res) => {
      const parsed = UpdateGovernanceControlSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
        return;
      }
      const existing = getGovernanceControlById(db, req.params.id, {
        workspaceIds: getAuthorizedWorkspaceIds(req, config, 'governance:read'),
      });
      if (!existing) {
        res.status(404).json({ error: 'Governance control not found.', code: 'CONTROL_NOT_FOUND' });
        return;
      }

      const nextFramework = parsed.data.framework ?? existing.framework;
      const nextCode = parsed.data.controlCode ?? existing.controlCode;
      const nextTitle = parsed.data.title ?? existing.title;
      const nextDomain = parsed.data.domain ?? existing.domain;
      const nextStatus = parsed.data.status ?? existing.status;

      if (nextFramework !== existing.framework || nextCode !== existing.controlCode) {
        const dup = db
          .prepare(
            'SELECT id FROM governance_controls WHERE framework = ? AND control_code = ? AND id <> ?',
          )
          .get(nextFramework, nextCode, existing.id) as { id: string } | undefined;
        if (dup) {
          res.status(409).json({
            error: `Control "${nextFramework} ${nextCode}" already exists (${dup.id}).`,
            code: 'DUPLICATE_CONTROL',
          });
          return;
        }
      }

      db.prepare(
        `UPDATE governance_controls
         SET framework = ?, control_code = ?, title = ?, domain = ?, status = ?
         WHERE id = ?`,
      ).run(nextFramework, nextCode, nextTitle, nextDomain, nextStatus, existing.id);

      appendServerAuditLog(db, {
        workspaceId: null,
        actor: getActorLabel(req),
        action:
          nextStatus !== existing.status
            ? 'governance_control_reviewed'
            : 'governance_control_updated',
        resourceType: 'governance_control',
        resourceId: existing.id,
        details:
          nextStatus !== existing.status
            ? `Status changed from ${existing.status} to ${nextStatus}.${
                parsed.data.reviewNote ? ` Note: ${parsed.data.reviewNote}` : ''
              }`
            : `Updated control ${nextFramework} ${nextCode}.${
                parsed.data.reviewNote ? ` Note: ${parsed.data.reviewNote}` : ''
              }`,
      });

      const allowedWs = getAuthorizedWorkspaceIds(req, config, 'governance:read');
      res.json({ control: getGovernanceControlById(db, existing.id, { workspaceIds: allowedWs }) });
    },
  );

  router.post('/governance/controls/:id/evidence', requirePermission(db, config, 'governance:manage'), (req, res) => {
    const parsed = CreateGovernanceEvidenceLinkSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: formatZodError(parsed.error), code: 'VALIDATION_ERROR' });
      return;
    }
    const existing = getGovernanceControlById(db, req.params.id, {
      workspaceIds: getAuthorizedWorkspaceIds(req, config, 'governance:read'),
    });
    if (!existing) {
      res.status(404).json({ error: 'Governance control not found.', code: 'CONTROL_NOT_FOUND' });
      return;
    }

    let evidenceWorkspaceId: string | null = null;
    if (parsed.data.findingId) {
      const finding = getFindingById(db, parsed.data.findingId);
      if (!finding) {
        res.status(404).json({ error: 'Referenced finding not found.', code: 'FINDING_NOT_FOUND' });
        return;
      }
      if (!finding.workspaceId || !finding.workspaceId.trim()) {
        res.status(403).json({
          error: 'Forbidden: referenced finding has no valid workspace.',
          code: 'WORKSPACE_FORBIDDEN',
        });
        return;
      }
      if (parsed.data.workspaceId && parsed.data.workspaceId !== finding.workspaceId) {
        res.status(403).json({
          error: 'Forbidden: supplied workspaceId does not match the referenced finding workspace.',
          code: 'WORKSPACE_FORBIDDEN',
        });
        return;
      }
      if (!assertWorkspaceAccess(db, config, req, res, finding.workspaceId, 'governance:manage')) {
        return;
      }
      evidenceWorkspaceId = finding.workspaceId;
    } else if (req.auth.authenticated && req.auth.user) {
      if (req.auth.user.globalRole === 'platform_admin') {
        if (parsed.data.workspaceId) {
          const resolvedWs = resolveCreationWorkspaceId(
            db,
            config,
            req,
            res,
            'governance:manage',
            parsed.data.workspaceId,
          );
          if (!resolvedWs) return;
          evidenceWorkspaceId = resolvedWs;
        } else {
          // Global findingless evidence on shared controls is permitted only for platform_admin.
          evidenceWorkspaceId = null;
        }
      } else {
        // Workspace-scoped users MUST attach findingless evidence strictly within an authorized workspace.
        const resolvedWs = resolveCreationWorkspaceId(
          db,
          config,
          req,
          res,
          'governance:manage',
          parsed.data.workspaceId,
        );
        if (!resolvedWs) return;
        evidenceWorkspaceId = resolvedWs;
      }
    } else if (parsed.data.workspaceId) {
      const resolvedWs = resolveCreationWorkspaceId(
        db,
        config,
        req,
        res,
        'governance:manage',
        parsed.data.workspaceId,
      );
      if (!resolvedWs) return;
      evidenceWorkspaceId = resolvedWs;
    }

    const linkId = `EVL-${randomUUID().slice(0, 6).toUpperCase()}`;
    const now = new Date().toISOString();

    // Attaching evidence MUST NOT automatically mark a control satisfied/reviewed.
    db.prepare(
      `INSERT INTO governance_evidence_links (
         id, control_id, workspace_id, finding_id, evidence_note, provenance, created_at
       ) VALUES (?, ?, ?, ?, ?, 'backend_persisted', ?)`,
    ).run(
      linkId,
      existing.id,
      evidenceWorkspaceId,
      parsed.data.findingId ?? null,
      parsed.data.evidenceNote,
      now,
    );

    appendServerAuditLog(db, {
      workspaceId: evidenceWorkspaceId,
      actor: getActorLabel(req),
      action: 'governance_evidence_linked',
      resourceType: 'governance_control',
      resourceId: existing.id,
      details: `Linked evidence ${linkId}${
        parsed.data.findingId ? ` (findingId=${parsed.data.findingId})` : ''
      }. Control status remains "${existing.status}" pending manual review.`,
    });

    const allowedWs = getAuthorizedWorkspaceIds(req, config, 'governance:read');
    res.status(201).json({
      control: getGovernanceControlById(db, existing.id, { workspaceIds: allowedWs }),
      linkId,
    });
  });

  router.delete('/governance/evidence/:linkId', requirePermission(db, config, 'governance:manage'), (req, res) => {
    const link = db
      .prepare('SELECT id, control_id, workspace_id, finding_id FROM governance_evidence_links WHERE id = ?')
      .get(req.params.linkId) as
      | { id: string; control_id: string; workspace_id: string | null; finding_id: string | null }
      | undefined;
    if (!link) {
      res.status(404).json({ error: 'Evidence link not found.', code: 'EVIDENCE_LINK_NOT_FOUND' });
      return;
    }

    let resolvedWorkspaceId: string | null = link.workspace_id;
    if (link.finding_id) {
      const finding = getFindingById(db, link.finding_id);
      if (!finding || !finding.workspaceId || !finding.workspaceId.trim()) {
        if (req.auth.authenticated && req.auth.user?.globalRole !== 'platform_admin') {
          res.status(403).json({
            error: 'Forbidden: referenced finding workspace cannot be verified.',
            code: 'WORKSPACE_FORBIDDEN',
          });
          return;
        }
      } else {
        if (!assertWorkspaceAccess(db, config, req, res, finding.workspaceId, 'governance:manage')) {
          return;
        }
        resolvedWorkspaceId = finding.workspaceId;
      }
    } else if (link.workspace_id) {
      if (!assertWorkspaceAccess(db, config, req, res, link.workspace_id, 'governance:manage')) {
        return;
      }
    } else if (req.auth.authenticated && req.auth.user?.globalRole !== 'platform_admin') {
      appendServerAuditLog(db, {
        workspaceId: null,
        actor: getActorLabel(req),
        action: 'authorization_denied',
        resourceType: 'governance_evidence_link',
        resourceId: link.id,
        details: 'Denied non-admin deletion of global findingless governance evidence link.',
      });
      res.status(403).json({
        error: 'Forbidden: only platform administrators can remove global findingless evidence links.',
        code: 'FORBIDDEN',
      });
      return;
    }

    db.prepare('DELETE FROM governance_evidence_links WHERE id = ?').run(link.id);
    appendServerAuditLog(db, {
      workspaceId: resolvedWorkspaceId,
      actor: getActorLabel(req),
      action: 'governance_evidence_removed',
      resourceType: 'governance_control',
      resourceId: link.control_id,
      details: `Removed evidence link ${link.id}${
        link.finding_id ? ` (findingId=${link.finding_id})` : ''
      }.`,
    });

    const allowedWs = getAuthorizedWorkspaceIds(req, config, 'governance:read');
    res.json({
      deleted: true,
      id: link.id,
      control: getGovernanceControlById(db, link.control_id, { workspaceIds: allowedWs }),
    });
  });

  router.get('/audit', requirePermission(db, config, 'audit:read'), (req, res) => {
    const allowedWs = getAuthorizedWorkspaceIds(req, config, 'audit:read');
    let rows: Array<Record<string, unknown>>;
    if (Array.isArray(allowedWs)) {
      if (allowedWs.length === 0) {
        res.json({ logs: [] });
        return;
      }
      const placeholders = allowedWs.map(() => '?').join(', ');
      rows = db
        .prepare(
          `SELECT * FROM audit_logs WHERE workspace_id IN (${placeholders}) ORDER BY created_at DESC LIMIT 100`,
        )
        .all(...allowedWs) as Array<Record<string, unknown>>;
    } else {
      rows = db
        .prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 100')
        .all() as Array<Record<string, unknown>>;
    }
    res.json({
      logs: rows.map((row) => ({
        id: String(row.id),
        workspaceId: row.workspace_id ? String(row.workspace_id) : null,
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
