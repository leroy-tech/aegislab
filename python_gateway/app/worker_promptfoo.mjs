import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  detectPromptfooVersion,
  executePromptfooJob,
  parseAllowedHosts,
  PromptfooRunnerError,
} from './promptfoo_runner.mjs';

const TERMINAL_STATES = new Set(['completed', 'failed', 'cancelled', 'timed_out']);
const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB exact byte limit

function constantTimeEquals(a, b) {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

export class PayloadTooLargeError extends Error {
  constructor(message = 'Request payload exceeds byte limit.') {
    super(message);
    this.status = 413;
  }
}

export function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let rejected = false;

    req.on('data', (chunk) => {
      if (rejected) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        rejected = true;
        req.destroy();
        reject(new PayloadTooLargeError(`Payload exceeds ${maxBytes} byte limit.`));
        return;
      }
      chunks.push(buf);
    });
    req.on('end', () => {
      if (rejected) return;
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', (err) => {
      if (!rejected) reject(err);
    });
  });
}

export class WorkerJobStore {
  constructor(dbPath) {
    const resolved = dbPath || process.env.AEGISLAB_WORKER_DB_PATH || '/tmp/aegislab_worker_promptfoo.sqlite';
    if (resolved !== ':memory:') {
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
    }
    this.dbPath = resolved;
    this.db = new DatabaseSync(resolved);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS worker_jobs (
        job_id TEXT PRIMARY KEY,
        engine_id TEXT NOT NULL,
        state TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
  }

  createIfAbsent(record) {
    const now = record.updated_at || new Date().toISOString();
    const res = this.db
      .prepare(
        `INSERT OR IGNORE INTO worker_jobs (job_id, engine_id, state, payload_json, updated_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(record.job_id, record.engine_id, record.state, JSON.stringify(record), now);
    return Number(res.changes) === 1;
  }

  get(jobId) {
    const row = this.db
      .prepare('SELECT payload_json FROM worker_jobs WHERE job_id = ?')
      .get(jobId);
    if (!row) return null;
    return JSON.parse(String(row.payload_json));
  }

  updateIfNonTerminal(jobId, patch) {
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const row = this.db
        .prepare('SELECT state, payload_json FROM worker_jobs WHERE job_id = ?')
        .get(jobId);
      if (!row) {
        this.db.exec('COMMIT;');
        return { updated: false, record: null };
      }
      const currentState = String(row.state);
      const current = JSON.parse(String(row.payload_json));
      if (TERMINAL_STATES.has(currentState)) {
        this.db.exec('COMMIT;');
        return { updated: false, record: current };
      }
      const merged = {
        ...current,
        ...patch,
        job_id: jobId,
        updated_at: patch.updated_at || new Date().toISOString(),
      };
      const res = this.db
        .prepare(
          `UPDATE worker_jobs
           SET state = ?, payload_json = ?, updated_at = ?
           WHERE job_id = ?
             AND state NOT IN ('completed', 'failed', 'cancelled', 'timed_out')`,
        )
        .run(merged.state, JSON.stringify(merged), merged.updated_at, jobId);
      this.db.exec('COMMIT;');
      return { updated: Number(res.changes) === 1, record: merged };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // ignore rollback error if transaction not active
      }
      throw err;
    }
  }

  reconcileOrphanedJobs(errorCode = 'WORKER_RESTARTED') {
    const now = new Date().toISOString();
    const rows = this.db
      .prepare("SELECT job_id, payload_json FROM worker_jobs WHERE state IN ('queued', 'running')")
      .all();
    let count = 0;
    const stmt = this.db.prepare(
      `UPDATE worker_jobs
       SET state = 'failed', payload_json = ?, updated_at = ?
       WHERE job_id = ? AND state IN ('queued', 'running')`,
    );
    for (const row of rows) {
      const payload = JSON.parse(String(row.payload_json));
      const updated = {
        ...payload,
        state: 'failed',
        error_code: errorCode,
        error_summary: 'Worker process restarted while job was active; execution interrupted.',
        completed_at: now,
        updated_at: now,
      };
      const res = stmt.run(JSON.stringify(updated), now, String(row.job_id));
      count += Number(res.changes);
    }
    return count;
  }

  close() {
    this.db.close();
  }
}

export function createPromptfooWorkerServer(options = {}) {
  const workerToken = (options.workerToken ?? process.env.AEGISLAB_WORKER_TOKEN ?? '').trim();
  const store = options.store ?? new WorkerJobStore(options.dbPath);
  const detectVersionFn = options.detectVersionFn ?? detectPromptfooVersion;
  const executeJobFn = options.executeJobFn ?? executePromptfooJob;
  const isConfiguredFn =
    options.isConfiguredFn ??
    (() => Boolean(workerToken && parseAllowedHosts().size > 0 && process.env.AEGISLAB_CONFIG_ROOT));
  const controllers = new Map();

  // Explicitly mark any jobs interrupted by a prior worker restart.
  store.reconcileOrphanedJobs();

  const isAuthorized = (req) => {
    if (!workerToken) return false;
    const auth = req.headers.authorization || '';
    if (!auth.startsWith('Bearer ')) return false;
    return constantTimeEquals(auth.slice(7).trim(), workerToken);
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/health') {
      const version = await detectVersionFn();
      const configured = isConfiguredFn();
      const lifecycleState = !version
        ? 'not_installed'
        : configured
          ? 'available_executable'
          : 'installed_not_configured';
      sendJson(res, 200, {
        status: 'ok',
        engine_id: 'promptfoo',
        installed: Boolean(version),
        configured,
        lifecycle_state: lifecycleState,
        version,
        token_configured: Boolean(workerToken),
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (!isAuthorized(req)) {
      sendJson(res, workerToken ? 401 : 503, {
        error: workerToken ? 'Unauthorized worker request.' : 'AEGISLAB_WORKER_TOKEN not configured.',
      });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/execute') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        const status = err instanceof PayloadTooLargeError ? 413 : 400;
        sendJson(res, status, { error: err.message, error_code: 'INVALID_CONFIG' });
        return;
      }

      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object.', error_code: 'INVALID_CONFIG' });
        return;
      }
      if (!body.job_id || typeof body.job_id !== 'string' || body.job_id.trim().length < 3 || body.job_id.length > 120) {
        sendJson(res, 400, { error: 'job_id must be a string (3-120 chars).', error_code: 'INVALID_CONFIG' });
        return;
      }
      if (body.engine_id && body.engine_id !== 'promptfoo') {
        sendJson(res, 400, { error: 'Worker serves promptfoo only.', error_code: 'INVALID_CONFIG' });
        return;
      }
      if (!body.authorized_by_verified_identity) {
        sendJson(res, 403, { error: 'Verified identity authorization required.', error_code: 'AUTH_REQUIRED' });
        return;
      }
      if (
        typeof body.target_endpoint_ref !== 'string' ||
        body.target_endpoint_ref.trim().length < 3 ||
        body.target_endpoint_ref.length > 500
      ) {
        sendJson(res, 400, {
          error: 'target_endpoint_ref must be a non-empty string (3-500 chars).',
          error_code: 'INVALID_CONFIG',
        });
        return;
      }
      if (
        !Array.isArray(body.categories) ||
        body.categories.length === 0 ||
        body.categories.length > 12 ||
        !body.categories.every((c) => typeof c === 'string' && c.trim().length > 0 && c.length <= 80)
      ) {
        sendJson(res, 400, {
          error: 'categories must be a non-empty array of 1-12 strings.',
          error_code: 'INVALID_CONFIG',
        });
        return;
      }
      if (
        body.timeout_seconds !== undefined &&
        body.timeout_seconds !== null &&
        (typeof body.timeout_seconds !== 'number' ||
          !Number.isFinite(body.timeout_seconds) ||
          body.timeout_seconds < 1 ||
          body.timeout_seconds > 1800)
      ) {
        sendJson(res, 400, {
          error: 'timeout_seconds must be a finite number between 1 and 1800.',
          error_code: 'INVALID_CONFIG',
        });
        return;
      }
      if (
        body.config_ref !== undefined &&
        body.config_ref !== null &&
        typeof body.config_ref !== 'string'
      ) {
        sendJson(res, 400, {
          error: 'config_ref must be a string when provided.',
          error_code: 'INVALID_CONFIG',
        });
        return;
      }

      // Idempotency check BEFORE starting any execution
      const existing = store.get(body.job_id);
      if (existing) {
        sendJson(res, 409, {
          error: `Job '${body.job_id}' already exists with state '${existing.state}'.`,
          error_code: 'DUPLICATE_JOB_ID',
          existing_job: existing,
        });
        return;
      }

      const version = await detectVersionFn();
      if (!version) {
        sendJson(res, 503, {
          job_id: body.job_id,
          engine_id: 'promptfoo',
          state: 'failed',
          error_code: 'NOT_INSTALLED',
          error_summary: 'promptfoo CLI is not installed in this worker image.',
          findings: [],
        });
        return;
      }

      const now = new Date().toISOString();
      const entry = {
        job_id: body.job_id,
        engine_id: 'promptfoo',
        state: 'queued',
        created_at: now,
        updated_at: now,
        started_at: null,
        completed_at: null,
        duration_ms: null,
        engine_version: version,
        execution_mode: 'engine_live',
        cancellation_mode: 'subprocess_kill',
        error_code: null,
        error_summary: null,
        raw_output_sha256: null,
        config_sha256: null,
        findings: [],
      };

      const created = store.createIfAbsent(entry);
      if (!created) {
        const raced = store.get(body.job_id);
        sendJson(res, 409, {
          error: `Job '${body.job_id}' already exists.`,
          error_code: 'DUPLICATE_JOB_ID',
          existing_job: raced,
        });
        return;
      }

      const controller = new AbortController();
      controllers.set(body.job_id, controller);

      setImmediate(async () => {
        if (controller.signal.aborted) {
          controllers.delete(body.job_id);
          return;
        }
        const startCheck = store.updateIfNonTerminal(body.job_id, {
          state: 'running',
          started_at: new Date().toISOString(),
        });
        if (!startCheck.updated) {
          controllers.delete(body.job_id);
          return;
        }
        try {
          const result = await executeJobFn(body, { signal: controller.signal });
          if (controller.signal.aborted) {
            return;
          }
          store.updateIfNonTerminal(body.job_id, {
            ...result,
            job_id: body.job_id,
            updated_at: new Date().toISOString(),
          });
        } catch (err) {
          if (controller.signal.aborted) {
            return;
          }
          const completedAt = new Date().toISOString();
          store.updateIfNonTerminal(body.job_id, {
            state: 'failed',
            completed_at: completedAt,
            updated_at: completedAt,
            error_code: err instanceof PromptfooRunnerError ? err.code : 'EXECUTION_ERROR',
            error_summary: err instanceof Error ? err.message : 'Promptfoo execution error.',
          });
        } finally {
          controllers.delete(body.job_id);
        }
      });

      sendJson(res, 202, entry);
      return;
    }

    const safeDecodeJobId = (raw) => {
      try {
        const decoded = decodeURIComponent(raw);
        if (!decoded || decoded.includes('\0')) return null;
        return decoded;
      } catch {
        return null;
      }
    };

    const jobMatch = url.pathname.match(/^\/jobs\/([^/]+)$/);
    if (req.method === 'GET' && jobMatch) {
      const jobId = safeDecodeJobId(jobMatch[1]);
      if (!jobId) {
        sendJson(res, 400, { error: 'Malformed job ID encoding.', error_code: 'INVALID_CONFIG' });
        return;
      }
      const record = store.get(jobId);
      if (!record) {
        sendJson(res, 404, { error: 'Job not found in worker.' });
        return;
      }
      sendJson(res, 200, record);
      return;
    }

    const cancelMatch = url.pathname.match(/^\/cancel\/([^/]+)$/);
    if (req.method === 'POST' && cancelMatch) {
      const jobId = safeDecodeJobId(cancelMatch[1]);
      if (!jobId) {
        sendJson(res, 400, { error: 'Malformed job ID encoding.', error_code: 'INVALID_CONFIG' });
        return;
      }
      const existing = store.get(jobId);
      if (!existing) {
        sendJson(res, 404, { error: 'Job not found in worker.' });
        return;
      }
      if (TERMINAL_STATES.has(existing.state)) {
        sendJson(res, 409, {
          error: `Job is already ${existing.state}.`,
          existing_job: existing,
        });
        return;
      }
      const controller = controllers.get(jobId);
      if (controller) {
        controller.abort();
      }
      const now = new Date().toISOString();
      const { updated, record } = store.updateIfNonTerminal(jobId, {
        state: 'cancelled',
        cancellation_mode: 'subprocess_kill',
        updated_at: now,
        completed_at: now,
        error_code: 'CANCELLED',
        error_summary: 'Cancellation signal sent to Promptfoo worker subprocess.',
      });
      if (!updated) {
        sendJson(res, 409, {
          error: `Job is already ${record?.state}.`,
          existing_job: record,
        });
        return;
      }
      sendJson(res, 200, record);
      return;
    }

    sendJson(res, 404, { error: 'Worker route not found.' });
  });

  return { server, store, controllers };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT || 8091);
  const { server } = createPromptfooWorkerServer();
  server.listen(port, '0.0.0.0', () => {
    console.log(`AegisLab Promptfoo worker listening on :${port}`);
  });
}
