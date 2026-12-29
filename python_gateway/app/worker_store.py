"""Stdlib-only durable SQLite store & guarded worker lifecycle helpers.

Shared by isolated Python engine workers (worker_server.py), store.py, and
stdlib unit tests without requiring Pydantic or FastAPI.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from .runners.base import CancelToken, RunnerRequest
from .security import RunnerError

TERMINAL_STATES = frozenset({"completed", "failed", "cancelled", "timed_out"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class WorkerSqliteStore:
    """Stdlib-only durable SQLite job store for isolated Python engine workers.

    Provides atomic idempotency (create_if_absent), guarded terminal state
    transitions (update_if_non_terminal), and restart orphan reconciliation.
    """

    def __init__(self, db_path: Optional[str] = None) -> None:
        resolved = db_path or os.environ.get("AEGISLAB_WORKER_DB_PATH", "/tmp/aegislab_worker_jobs.sqlite")
        if resolved != ":memory:":
            Path(resolved).parent.mkdir(parents=True, exist_ok=True)
        self.db_path = resolved
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS worker_jobs (
                    job_id TEXT PRIMARY KEY,
                    engine_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def create_if_absent(self, record: dict[str, object]) -> bool:
        job_id = str(record["job_id"])
        engine_id = str(record["engine_id"])
        state = str(record["state"])
        updated_at = str(record.get("updated_at") or _utc_now_iso())
        with self._lock:
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO worker_jobs (job_id, engine_id, state, payload_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (job_id, engine_id, state, json.dumps(record), updated_at),
            )
            self._conn.commit()
            return cursor.rowcount == 1

    def get(self, job_id: str) -> Optional[dict[str, object]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM worker_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        if not row:
            return None
        return json.loads(str(row[0]))

    def update_if_non_terminal(self, job_id: str, patch: dict[str, object]) -> tuple[bool, Optional[dict[str, object]]]:
        """Atomically merge patch into stored job ONLY if current state is not terminal."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT state, payload_json FROM worker_jobs WHERE job_id = ?",
                    (job_id,),
                ).fetchone()
                if not row:
                    self._conn.execute("COMMIT")
                    return False, None
                current_state = str(row[0])
                current_payload = json.loads(str(row[1]))
                if current_state in TERMINAL_STATES:
                    self._conn.execute("COMMIT")
                    return False, current_payload
                merged = {**current_payload, **patch, "job_id": job_id}
                new_state = str(merged.get("state") or current_state)
                updated_at = str(merged.get("updated_at") or _utc_now_iso())
                merged["updated_at"] = updated_at
                cursor = self._conn.execute(
                    """
                    UPDATE worker_jobs
                    SET state = ?, payload_json = ?, updated_at = ?
                    WHERE job_id = ?
                      AND state NOT IN ('completed', 'failed', 'cancelled', 'timed_out')
                    """,
                    (new_state, json.dumps(merged), updated_at, job_id),
                )
                self._conn.execute("COMMIT")
                return cursor.rowcount == 1, merged
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def reconcile_orphaned_jobs(self, error_code: str = "WORKER_RESTARTED") -> int:
        """Transition queued/running jobs left behind after worker restart to failed."""
        now = _utc_now_iso()
        count = 0
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute(
                    "SELECT job_id, payload_json FROM worker_jobs WHERE state IN ('queued', 'running')"
                ).fetchall()
                for job_id, raw_json in rows:
                    payload = json.loads(str(raw_json))
                    payload.update(
                        {
                            "state": "failed",
                            "error_code": error_code,
                            "error_summary": "Worker process restarted while job was active; execution interrupted.",
                            "completed_at": now,
                            "updated_at": now,
                        }
                    )
                    self._conn.execute(
                        """
                        UPDATE worker_jobs
                        SET state = 'failed', payload_json = ?, updated_at = ?
                        WHERE job_id = ? AND state IN ('queued', 'running')
                        """,
                        (json.dumps(payload), now, str(job_id)),
                    )
                    count += 1
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
        return count

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def run_job_background(
    job_id: str,
    runner_req: RunnerRequest,
    token: CancelToken,
    *,
    store: WorkerSqliteStore,
    executor_fn: Callable[[RunnerRequest, CancelToken], object],
    lock: threading.Lock,
    cancel_tokens: dict[str, CancelToken],
) -> None:
    """Execute a worker job in a background thread with guarded terminal transitions."""
    started_at = _utc_now_iso()
    if token.is_cancelled():
        with lock:
            cancel_tokens.pop(job_id, None)
        return

    updated, _ = store.update_if_non_terminal(
        job_id,
        {"state": "running", "started_at": started_at, "updated_at": started_at},
    )
    if not updated:
        with lock:
            cancel_tokens.pop(job_id, None)
        return

    try:
        result = executor_fn(runner_req, token)
        if token.is_cancelled():
            return
        payload = result.to_dict() if hasattr(result, "to_dict") else dict(result)  # type: ignore[arg-type]
        payload["job_id"] = job_id
        payload["updated_at"] = _utc_now_iso()
        store.update_if_non_terminal(job_id, payload)
    except RunnerError as exc:
        if token.is_cancelled():
            return
        completed_at = _utc_now_iso()
        store.update_if_non_terminal(
            job_id,
            {
                "state": "failed",
                "error_code": exc.code,
                "error_summary": exc.message,
                "completed_at": completed_at,
                "updated_at": completed_at,
                "findings": [],
            },
        )
    except Exception as exc:
        if token.is_cancelled():
            return
        completed_at = _utc_now_iso()
        store.update_if_non_terminal(
            job_id,
            {
                "state": "failed",
                "error_code": "EXECUTION_ERROR",
                "error_summary": f"{exc.__class__.__name__}: unexpected worker failure",
                "completed_at": completed_at,
                "updated_at": completed_at,
                "findings": [],
            },
        )
    finally:
        with lock:
            cancel_tokens.pop(job_id, None)


def cancel_worker_job_record(
    job_id: str,
    *,
    store: WorkerSqliteStore,
    lock: threading.Lock,
    cancel_tokens: dict[str, CancelToken],
) -> tuple[int, dict[str, object]]:
    """Guarded cancel helper shared by HTTP route and unit tests."""
    with lock:
        existing = store.get(job_id)
        if not existing:
            return 404, {"error": "Job not found in worker."}
        if str(existing.get("state")) in TERMINAL_STATES:
            return 409, {
                "error": f"Job is already {existing['state']}.",
                "existing_job": existing,
            }
        token = cancel_tokens.get(job_id)

    mode = token.cancel() if token is not None else "cooperative"
    now = _utc_now_iso()
    with lock:
        updated, record = store.update_if_non_terminal(
            job_id,
            {
                "state": "cancelled",
                "cancellation_mode": mode,
                "error_code": "CANCELLED",
                "error_summary": f"Cancelled by operator ({mode}).",
                "completed_at": now,
                "updated_at": now,
            },
        )
        if not updated:
            return 409, {
                "error": f"Job is already {record.get('state') if record else 'unknown'}.",
                "existing_job": record,
            }
        return 200, record or {}
