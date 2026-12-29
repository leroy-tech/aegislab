"""Persistent SQLite job-store abstraction for AegisLab Python Gateway & Workers."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional

from .models import JobRecord, NormalizedFindingDTO, utc_now_iso
from .worker_store import TERMINAL_STATES, WorkerSqliteStore

__all__ = ["TERMINAL_STATES", "JobStore", "SqliteJobStore", "WorkerSqliteStore"]

_EXTRA_COLUMNS: list[tuple[str, str]] = [
    ("started_at", "TEXT"),
    ("completed_at", "TEXT"),
    ("duration_ms", "INTEGER"),
    ("engine_version", "TEXT"),
    ("execution_mode", "TEXT"),
    ("error_code", "TEXT"),
    ("cancellation_mode", "TEXT"),
    ("raw_output_sha256", "TEXT"),
    ("config_sha256", "TEXT"),
]

_SELECT_COLUMNS = (
    "job_id, engine_id, state, created_at, updated_at, error_summary, findings_json, "
    "started_at, completed_at, duration_ms, engine_version, execution_mode, error_code, "
    "cancellation_mode, raw_output_sha256, config_sha256"
)


class JobStore(ABC):
    @abstractmethod
    def save(self, record: JobRecord) -> None:
        """Persist or update a job record."""

    @abstractmethod
    def create_if_absent(self, record: JobRecord) -> bool:
        """Atomically insert a job record only if job_id does not already exist."""

    @abstractmethod
    def save_guarded(self, record: JobRecord) -> bool:
        """Persist update only if existing record is NOT already in a terminal state."""

    @abstractmethod
    def get(self, job_id: str) -> Optional[JobRecord]:
        """Retrieve a job record by ID."""

    @abstractmethod
    def list_recent(self, limit: int = 50) -> list[JobRecord]:
        """List most recent jobs."""

    @abstractmethod
    def reconcile_orphaned_jobs(self, error_code: str, error_summary: str) -> int:
        """Mark any queued/running jobs left over after process restart as failed."""


class SqliteJobStore(JobStore):
    def __init__(self, db_path: Optional[str] = None) -> None:
        resolved = db_path or os.environ.get("AEGISLAB_JOB_DB_PATH", "/tmp/aegislab_gateway_jobs.sqlite")
        if resolved != ":memory:":
            Path(resolved).parent.mkdir(parents=True, exist_ok=True)
        self.db_path = resolved
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS gateway_jobs (
                    job_id TEXT PRIMARY KEY,
                    engine_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    error_summary TEXT,
                    findings_json TEXT NOT NULL DEFAULT '[]',
                    started_at TEXT,
                    completed_at TEXT,
                    duration_ms INTEGER,
                    engine_version TEXT,
                    execution_mode TEXT,
                    error_code TEXT,
                    cancellation_mode TEXT,
                    raw_output_sha256 TEXT,
                    config_sha256 TEXT
                )
                """
            )
            existing = {
                row[1] for row in self._conn.execute("PRAGMA table_info(gateway_jobs)").fetchall()
            }
            for col_name, col_type in _EXTRA_COLUMNS:
                if col_name not in existing:
                    self._conn.execute(f"ALTER TABLE gateway_jobs ADD COLUMN {col_name} {col_type}")
            self._conn.commit()

    def _params_for_record(self, record: JobRecord) -> tuple[object, ...]:
        findings_payload = json.dumps([f.model_dump() for f in record.findings])
        return (
            record.job_id,
            record.engine_id,
            record.state,
            record.created_at,
            record.updated_at or utc_now_iso(),
            record.error_summary,
            findings_payload,
            record.started_at,
            record.completed_at,
            record.duration_ms,
            record.engine_version,
            record.execution_mode,
            record.error_code,
            record.cancellation_mode,
            record.raw_output_sha256,
            record.config_sha256,
        )

    def create_if_absent(self, record: JobRecord) -> bool:
        with self._lock:
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO gateway_jobs (
                    job_id, engine_id, state, created_at, updated_at, error_summary, findings_json,
                    started_at, completed_at, duration_ms, engine_version, execution_mode, error_code,
                    cancellation_mode, raw_output_sha256, config_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                self._params_for_record(record),
            )
            self._conn.commit()
            return cursor.rowcount == 1

    def save(self, record: JobRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO gateway_jobs (
                    job_id, engine_id, state, created_at, updated_at, error_summary, findings_json,
                    started_at, completed_at, duration_ms, engine_version, execution_mode, error_code,
                    cancellation_mode, raw_output_sha256, config_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(job_id) DO UPDATE SET
                    state = excluded.state,
                    updated_at = excluded.updated_at,
                    error_summary = excluded.error_summary,
                    findings_json = excluded.findings_json,
                    started_at = excluded.started_at,
                    completed_at = excluded.completed_at,
                    duration_ms = excluded.duration_ms,
                    engine_version = excluded.engine_version,
                    execution_mode = excluded.execution_mode,
                    error_code = excluded.error_code,
                    cancellation_mode = excluded.cancellation_mode,
                    raw_output_sha256 = excluded.raw_output_sha256,
                    config_sha256 = excluded.config_sha256
                """,
                self._params_for_record(record),
            )
            self._conn.commit()

    def save_guarded(self, record: JobRecord) -> bool:
        """Update job record ONLY if the stored state is not already terminal."""
        findings_payload = json.dumps([f.model_dump() for f in record.findings])
        with self._lock:
            cursor = self._conn.execute(
                """
                UPDATE gateway_jobs SET
                    state = ?,
                    updated_at = ?,
                    error_summary = ?,
                    findings_json = ?,
                    started_at = ?,
                    completed_at = ?,
                    duration_ms = ?,
                    engine_version = ?,
                    execution_mode = ?,
                    error_code = ?,
                    cancellation_mode = ?,
                    raw_output_sha256 = ?,
                    config_sha256 = ?
                WHERE job_id = ?
                  AND state NOT IN ('completed', 'failed', 'cancelled', 'timed_out')
                """,
                (
                    record.state,
                    record.updated_at or utc_now_iso(),
                    record.error_summary,
                    findings_payload,
                    record.started_at,
                    record.completed_at,
                    record.duration_ms,
                    record.engine_version,
                    record.execution_mode,
                    record.error_code,
                    record.cancellation_mode,
                    record.raw_output_sha256,
                    record.config_sha256,
                    record.job_id,
                ),
            )
            self._conn.commit()
            return cursor.rowcount == 1

    def reconcile_orphaned_jobs(self, error_code: str, error_summary: str) -> int:
        now = utc_now_iso()
        with self._lock:
            cursor = self._conn.execute(
                """
                UPDATE gateway_jobs SET
                    state = 'failed',
                    error_code = ?,
                    error_summary = ?,
                    completed_at = ?,
                    updated_at = ?
                WHERE state IN ('queued', 'running')
                """,
                (error_code, error_summary, now, now),
            )
            self._conn.commit()
            return cursor.rowcount

    def _row_to_record(self, row: tuple[object, ...]) -> JobRecord:
        findings = [NormalizedFindingDTO(**item) for item in json.loads(str(row[6]))]
        return JobRecord(
            job_id=str(row[0]),
            engine_id=str(row[1]),  # type: ignore[arg-type]
            state=str(row[2]),  # type: ignore[arg-type]
            created_at=str(row[3]),
            updated_at=str(row[4]),
            error_summary=str(row[5]) if row[5] is not None else None,
            findings=findings,
            started_at=str(row[7]) if row[7] is not None else None,
            completed_at=str(row[8]) if row[8] is not None else None,
            duration_ms=int(row[9]) if row[9] is not None else None,
            engine_version=str(row[10]) if row[10] is not None else None,
            execution_mode=str(row[11]) if row[11] is not None else None,  # type: ignore[arg-type]
            error_code=str(row[12]) if row[12] is not None else None,
            cancellation_mode=str(row[13]) if row[13] is not None else None,  # type: ignore[arg-type]
            raw_output_sha256=str(row[14]) if row[14] is not None else None,
            config_sha256=str(row[15]) if row[15] is not None else None,
        )

    def get(self, job_id: str) -> Optional[JobRecord]:
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_SELECT_COLUMNS} FROM gateway_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        if not row:
            return None
        return self._row_to_record(row)

    def list_recent(self, limit: int = 50) -> list[JobRecord]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_SELECT_COLUMNS} FROM gateway_jobs ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_record(row) for row in rows]
