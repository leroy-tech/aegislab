"""Isolated Python 3.12 engine worker HTTP host.

Configured per container via ENGINE_ID environment variable:
  garak | pyrit | deepeval | giskard

Phase 1.3 hardening:
- Durable SQLite worker job store (survives restarts; reconciles orphaned active jobs).
- Idempotent POST /execute (returns HTTP 409 DUPLICATE_JOB_ID on reused job_id).
- Guarded terminal state transitions under lock + SQLite WHERE guard to eliminate
  cancel-vs-completion race conditions.
"""

from __future__ import annotations

import hmac
import os
import threading
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import JSONResponse

from .adapters import build_adapter_registry
from .models import EngineId, JobSubmitRequest, utc_now_iso
from .runners.base import CancelToken, RunnerRequest, detect_python_package
from .security import parse_allowed_hosts
from .worker_store import (
    WorkerSqliteStore,
    cancel_worker_job_record,
    run_job_background,
)

ENGINE_ID: EngineId = os.environ.get("ENGINE_ID", "garak").strip().lower()  # type: ignore[assignment]
PACKAGE_BY_ENGINE = {
    "garak": "garak",
    "pyrit": "pyrit",
    "deepeval": "deepeval",
    "giskard": "giskard",
}

app = FastAPI(
    title=f"AegisLab Worker ({ENGINE_ID})",
    version="0.3.0-phase1.3",
)

ADAPTERS = build_adapter_registry()
JOB_STORE = WorkerSqliteStore(
    os.environ.get("AEGISLAB_WORKER_DB_PATH", f"/tmp/aegislab_worker_{ENGINE_ID}.sqlite")
)
JOB_STORE.reconcile_orphaned_jobs("WORKER_RESTARTED")

_LOCK = threading.Lock()
CANCEL_TOKENS: dict[str, CancelToken] = {}


def detect_engine() -> tuple[bool, Optional[str]]:
    module_name = PACKAGE_BY_ENGINE.get(ENGINE_ID, ENGINE_ID)
    return detect_python_package(module_name)


def is_worker_configured() -> bool:
    return bool(
        os.environ.get("AEGISLAB_WORKER_TOKEN", "").strip()
        and parse_allowed_hosts()
        and os.environ.get("AEGISLAB_CONFIG_ROOT", "").strip()
    )


def verify_worker_token(authorization: Optional[str] = Header(default=None)) -> None:
    expected = os.environ.get("AEGISLAB_WORKER_TOKEN", "").strip()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AEGISLAB_WORKER_TOKEN is not configured on this worker.",
        )
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token.",
        )
    supplied = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid worker credentials.",
        )


def _run_job_background(
    job_id: str,
    runner_req: RunnerRequest,
    token: CancelToken,
    *,
    store: Optional[WorkerSqliteStore] = None,
    executor_fn: Optional[object] = None,
) -> None:
    def _default_exec(req: RunnerRequest, cancel_tok: CancelToken) -> object:
        adapter = ADAPTERS[ENGINE_ID]
        return adapter.execute_request(req, cancel_token=cancel_tok)

    run_job_background(
        job_id,
        runner_req,
        token,
        store=store or JOB_STORE,
        executor_fn=executor_fn if callable(executor_fn) else _default_exec,  # type: ignore[arg-type]
        lock=_LOCK,
        cancel_tokens=CANCEL_TOKENS,
    )


def cancel_worker_job(
    job_id: str,
    *,
    store: Optional[WorkerSqliteStore] = None,
) -> tuple[int, dict[str, object]]:
    """Guarded cancel helper shared by HTTP route and unit tests."""
    return cancel_worker_job_record(
        job_id,
        store=store or JOB_STORE,
        lock=_LOCK,
        cancel_tokens=CANCEL_TOKENS,
    )


@app.get("/health")
def health() -> dict[str, object]:
    installed, version = detect_engine()
    configured = installed and is_worker_configured()
    lifecycle = (
        "not_installed"
        if not installed
        else "available_executable"
        if configured
        else "installed_not_configured"
    )
    return {
        "status": "ok",
        "engine_id": ENGINE_ID,
        "installed": installed,
        "configured": configured,
        "lifecycle_state": lifecycle,
        "version": version,
        "token_configured": bool(os.environ.get("AEGISLAB_WORKER_TOKEN", "").strip()),
        "timestamp": utc_now_iso(),
    }


@app.post("/execute", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(verify_worker_token)])
def execute_job(request: JobSubmitRequest):
    if request.engine_id != ENGINE_ID:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Worker serves '{ENGINE_ID}' only, not '{request.engine_id}'.",
        )
    if not request.authorized_by_verified_identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="External execution requires verified user identity authorization.",
        )

    existing = JOB_STORE.get(request.job_id)
    if existing is not None:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "error": f"Job '{request.job_id}' already exists with state '{existing.get('state')}'.",
                "error_code": "DUPLICATE_JOB_ID",
                "existing_job": existing,
            },
        )

    installed, version = detect_engine()
    if not installed:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Package '{ENGINE_ID}' is not installed in this container.",
        )

    now = utc_now_iso()
    record: dict[str, object] = {
        "job_id": request.job_id,
        "engine_id": ENGINE_ID,
        "state": "queued",
        "created_at": now,
        "updated_at": now,
        "started_at": None,
        "completed_at": None,
        "duration_ms": None,
        "engine_version": version,
        "execution_mode": "engine_live",
        "cancellation_mode": "subprocess_kill",
        "error_code": None,
        "error_summary": None,
        "raw_output_sha256": None,
        "config_sha256": None,
        "findings": [],
    }
    token = CancelToken()
    runner_req = RunnerRequest(
        job_id=request.job_id,
        engine_id=ENGINE_ID,
        target_endpoint_ref=request.target_endpoint_ref,
        categories=request.categories,
        authorized_by_verified_identity=request.authorized_by_verified_identity,
        config_ref=request.config_ref,
        timeout_seconds=request.timeout_seconds,
    )
    with _LOCK:
        if not JOB_STORE.create_if_absent(record):
            raced = JOB_STORE.get(request.job_id)
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={
                    "error": f"Job '{request.job_id}' already exists.",
                    "error_code": "DUPLICATE_JOB_ID",
                    "existing_job": raced,
                },
            )
        CANCEL_TOKENS[request.job_id] = token

    worker_thread = threading.Thread(
        target=_run_job_background,
        args=(request.job_id, runner_req, token),
        daemon=True,
    )
    worker_thread.start()
    return dict(record)


@app.get("/jobs/{job_id}", dependencies=[Depends(verify_worker_token)])
def get_job(job_id: str) -> dict[str, object]:
    entry = JOB_STORE.get(job_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Job not found in worker.")
    return dict(entry)


@app.post("/cancel/{job_id}", dependencies=[Depends(verify_worker_token)])
def cancel_job(job_id: str):
    status_code, body = cancel_worker_job(job_id)
    if status_code == 200:
        return body
    return JSONResponse(status_code=status_code, content=body)
