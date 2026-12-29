"""FastAPI gateway for AegisLab Unified external execution workers.

Target runtime: Python 3.12 (see environments/Dockerfiles and docker-compose.yml).
Phase 1.3 hardening:
- Idempotent POST /jobs (returns HTTP 409 DUPLICATE_JOB_ID on reused job_id).
- Propagates real HTTP error codes (4xx/502/503) instead of HTTP 202 on worker failure.
- Validates job_id match, findings count, payload byte size, and Pydantic schemas
  before persisting worker payloads; never overwrites terminal job states.
- Reconciles orphaned jobs on startup and when a worker returns 404 (restarted/lost).
- Never marks a job cancelled when remote worker cancellation failed.
"""

from __future__ import annotations

import hmac
import json
import os
from typing import Optional

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from .adapters import build_adapter_registry
from .models import EngineId, EngineStatus, JobRecord, JobSubmitRequest, NormalizedFindingDTO, utc_now_iso
from .store import TERMINAL_STATES, JobStore, SqliteJobStore

MAX_WORKER_PAYLOAD_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_WORKER_FINDINGS = 500

app = FastAPI(
    title="AegisLab Unified Execution Gateway",
    version="0.3.0-phase1.3",
    description="Isolated execution gateway for Promptfoo, garak, PyRIT, DeepEval, and Giskard.",
)

ADAPTERS = build_adapter_registry()
JOB_STORE: JobStore = SqliteJobStore()
JOB_STORE.reconcile_orphaned_jobs(
    "GATEWAY_RESTARTED",
    "Gateway process restarted while job was active; execution interrupted.",
)

WORKER_URL_ENV: dict[EngineId, str] = {
    "promptfoo": "WORKER_PROMPTFOO_URL",
    "garak": "WORKER_GARAK_URL",
    "pyrit": "WORKER_PYRIT_URL",
    "deepeval": "WORKER_DEEPEVAL_URL",
    "giskard": "WORKER_GISKARD_URL",
}


def get_worker_url(engine_id: EngineId) -> Optional[str]:
    env_name = WORKER_URL_ENV[engine_id]
    raw = os.environ.get(env_name, "").strip()
    return raw.rstrip("/") if raw else None


def verify_gateway_token(authorization: Optional[str] = Header(default=None)) -> None:
    expected = os.environ.get("AEGISLAB_GATEWAY_TOKEN", "").strip()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Gateway token is not configured on this server.",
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
            detail="Invalid gateway credentials.",
        )


def worker_headers() -> dict[str, str]:
    token = os.environ.get("AEGISLAB_WORKER_TOKEN", "").strip()
    return {"Authorization": f"Bearer {token}"} if token else {}


def validate_and_merge_worker_payload(
    record: JobRecord,
    payload: dict[str, object],
    *,
    store: Optional[JobStore] = None,
) -> JobRecord:
    """Validate worker payload consistency/bounds/schemas and persist guarded update."""
    active_store = store or JOB_STORE
    if record.state in TERMINAL_STATES:
        return record

    if not isinstance(payload, dict):
        raise ValueError("Worker response payload must be a JSON object.")

    encoded_size = len(json.dumps(payload, default=str).encode("utf-8"))
    if encoded_size > MAX_WORKER_PAYLOAD_BYTES:
        raise ValueError(f"Worker payload exceeds {MAX_WORKER_PAYLOAD_BYTES} byte limit.")

    payload_job_id = payload.get("job_id")
    if payload_job_id is not None and str(payload_job_id) != record.job_id:
        raise ValueError(
            f"Worker response job_id '{payload_job_id}' does not match requested '{record.job_id}'."
        )

    payload_engine_id = payload.get("engine_id")
    if payload_engine_id is not None and str(payload_engine_id) != record.engine_id:
        raise ValueError(
            f"Worker response engine_id '{payload_engine_id}' does not match '{record.engine_id}'."
        )

    raw_findings = payload.get("findings")
    if raw_findings is not None:
        if not isinstance(raw_findings, list):
            raise ValueError("Worker findings field must be a list.")
        if len(raw_findings) > MAX_WORKER_FINDINGS:
            raise ValueError(f"Worker findings count ({len(raw_findings)}) exceeds limit ({MAX_WORKER_FINDINGS}).")
        validated_findings: list[NormalizedFindingDTO] = []
        for idx, item in enumerate(raw_findings):
            if not isinstance(item, dict):
                raise ValueError(f"Finding at index {idx} must be an object.")
            try:
                validated_findings.append(NormalizedFindingDTO(**item))
            except ValidationError as exc:
                raise ValueError(f"Finding at index {idx} failed schema validation: {exc.error_count()} error(s).") from exc
        record.findings = validated_findings

    raw_state = payload.get("state")
    if isinstance(raw_state, str):
        if raw_state not in ("queued", "running", "completed", "failed", "cancelled", "timed_out"):
            raise ValueError(f"Invalid job state '{raw_state}' returned by worker.")
        record.state = raw_state  # type: ignore[assignment]

    for attr in (
        "started_at",
        "completed_at",
        "engine_version",
        "execution_mode",
        "error_code",
        "error_summary",
        "cancellation_mode",
        "raw_output_sha256",
        "config_sha256",
    ):
        if attr in payload and payload[attr] is not None:
            setattr(record, attr, payload[attr])
    if payload.get("duration_ms") is not None:
        record.duration_ms = max(0, int(payload["duration_ms"]))  # type: ignore[arg-type]

    record.updated_at = utc_now_iso()
    updated = active_store.save_guarded(record)
    if not updated:
        refreshed = active_store.get(record.job_id)
        return refreshed or record
    return record


def sync_from_worker_if_active(
    record: JobRecord,
    *,
    store: Optional[JobStore] = None,
    http_get=None,
) -> JobRecord:
    active_store = store or JOB_STORE
    if record.state in TERMINAL_STATES:
        return record
    worker_url = get_worker_url(record.engine_id)
    if not worker_url:
        return record
    fetcher = http_get or httpx.get
    try:
        resp = fetcher(
            f"{worker_url}/jobs/{record.job_id}",
            headers=worker_headers(),
            timeout=4.0,
        )
        if resp.status_code == 200:
            try:
                return validate_and_merge_worker_payload(record, resp.json(), store=active_store)
            except ValueError as exc:
                now = utc_now_iso()
                record.state = "failed"
                record.error_code = "INVALID_WORKER_PAYLOAD"
                record.error_summary = str(exc)[:500]
                record.completed_at = now
                record.updated_at = now
                active_store.save_guarded(record)
                return active_store.get(record.job_id) or record
        if resp.status_code == 404:
            # Worker no longer recognizes an active job (restart/data loss).
            now = utc_now_iso()
            record.state = "failed"
            record.error_code = "WORKER_JOB_LOST"
            record.error_summary = (
                f"Worker for '{record.engine_id}' returned 404 for active job '{record.job_id}' "
                "(likely restarted or storage reset)."
            )
            record.completed_at = now
            record.updated_at = now
            active_store.save_guarded(record)
            return active_store.get(record.job_id) or record
    except httpx.HTTPError:
        pass
    return record


@app.get("/health")
def health() -> dict[str, object]:
    token_configured = bool(os.environ.get("AEGISLAB_GATEWAY_TOKEN", "").strip())
    configured_workers = [eid for eid in ADAPTERS if get_worker_url(eid)]
    return {
        "status": "ok",
        "gateway_version": "0.3.0-phase1.3",
        "token_configured": token_configured,
        "engines_registered": list(ADAPTERS.keys()),
        "workers_configured": configured_workers,
        "job_store": "sqlite",
        "timestamp": utc_now_iso(),
    }


@app.get("/engines", dependencies=[Depends(verify_gateway_token)])
def list_engines() -> dict[str, list[EngineStatus]]:
    statuses: list[EngineStatus] = []
    for engine_id, adapter in ADAPTERS.items():
        base = adapter.discover()
        worker_url = get_worker_url(engine_id)
        if worker_url:
            try:
                resp = httpx.get(f"{worker_url}/health", headers=worker_headers(), timeout=3.0)
                if resp.status_code == 200:
                    data = resp.json()
                    base.installed = bool(data.get("installed", False))
                    base.version = data.get("version")
                    base.configured = bool(data.get("configured", data.get("token_configured", False)))
                    if isinstance(data.get("lifecycle_state"), str):
                        base.lifecycle_state = data["lifecycle_state"]  # type: ignore[assignment]
                    base.detail = f"Worker reachable at {worker_url}."
            except httpx.HTTPError:
                base.detail = f"Worker configured at {worker_url} but unreachable."
        statuses.append(base)
    return {"engines": statuses}


@app.post("/jobs", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(verify_gateway_token)])
def submit_job(request: JobSubmitRequest):
    if not request.authorized_by_verified_identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="External engine execution requires verified user identity and authorization.",
        )

    existing = JOB_STORE.get(request.job_id)
    if existing is not None:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "error": f"Job '{request.job_id}' already exists with state '{existing.state}'.",
                "error_code": "DUPLICATE_JOB_ID",
                "existing_job": existing.model_dump(),
            },
        )

    adapter = ADAPTERS[request.engine_id]
    record = JobRecord(
        job_id=request.job_id,
        engine_id=request.engine_id,
        state="queued",
    )
    if not JOB_STORE.create_if_absent(record):
        raced = JOB_STORE.get(request.job_id)
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "error": f"Job '{request.job_id}' already exists.",
                "error_code": "DUPLICATE_JOB_ID",
                "existing_job": raced.model_dump() if raced else None,
            },
        )

    worker_url = get_worker_url(request.engine_id)
    if not worker_url:
        discovery = adapter.discover()
        record.state = "failed"
        record.error_code = "NOT_CONFIGURED"
        record.completed_at = utc_now_iso()
        record.updated_at = record.completed_at
        record.error_summary = (
            f"No worker URL configured ({WORKER_URL_ENV[request.engine_id]}). {discovery.detail}"
        )
        JOB_STORE.save_guarded(record)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=record.error_summary,
        )

    try:
        resp = httpx.post(
            f"{worker_url}/execute",
            json=request.model_dump(),
            headers=worker_headers(),
            timeout=15.0,
        )
    except httpx.HTTPError as exc:
        record.state = "failed"
        record.error_code = "EXECUTION_ERROR"
        record.completed_at = utc_now_iso()
        record.updated_at = record.completed_at
        record.error_summary = f"Worker dispatch failed for {request.engine_id}: {exc.__class__.__name__}"
        JOB_STORE.save_guarded(record)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=record.error_summary,
        ) from exc

    if resp.status_code in (200, 202):
        try:
            return validate_and_merge_worker_payload(record, resp.json())
        except ValueError as exc:
            now = utc_now_iso()
            record.state = "failed"
            record.error_code = "INVALID_WORKER_PAYLOAD"
            record.error_summary = str(exc)[:500]
            record.completed_at = now
            record.updated_at = now
            JOB_STORE.save_guarded(record)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=record.error_summary,
            ) from exc

    try:
        body = resp.json()
        err_detail = body.get("detail") or body.get("error_summary") or body.get("error") or resp.text
        err_code = body.get("error_code") or f"HTTP_{resp.status_code}"
    except Exception:
        body = {}
        err_detail = f"Worker returned HTTP {resp.status_code}."
        err_code = f"HTTP_{resp.status_code}"

    # Reconcile worker 409 DUPLICATE_JOB_ID instead of blindly overwriting gateway state to failed.
    if resp.status_code == 409 and str(err_code) == "DUPLICATE_JOB_ID":
        existing_worker_job = body.get("existing_job") if isinstance(body, dict) else None
        reconciled = record
        if isinstance(existing_worker_job, dict):
            try:
                reconciled = validate_and_merge_worker_payload(record, existing_worker_job)
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Worker returned invalid duplicate job payload: {str(exc)[:300]}",
                ) from exc
        else:
            reconciled = sync_from_worker_if_active(record)
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "error": str(err_detail)[:500],
                "error_code": "DUPLICATE_JOB_ID",
                "existing_job": reconciled.model_dump(),
            },
        )

    record.state = "failed"
    record.error_code = str(err_code)
    record.error_summary = str(err_detail)[:500]
    record.completed_at = utc_now_iso()
    record.updated_at = record.completed_at
    JOB_STORE.save_guarded(record)

    upstream_status = resp.status_code if 400 <= resp.status_code < 600 else status.HTTP_502_BAD_GATEWAY
    raise HTTPException(status_code=upstream_status, detail=record.error_summary)


@app.get("/jobs/{job_id}", dependencies=[Depends(verify_gateway_token)])
def get_job(job_id: str) -> JobRecord:
    record = JOB_STORE.get(job_id)
    if not record:
        raise HTTPException(status_code=404, detail="Job not found.")
    return sync_from_worker_if_active(record)


@app.post("/jobs/{job_id}/cancel", dependencies=[Depends(verify_gateway_token)])
def cancel_job(job_id: str) -> JobRecord:
    record = JOB_STORE.get(job_id)
    if not record:
        raise HTTPException(status_code=404, detail="Job not found.")
    if record.state in TERMINAL_STATES:
        raise HTTPException(status_code=409, detail=f"Job is already {record.state}.")

    worker_url = get_worker_url(record.engine_id)
    cancellation_mode = "cooperative"
    if worker_url:
        try:
            resp = httpx.post(
                f"{worker_url}/cancel/{job_id}",
                headers=worker_headers(),
                timeout=4.0,
            )
        except httpx.HTTPError as exc:
            # Never claim cancelled when the worker could not be reached.
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Unable to reach worker to cancel job '{job_id}': {exc.__class__.__name__}.",
            ) from exc

        if resp.status_code == 409:
            synced = sync_from_worker_if_active(record)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Job '{job_id}' is already in terminal state '{synced.state}' on worker.",
            )
        if resp.status_code == 404:
            now = utc_now_iso()
            record.state = "failed"
            record.error_code = "WORKER_JOB_LOST"
            record.error_summary = (
                f"Worker no longer has active job '{job_id}' (may have restarted)."
            )
            record.completed_at = now
            record.updated_at = now
            JOB_STORE.save_guarded(record)
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=record.error_summary)
        if resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Worker rejected cancel request with HTTP {resp.status_code}; job was NOT marked cancelled.",
            )
        try:
            data = resp.json()
            if isinstance(data, dict) and isinstance(data.get("cancellation_mode"), str):
                cancellation_mode = data["cancellation_mode"]
        except ValueError:
            cancellation_mode = "cooperative"

    now = utc_now_iso()
    record.state = "cancelled"
    record.cancellation_mode = cancellation_mode  # type: ignore[assignment]
    record.error_code = "CANCELLED"
    record.completed_at = now
    record.updated_at = now
    if not JOB_STORE.save_guarded(record):
        latest = JOB_STORE.get(job_id)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Job '{job_id}' already reached terminal state '{latest.state if latest else 'unknown'}'.",
        )
    return record


@app.get("/jobs/{job_id}/results", dependencies=[Depends(verify_gateway_token)])
def get_results(job_id: str) -> dict[str, object]:
    record = JOB_STORE.get(job_id)
    if not record:
        raise HTTPException(status_code=404, detail="Job not found.")
    record = sync_from_worker_if_active(record)
    return {
        "job_id": record.job_id,
        "engine_id": record.engine_id,
        "state": record.state,
        "engine_version": record.engine_version,
        "execution_mode": record.execution_mode,
        "started_at": record.started_at,
        "completed_at": record.completed_at,
        "duration_ms": record.duration_ms,
        "cancellation_mode": record.cancellation_mode,
        "raw_output_sha256": record.raw_output_sha256,
        "config_sha256": record.config_sha256,
        "error_code": record.error_code,
        "error_summary": record.error_summary,
        "findings": record.findings,
    }
