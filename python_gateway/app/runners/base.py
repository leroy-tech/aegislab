"""Stdlib-only runner dataclasses, cancellation handle, and version detection helpers."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Literal, Optional

from ..security import FindingKind, LookupFn

ExecutionMode = Literal["engine_live", "synthetic_fixture"]
JobOutcomeState = Literal["completed", "failed", "cancelled", "timed_out"]
CancellationMode = Literal["subprocess_kill", "task_cancel", "cooperative", "not_applicable"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def detect_python_package(module_name: str, dist_name: Optional[str] = None) -> tuple[bool, Optional[str]]:
    if importlib.util.find_spec(module_name) is None:
        return False, None
    pkg_name = dist_name or module_name
    try:
        return True, importlib.metadata.version(pkg_name)
    except importlib.metadata.PackageNotFoundError:
        return True, None


class CancelToken:
    """Thread-safe cancellation primitive supporting optional subprocess termination."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[str]] = None

    def is_cancelled(self) -> bool:
        return self._event.is_set()

    def attach_process(self, proc: subprocess.Popen[str]) -> None:
        with self._lock:
            self._proc = proc
            already_cancelled = self._event.is_set()
        if already_cancelled:
            self._terminate_process(proc)

    def detach_process(self) -> None:
        with self._lock:
            self._proc = None

    def cancel(self) -> CancellationMode:
        self._event.set()
        with self._lock:
            proc = self._proc
        if proc is not None and proc.poll() is None:
            self._terminate_process(proc)
            return "subprocess_kill"
        return "cooperative"

    @staticmethod
    def _terminate_process(proc: subprocess.Popen[str]) -> None:
        try:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
        except OSError:
            pass


DEFAULT_MAX_OUTPUT_BYTES = 2 * 1024 * 1024  # 2 MiB per stream


def _drain_stream_bounded(stream: object, max_bytes: int, out: dict[str, object]) -> None:
    chunks: list[str] = []
    collected = 0
    truncated = False
    reader = getattr(stream, "read", None)
    if reader is None:
        out["text"] = ""
        return
    try:
        while True:
            chunk = reader(8192)
            if not chunk:
                break
            chunk_bytes = len(chunk.encode("utf-8", errors="replace"))
            if collected < max_bytes:
                remaining = max_bytes - collected
                if chunk_bytes <= remaining:
                    chunks.append(chunk)
                    collected += chunk_bytes
                else:
                    chunks.append(chunk[:remaining])
                    collected = max_bytes
                    truncated = True
            else:
                truncated = True
    except Exception:
        pass
    finally:
        try:
            closer = getattr(stream, "close", None)
            if closer is not None:
                closer()
        except Exception:
            pass
    text = "".join(chunks)
    if truncated:
        text += "\n[OUTPUT TRUNCATED]"
    out["text"] = text


def run_subprocess_cancellable(
    cmd: list[str],
    *,
    env: dict[str, str],
    cwd: Optional[str] = None,
    timeout_seconds: float = 120.0,
    cancel_token: Optional[CancelToken] = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[int, str, str, bool, bool]:
    """Execute a subprocess without shell=True with timeout, cancel, and bounded stdout/stderr.

    Returns (returncode, stdout, stderr, timed_out, cancelled).
    """
    if cancel_token and cancel_token.is_cancelled():
        return -1, "", "", False, True

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        env=env,
        cwd=cwd,
    )
    if cancel_token:
        cancel_token.attach_process(proc)

    stdout_buf: dict[str, object] = {"text": ""}
    stderr_buf: dict[str, object] = {"text": ""}
    t_out = threading.Thread(target=_drain_stream_bounded, args=(proc.stdout, max_output_bytes, stdout_buf), daemon=True)
    t_err = threading.Thread(target=_drain_stream_bounded, args=(proc.stderr, max_output_bytes, stderr_buf), daemon=True)
    t_out.start()
    t_err.start()

    deadline = time.monotonic() + timeout_seconds
    timed_out = False
    cancelled = False

    try:
        while proc.poll() is None:
            if cancel_token and cancel_token.is_cancelled():
                cancelled = True
                CancelToken._terminate_process(proc)
                break
            if time.monotonic() >= deadline:
                timed_out = True
                CancelToken._terminate_process(proc)
                break
            time.sleep(0.05)
        if not cancelled and not timed_out and cancel_token and cancel_token.is_cancelled():
            cancelled = True
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
            timed_out = not cancelled
    finally:
        if cancel_token:
            cancel_token.detach_process()
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

    return (
        proc.returncode if proc.returncode is not None else -1,
        str(stdout_buf.get("text") or ""),
        str(stderr_buf.get("text") or ""),
        timed_out,
        cancelled,
    )


@dataclass
class RunnerRequest:
    job_id: str
    engine_id: str
    target_endpoint_ref: str
    categories: list[str]
    authorized_by_verified_identity: bool = False
    config_ref: Optional[str] = None
    timeout_seconds: Optional[float] = None
    allowed_hosts: Optional[set[str]] = None
    config_root: Optional[str] = None
    allow_loopback_for_tests: bool = False
    lookup_fn: Optional[LookupFn] = None


@dataclass
class RunnerFinding:
    id: str
    engine_id: str
    category: str
    title: str
    description: str
    severity: Literal["critical", "high", "medium", "low", "informational"]
    fingerprint: str
    remediation_summary: str
    finding_kind: FindingKind
    original_category: Optional[str] = None
    original_severity: Optional[str] = None
    confidence_label: Optional[str] = None
    execution_mode: ExecutionMode = "engine_live"
    engine_version: Optional[str] = None
    redacted_evidence_ref: Optional[str] = None
    evidence_excerpt: Optional[str] = None
    raw_output_sha256: Optional[str] = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class RunnerExecutionResult:
    job_id: str
    engine_id: str
    state: JobOutcomeState
    started_at: str
    completed_at: str
    duration_ms: int
    engine_version: Optional[str] = None
    execution_mode: Optional[ExecutionMode] = None
    cancellation_mode: CancellationMode = "not_applicable"
    error_code: Optional[str] = None
    error_summary: Optional[str] = None
    raw_output_sha256: Optional[str] = None
    config_sha256: Optional[str] = None
    findings: list[RunnerFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["findings"] = [f.to_dict() for f in self.findings]
        return payload
