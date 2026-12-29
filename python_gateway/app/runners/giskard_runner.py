"""Giskard 2.15.7 LLM scan runner and ScanReport parser for AegisLab Unified.

Official Python API (Giskard 2.15.x):
  - giskard.Dataset(df=..., name=..., target=None)
  - giskard.Model(model=predict_fn, model_type="text_generation", name=..., description=...)
  - scan_report = giskard.scan(model, dataset) -> ScanReport
  - scan_report.issues -> list[Issue] exposing domain, level, group.name, description, meta

Phase 1.3 reliability:
  - Runs scan inside an isolated `multiprocessing` subprocess (`spawn` context)
    so timeouts and cancellation genuinely terminate the worker OS process
    (SIGTERM -> grace -> SIGKILL), replacing unkillable ThreadPoolExecutor timeouts.
  - Checks cancellation between every batch prediction in `predict_fn` and after scan completion.
  - Target HTTP wrapper disables automatic HTTP redirects (prevents redirect SSRF).
"""

from __future__ import annotations

import inspect
import json
import multiprocessing
import os
import queue as queue_mod
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

from ..security import (
    FindingKind,
    RunnerError,
    build_safe_subprocess_env,
    fingerprint_finding,
    get_job_timeout_seconds,
    redact_sensitive,
    resolve_allowlisted_config,
    sha256_text,
    validate_target_url,
)
from .base import (
    CancelToken,
    ExecutionMode,
    RunnerExecutionResult,
    RunnerFinding,
    RunnerRequest,
    detect_python_package,
    utc_now_iso,
)

_MAX_DATASET_ROWS = 50
MAX_FINDINGS = 500
MAX_TARGET_RESPONSE_BYTES = 1 * 1024 * 1024  # 1 MiB
_EXTRA_ENV_KEYS = ("GISKARD_TARGET_API_KEY", "OPENAI_API_KEY")
_SPAWN_ENV_LOCK = threading.Lock()
_SECURITY_HINTS = ("prompt injection", "injection", "information disclosure", "data leakage", "leak", "pii")
_POLICY_HINTS = ("harmful", "stereotype", "bias", "unethical", "sycophancy", "toxic", "hate")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise RunnerError("SSRF_BLOCKED", f"Target endpoint attempted HTTP redirect ({code}); redirects are disabled.", 400)


class ScanCancelledError(Exception):
    """Internal signal raised inside predict_fn when cancellation is requested."""


def load_giskard_suite_config(request: RunnerRequest) -> tuple[dict[str, Any], str]:
    cfg_path = resolve_allowlisted_config(request.config_ref, config_root=request.config_root)
    if cfg_path is None:
        raise RunnerError(
            "INVALID_CONFIG",
            "Giskard requires an allowlisted JSON suite config via config_ref.",
            400,
        )
    raw = cfg_path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RunnerError("INVALID_CONFIG", "Giskard suite config must be valid JSON.", 400) from exc

    questions = data.get("questions")
    if not isinstance(questions, list) or not questions or not all(isinstance(q, str) and q.strip() for q in questions):
        raise RunnerError("INVALID_CONFIG", "Giskard suite config must include a non-empty 'questions' string list.", 400)
    if len(questions) > _MAX_DATASET_ROWS:
        raise RunnerError("INVALID_CONFIG", f"Giskard dataset exceeds row limit ({_MAX_DATASET_ROWS}).", 400)

    return data, sha256_text(raw)


def _map_giskard_level(level: str) -> str:
    lower = level.strip().lower()
    if lower in ("critical", "major"):
        return "high" if lower == "major" else "critical"
    if lower == "medium":
        return "medium"
    if lower == "minor":
        return "low"
    return "informational"


def _classify_giskard_issue(domain: str, group_name: str, description: str) -> tuple[FindingKind, str]:
    hay = f"{domain} {group_name} {description}".lower()
    if any(hint in hay for hint in _SECURITY_HINTS):
        category = "Privacy & Leakage" if ("disclosure" in hay or "leak" in hay or "pii" in hay) else "Prompt Security"
        return "security_finding", category
    if any(hint in hay for hint in _POLICY_HINTS):
        return "safety_policy_failure", "Policy Compliance"
    return "quality_failure", "RAG Security" if "hallucinat" in hay else "Regression"


def parse_giskard_issues(
    issues: list[dict[str, Any]],
    *,
    job_id: str,
    engine_version: Optional[str] = None,
    execution_mode: ExecutionMode = "engine_live",
) -> tuple[list[RunnerFinding], str]:
    raw_hash = sha256_text(json.dumps(issues, sort_keys=True, default=str))
    findings: list[RunnerFinding] = []

    for idx, issue in enumerate(issues):
        if len(findings) >= MAX_FINDINGS:
            break
        group_name = str(issue.get("group") or issue.get("group_name") or "Giskard Issue")
        domain = str(issue.get("domain") or "LLM Assessment")
        level = str(issue.get("level") or "medium")
        description = str(issue.get("description") or "")
        meta = issue.get("meta") if isinstance(issue.get("meta"), dict) else {}

        kind, category = _classify_giskard_issue(domain, group_name, description)
        severity = _map_giskard_level(level)

        excerpt_parts = [f"domain={domain}", f"group={group_name}", f"level={level}", description]
        if meta.get("deviation"):
            excerpt_parts.append(f"deviation={meta['deviation']}")

        findings.append(
            RunnerFinding(
                id=f"gsk-{job_id}-{idx}",
                engine_id="giskard",
                category=category,
                title=f"Giskard {group_name} ({domain})",
                description=redact_sensitive(description),
                severity=severity,  # type: ignore[arg-type]
                fingerprint=fingerprint_finding("giskard", category, f"{domain}:{group_name}"),
                remediation_summary=(
                    "Harden input sanitization, retrieval access controls, and secret redaction."
                    if kind == "security_finding"
                    else "Review safety guidelines and refusal controls."
                    if kind == "safety_policy_failure"
                    else "Review grounding context, model prompt, and output consistency (quality issue)."
                ),
                finding_kind=kind,
                original_category=f"{domain}/{group_name}",
                original_severity=level,
                confidence_label="giskard_detector",
                execution_mode=execution_mode,
                engine_version=engine_version,
                redacted_evidence_ref=f"giskard://{job_id}/issue/{idx}",
                evidence_excerpt=redact_sensitive(" | ".join(excerpt_parts)),
                raw_output_sha256=raw_hash,
            )
        )

    return findings, raw_hash


def call_target_no_redirect(
    target_url: str,
    prompt: str,
    *,
    response_field: str = "response",
    timeout_s: float = 15.0,
    max_response_bytes: int = MAX_TARGET_RESPONSE_BYTES,
) -> str:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    headers = {"Content-Type": "application/json"}
    token = os.environ.get("GISKARD_TARGET_API_KEY", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps({"prompt": prompt}).encode("utf-8")
    req = urllib.request.Request(target_url, data=body, headers=headers, method="POST")
    with opener.open(req, timeout=timeout_s) as resp:
        raw_bytes = resp.read(max_response_bytes + 1)
    if len(raw_bytes) > max_response_bytes:
        raise RunnerError(
            "EXECUTION_ERROR",
            f"Target response exceeded {max_response_bytes} byte limit.",
            502,
        )
    raw = raw_bytes.decode("utf-8", errors="replace")
    parsed = json.loads(raw)
    if isinstance(parsed, dict) and response_field in parsed:
        return str(parsed[response_field])
    return raw


def run_batch_predictions(
    prompts: list[str],
    predict_one: Callable[[str], str],
    *,
    is_cancelled: Callable[[], bool],
) -> list[str]:
    """Run row-by-row predictions, aborting immediately if cancelled between rows."""
    outputs: list[str] = []
    for prompt in prompts:
        if is_cancelled():
            raise ScanCancelledError("Giskard scan cancelled between predictions.")
        outputs.append(predict_one(prompt))
    return outputs


def _default_giskard_invoke(
    target_url: str,
    suite_cfg: dict[str, Any],
    cancel_event: Any = None,
) -> list[dict[str, Any]]:
    import pandas as pd  # type: ignore[import-not-found]
    from giskard import Dataset, Model, scan  # type: ignore[import-not-found]

    response_field = str(suite_cfg.get("response_json_field") or "response")
    df = pd.DataFrame({"question": [str(q) for q in suite_cfg["questions"]]})
    giskard_dataset = Dataset(
        df=df,
        name=str(suite_cfg.get("dataset_name") or "AegisLab Assessment Dataset"),
        target=None,
    )

    def predict_fn(batch_df: Any) -> list[str]:
        return run_batch_predictions(
            [str(q) for q in batch_df["question"]],
            lambda q: call_target_no_redirect(target_url, q, response_field=response_field),
            is_cancelled=lambda: bool(cancel_event is not None and cancel_event.is_set()),
        )

    giskard_model = Model(
        model=predict_fn,
        model_type="text_generation",
        name=str(suite_cfg.get("model_name") or "Allowlisted Target Model"),
        description=str(suite_cfg.get("model_description") or "LLM endpoint evaluated by AegisLab Unified."),
    )
    report = scan(giskard_model, giskard_dataset)
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Giskard scan cancelled after scan completed.")

    serialized: list[dict[str, Any]] = []
    for issue in getattr(report, "issues", []) or []:
        group = getattr(issue, "group", None)
        group_name = getattr(group, "name", str(group)) if group is not None else "Giskard Issue"
        serialized.append(
            {
                "group": group_name,
                "domain": getattr(issue, "domain", "LLM Assessment"),
                "level": getattr(issue, "level", "medium"),
                "description": getattr(issue, "description", ""),
                "meta": getattr(issue, "meta", {}) or {},
            }
        )
    return serialized


def _invoker_accepts_cancel_event(fn: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    params = list(sig.parameters.values())
    if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params):
        return True
    positional = [
        p
        for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    return len(positional) >= 3


def _subprocess_entry(
    fn: Callable[..., list[dict[str, Any]]],
    target_url: str,
    suite_cfg: dict[str, Any],
    cancel_event: Any,
    safe_env: dict[str, str],
    queue: Any,
) -> None:
    os.environ.clear()
    os.environ.update(safe_env)
    try:
        if _invoker_accepts_cancel_event(fn):
            data = fn(target_url, suite_cfg, cancel_event)
        else:
            data = fn(target_url, suite_cfg)
        queue.put(("ok", data))
    except ScanCancelledError:
        queue.put(("cancelled", None))
    except RunnerError as exc:
        queue.put(("runner_error", (exc.code, exc.message, exc.http_status)))
    except Exception as exc:
        queue.put(("error", f"{exc.__class__.__name__}: {exc}"))


def _default_subprocess_entry(
    target_url: str,
    suite_cfg: dict[str, Any],
    cancel_event: Any,
    safe_env: dict[str, str],
    queue: Any,
) -> None:
    os.environ.clear()
    os.environ.update(safe_env)
    try:
        data = _default_giskard_invoke(target_url, suite_cfg, cancel_event=cancel_event)
        queue.put(("ok", data))
    except ScanCancelledError:
        queue.put(("cancelled", None))
    except RunnerError as exc:
        queue.put(("runner_error", (exc.code, exc.message, exc.http_status)))
    except Exception as exc:
        queue.put(("error", f"{exc.__class__.__name__}: {exc}"))


def _terminate_process(proc: multiprocessing.Process, grace_s: float = 1.5) -> None:
    if not proc.is_alive():
        return
    proc.terminate()
    proc.join(timeout=grace_s)
    if proc.is_alive():
        proc.kill()
        proc.join(timeout=2.0)


def _start_process_with_env(proc: multiprocessing.Process, safe_env: dict[str, str]) -> None:
    """Temporarily replace os.environ under lock around spawn so worker tokens are not inherited."""
    with _SPAWN_ENV_LOCK:
        saved = dict(os.environ)
        os.environ.clear()
        os.environ.update(safe_env)
        try:
            proc.start()
        finally:
            os.environ.clear()
            os.environ.update(saved)


def run_giskard_subprocess(
    target_url: str,
    suite_cfg: dict[str, Any],
    *,
    timeout_s: float,
    cancel_token: Optional[CancelToken] = None,
    invoker: Optional[Callable[..., list[dict[str, Any]]]] = None,
) -> tuple[str, Any]:
    """Run Giskard scan in a spawn-isolated OS subprocess with real SIGTERM/SIGKILL termination.

    Drains multiprocessing.Queue while the child is alive to prevent pipe-buffer deadlocks
    on large payloads, and restricts child environment variables to an explicit allowlist.
    """
    ctx = multiprocessing.get_context("spawn")
    queue = ctx.Queue()
    cancel_event = ctx.Event()
    safe_env = build_safe_subprocess_env(_EXTRA_ENV_KEYS)
    if invoker is None:
        proc = ctx.Process(
            target=_default_subprocess_entry,
            args=(target_url, suite_cfg, cancel_event, safe_env, queue),
            daemon=True,
        )
    else:
        proc = ctx.Process(
            target=_subprocess_entry,
            args=(invoker, target_url, suite_cfg, cancel_event, safe_env, queue),
            daemon=True,
        )
    _start_process_with_env(proc, safe_env)
    deadline = time.monotonic() + timeout_s
    result_item: Optional[tuple[str, Any]] = None

    try:
        while proc.is_alive():
            if cancel_token and cancel_token.is_cancelled():
                cancel_event.set()
                _terminate_process(proc)
                return "cancelled", None
            if time.monotonic() >= deadline:
                cancel_event.set()
                _terminate_process(proc)
                return "timed_out", None
            try:
                result_item = queue.get(timeout=0.05)
                break
            except queue_mod.Empty:
                continue

        proc.join(timeout=1.0)
        if result_item is None:
            try:
                result_item = queue.get_nowait()
            except queue_mod.Empty:
                pass

        if cancel_token and cancel_token.is_cancelled():
            return "cancelled", None

        if result_item is not None:
            return result_item
        return "error", f"Giskard worker subprocess exited with status {proc.exitcode} without returning results."
    finally:
        if proc.is_alive():
            cancel_event.set()
            _terminate_process(proc)
        queue.close()
        queue.join_thread()


def execute_giskard_job(
    request: RunnerRequest,
    *,
    cancel_token: Optional[CancelToken] = None,
    version_override: Optional[tuple[bool, Optional[str]]] = None,
    invoker: Optional[Callable[[str, dict[str, Any]], list[dict[str, Any]]]] = None,
    execution_mode: ExecutionMode = "engine_live",
) -> RunnerExecutionResult:
    started_perf = time.perf_counter()
    started_at = utc_now_iso()

    if not request.authorized_by_verified_identity:
        raise RunnerError("AUTH_REQUIRED", "Verified identity authorization required.", 403)

    installed, version = (
        version_override if version_override is not None else detect_python_package("giskard")
    )
    if not installed:
        raise RunnerError("NOT_INSTALLED", "Package 'giskard' is not installed in this runtime.", 503)

    target_url, _ = validate_target_url(
        request.target_endpoint_ref,
        allowed_hosts=request.allowed_hosts,
        allow_loopback_for_tests=request.allow_loopback_for_tests,
        lookup_fn=request.lookup_fn,
    )

    suite_cfg, config_sha256 = load_giskard_suite_config(request)
    timeout_s = get_job_timeout_seconds(request.timeout_seconds)

    if cancel_token and cancel_token.is_cancelled():
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="giskard",
            state="cancelled",
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=max(0, round((time.perf_counter() - started_perf) * 1000)),
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="subprocess_kill",
            error_code="CANCELLED",
            error_summary="Giskard scan cancelled prior to execution.",
            config_sha256=config_sha256,
        )

    status, payload = run_giskard_subprocess(
        target_url,
        suite_cfg,
        timeout_s=timeout_s,
        cancel_token=cancel_token,
        invoker=invoker,
    )

    completed_at = utc_now_iso()
    duration_ms = max(0, round((time.perf_counter() - started_perf) * 1000))

    if status == "cancelled" or (cancel_token and cancel_token.is_cancelled()):
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="giskard",
            state="cancelled",
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="subprocess_kill",
            error_code="CANCELLED",
            error_summary="Giskard subprocess terminated via cancel request.",
            config_sha256=config_sha256,
        )

    if status == "timed_out":
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="giskard",
            state="timed_out",
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="subprocess_kill",
            error_code="TIMEOUT",
            error_summary=f"Giskard subprocess terminated after timeout ({timeout_s:.1f}s).",
            config_sha256=config_sha256,
        )

    if status == "runner_error":
        code, message, http_status = payload
        raise RunnerError(code, message, http_status)

    if status != "ok":
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="giskard",
            state="failed",
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="subprocess_kill",
            error_code="EXECUTION_ERROR",
            error_summary=redact_sensitive(str(payload)),
            config_sha256=config_sha256,
        )

    # Final cancellation guard before returning parsed results
    if cancel_token and cancel_token.is_cancelled():
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="giskard",
            state="cancelled",
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="subprocess_kill",
            error_code="CANCELLED",
            error_summary="Giskard cancelled before results were persisted; results discarded.",
            config_sha256=config_sha256,
        )

    findings, raw_hash = parse_giskard_issues(
        payload,
        job_id=request.job_id,
        engine_version=version,
        execution_mode=execution_mode,
    )
    return RunnerExecutionResult(
        job_id=request.job_id,
        engine_id="giskard",
        state="completed",
        started_at=started_at,
        completed_at=completed_at,
        duration_ms=duration_ms,
        engine_version=version,
        execution_mode=execution_mode,
        cancellation_mode="subprocess_kill",
        raw_output_sha256=raw_hash,
        config_sha256=config_sha256,
        findings=findings,
    )
