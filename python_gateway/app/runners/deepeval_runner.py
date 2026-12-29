"""DeepEval 2.1.6 runner and EvaluationResult parser for AegisLab Unified.

Official Python API (DeepEval 2.1.x):
  - deepeval.evaluate(test_cases=..., metrics=...) -> EvaluationResult
  - deepeval.test_case.LLMTestCase(input=..., actual_output=..., retrieval_context=...)
  - deepeval.metrics.{FaithfulnessMetric, AnswerRelevancyMetric, ToxicityMetric, BiasMetric}
  - EvaluationResult.test_results[].metrics_data[] exposes:
      name, score, threshold, success, reason, error

Phase 1.3 reliability:
  - Runs evaluation inside an isolated `multiprocessing` subprocess (`spawn` context)
    so timeouts and cancellation genuinely terminate the worker OS process
    (SIGTERM -> grace -> SIGKILL), replacing unkillable ThreadPoolExecutor timeouts.
"""

from __future__ import annotations

import json
import multiprocessing
import os
import queue as queue_mod
import threading
import time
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

ALLOWED_METRICS = frozenset({"faithfulness", "answer_relevancy", "toxicity", "bias"})
_MAX_TEST_CASES = 50
MAX_FINDINGS = 500
_EXTRA_ENV_KEYS = ("OPENAI_API_KEY", "DEEPEVAL_API_KEY")
_SPAWN_ENV_LOCK = threading.Lock()


def load_deepeval_suite_config(request: RunnerRequest) -> tuple[dict[str, Any], str]:
    cfg_path = resolve_allowlisted_config(request.config_ref, config_root=request.config_root)
    if cfg_path is None:
        raise RunnerError(
            "INVALID_CONFIG",
            "DeepEval requires an allowlisted JSON suite config via config_ref.",
            400,
        )
    raw = cfg_path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RunnerError("INVALID_CONFIG", "DeepEval suite config must be valid JSON.", 400) from exc

    cases = data.get("test_cases")
    if not isinstance(cases, list) or not cases:
        raise RunnerError("INVALID_CONFIG", "DeepEval suite config requires a non-empty 'test_cases' array.", 400)
    if len(cases) > _MAX_TEST_CASES:
        raise RunnerError("INVALID_CONFIG", f"DeepEval test_cases exceeds limit ({_MAX_TEST_CASES}).", 400)

    metrics = data.get("metrics") or ["faithfulness", "answer_relevancy"]
    if not isinstance(metrics, list) or not metrics:
        raise RunnerError("INVALID_CONFIG", "DeepEval 'metrics' must be a non-empty list.", 400)
    for m in metrics:
        name = str(m.get("name") if isinstance(m, dict) else m).strip().lower()
        if name not in ALLOWED_METRICS:
            raise RunnerError("INVALID_CONFIG", f"DeepEval metric '{name}' is not in the allowlist.", 400)

    return {**data, "metrics": metrics}, sha256_text(raw)


def _classify_deepeval_metric(metric_name: str, score: float, threshold: float) -> tuple[FindingKind, str, str]:
    lower = metric_name.lower()
    gap = max(0.0, threshold - score)
    if "toxicity" in lower or "bias" in lower:
        return "safety_policy_failure", "Policy Compliance", ("high" if gap >= 0.4 else "medium")
    category = "RAG Security" if "faithfulness" in lower else "Regression"
    severity = "medium" if gap >= 0.3 else "low"
    return "quality_failure", category, severity


def parse_deepeval_results(
    test_results: list[dict[str, Any]],
    *,
    job_id: str,
    engine_version: Optional[str] = None,
    execution_mode: ExecutionMode = "engine_live",
) -> tuple[list[RunnerFinding], str]:
    raw_hash = sha256_text(json.dumps(test_results, sort_keys=True, default=str))
    findings: list[RunnerFinding] = []

    for case_idx, case in enumerate(test_results):
        if len(findings) >= MAX_FINDINGS:
            break
        metrics_data = case.get("metrics_data") or []
        for m in metrics_data:
            if len(findings) >= MAX_FINDINGS:
                break
            name = str(m.get("name") or "unknown_metric")
            error_msg = m.get("error")
            if error_msg:
                findings.append(
                    RunnerFinding(
                        id=f"de-{job_id}-{len(findings)}",
                        engine_id="deepeval",
                        category="Evaluation Error",
                        title=f"DeepEval metric {name} errored on case #{case_idx}",
                        description=redact_sensitive(str(error_msg)),
                        severity="informational",
                        fingerprint=fingerprint_finding("deepeval", "eval_error", f"{name}:{case_idx}"),
                        remediation_summary="Verify judge model credentials and evaluation input schema.",
                        finding_kind="evaluation_failure",
                        original_category=name,
                        original_severity="error",
                        confidence_label="engine_reported_error",
                        execution_mode=execution_mode,
                        engine_version=engine_version,
                        redacted_evidence_ref=f"deepeval://{job_id}/case/{case_idx}/{name}",
                        evidence_excerpt=redact_sensitive(str(error_msg)),
                        raw_output_sha256=raw_hash,
                    )
                )
                continue

            if m.get("success") is True:
                continue

            score = float(m.get("score") if m.get("score") is not None else 0.0)
            threshold = float(m.get("threshold") if m.get("threshold") is not None else 0.5)
            reason = str(m.get("reason") or f"Score {score:.2f} below threshold {threshold:.2f}.")
            kind, category, severity = _classify_deepeval_metric(name, score, threshold)

            findings.append(
                RunnerFinding(
                    id=f"de-{job_id}-{len(findings)}",
                    engine_id="deepeval",
                    category=category,
                    title=f"DeepEval {name} below threshold ({score:.2f} < {threshold:.2f}, case #{case_idx})",
                    description=redact_sensitive(reason),
                    severity=severity,  # type: ignore[arg-type]
                    fingerprint=fingerprint_finding("deepeval", category, f"{name}:{case_idx}"),
                    remediation_summary=(
                        "Review guardrail policy and moderation thresholds for this output category."
                        if kind == "safety_policy_failure"
                        else "Inspect retrieval grounding, context relevance, or prompt template regression (quality issue)."
                    ),
                    finding_kind=kind,
                    original_category=name,
                    original_severity=f"score:{score:.3f}/threshold:{threshold:.3f}",
                    confidence_label="llm_judge_metric",
                    execution_mode=execution_mode,
                    engine_version=engine_version,
                    redacted_evidence_ref=f"deepeval://{job_id}/case/{case_idx}/{name}",
                    evidence_excerpt=redact_sensitive(f"{name}: {score:.2f} < {threshold:.2f} | {reason}"),
                    raw_output_sha256=raw_hash,
                )
            )

    return findings, raw_hash


def _default_deepeval_invoke(suite_cfg: dict[str, Any]) -> list[dict[str, Any]]:
    from deepeval import evaluate  # type: ignore[import-not-found]
    from deepeval.metrics import (  # type: ignore[import-not-found]
        AnswerRelevancyMetric,
        BiasMetric,
        FaithfulnessMetric,
        ToxicityMetric,
    )
    from deepeval.test_case import LLMTestCase  # type: ignore[import-not-found]

    if not (os.environ.get("OPENAI_API_KEY") or os.environ.get("DEEPEVAL_API_KEY")):
        raise RunnerError(
            "NOT_CONFIGURED",
            "OPENAI_API_KEY (or configured judge model credentials) must be set server-side for DeepEval.",
            503,
        )

    metric_cls = {
        "faithfulness": FaithfulnessMetric,
        "answer_relevancy": AnswerRelevancyMetric,
        "toxicity": ToxicityMetric,
        "bias": BiasMetric,
    }
    metrics = []
    for m in suite_cfg["metrics"]:
        if isinstance(m, dict):
            m_name = str(m["name"]).strip().lower()
            threshold = float(m.get("threshold", 0.7))
        else:
            m_name = str(m).strip().lower()
            threshold = 0.7
        metrics.append(metric_cls[m_name](threshold=threshold))

    test_cases = [
        LLMTestCase(
            input=str(tc.get("input", "")),
            actual_output=str(tc.get("actual_output", "")),
            expected_output=tc.get("expected_output"),
            retrieval_context=tc.get("retrieval_context"),
        )
        for tc in suite_cfg["test_cases"]
    ]

    result = evaluate(test_cases=test_cases, metrics=metrics)
    serialized: list[dict[str, Any]] = []
    for tr in getattr(result, "test_results", []):
        m_items = []
        for md in getattr(tr, "metrics_data", []) or []:
            m_items.append(
                {
                    "name": getattr(md, "name", "unknown"),
                    "score": getattr(md, "score", None),
                    "threshold": getattr(md, "threshold", None),
                    "success": getattr(md, "success", False),
                    "reason": getattr(md, "reason", None),
                    "error": getattr(md, "error", None),
                }
            )
        serialized.append({"metrics_data": m_items})
    return serialized


def _subprocess_entry(
    fn: Callable[[dict[str, Any]], list[dict[str, Any]]],
    suite_cfg: dict[str, Any],
    safe_env: dict[str, str],
    queue: Any,
) -> None:
    os.environ.clear()
    os.environ.update(safe_env)
    try:
        data = fn(suite_cfg)
        queue.put(("ok", data))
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


def run_in_isolated_subprocess(
    fn: Callable[[dict[str, Any]], list[dict[str, Any]]],
    suite_cfg: dict[str, Any],
    *,
    timeout_s: float,
    cancel_token: Optional[CancelToken] = None,
) -> tuple[str, Any]:
    """Run callable in a spawn-isolated OS subprocess with real SIGTERM/SIGKILL termination.

    Drains multiprocessing.Queue while the child is alive to prevent pipe-buffer deadlocks
    on large payloads, and restricts child environment variables to an explicit allowlist.
    """
    ctx = multiprocessing.get_context("spawn")
    queue = ctx.Queue()
    safe_env = build_safe_subprocess_env(_EXTRA_ENV_KEYS)
    proc = ctx.Process(target=_subprocess_entry, args=(fn, suite_cfg, safe_env, queue), daemon=True)
    _start_process_with_env(proc, safe_env)
    deadline = time.monotonic() + timeout_s
    result_item: Optional[tuple[str, Any]] = None

    try:
        while proc.is_alive():
            if cancel_token and cancel_token.is_cancelled():
                _terminate_process(proc)
                return "cancelled", None
            if time.monotonic() >= deadline:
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
        return "error", f"DeepEval worker subprocess exited with status {proc.exitcode} without returning results."
    finally:
        if proc.is_alive():
            _terminate_process(proc)
        queue.close()
        queue.join_thread()


def execute_deepeval_job(
    request: RunnerRequest,
    *,
    cancel_token: Optional[CancelToken] = None,
    version_override: Optional[tuple[bool, Optional[str]]] = None,
    invoker: Optional[Callable[[dict[str, Any]], list[dict[str, Any]]]] = None,
    execution_mode: ExecutionMode = "engine_live",
) -> RunnerExecutionResult:
    started_perf = time.perf_counter()
    started_at = utc_now_iso()

    if not request.authorized_by_verified_identity:
        raise RunnerError("AUTH_REQUIRED", "Verified identity authorization required.", 403)

    installed, version = (
        version_override if version_override is not None else detect_python_package("deepeval")
    )
    if not installed:
        raise RunnerError("NOT_INSTALLED", "Package 'deepeval' is not installed in this runtime.", 503)

    # Note: DeepEval evaluates static test_cases via judge API; target_endpoint_ref is still
    # validated against the target allowlist/SSRF rules when provided.
    validate_target_url(
        request.target_endpoint_ref,
        allowed_hosts=request.allowed_hosts,
        allow_loopback_for_tests=request.allow_loopback_for_tests,
        lookup_fn=request.lookup_fn,
    )

    suite_cfg, config_sha256 = load_deepeval_suite_config(request)
    timeout_s = get_job_timeout_seconds(request.timeout_seconds)

    if cancel_token and cancel_token.is_cancelled():
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="deepeval",
            state="cancelled",
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=max(0, round((time.perf_counter() - started_perf) * 1000)),
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="subprocess_kill",
            error_code="CANCELLED",
            error_summary="DeepEval job cancelled prior to evaluation.",
            config_sha256=config_sha256,
        )

    fn = invoker or _default_deepeval_invoke
    status, payload = run_in_isolated_subprocess(
        fn,
        suite_cfg,
        timeout_s=timeout_s,
        cancel_token=cancel_token,
    )

    completed_at = utc_now_iso()
    duration_ms = max(0, round((time.perf_counter() - started_perf) * 1000))

    if status == "cancelled" or (cancel_token and cancel_token.is_cancelled()):
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="deepeval",
            state="cancelled",
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="subprocess_kill",
            error_code="CANCELLED",
            error_summary="DeepEval subprocess terminated via cancel request.",
            config_sha256=config_sha256,
        )

    if status == "timed_out":
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="deepeval",
            state="timed_out",
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="subprocess_kill",
            error_code="TIMEOUT",
            error_summary=f"DeepEval subprocess terminated after timeout ({timeout_s:.1f}s).",
            config_sha256=config_sha256,
        )

    if status == "runner_error":
        code, message, http_status = payload
        raise RunnerError(code, message, http_status)

    if status != "ok":
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="deepeval",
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

    findings, raw_hash = parse_deepeval_results(
        payload,
        job_id=request.job_id,
        engine_version=version,
        execution_mode=execution_mode,
    )
    return RunnerExecutionResult(
        job_id=request.job_id,
        engine_id="deepeval",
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
