"""PyRIT 0.5.0 runner and score normalizer for AegisLab Unified.

Official Python API (PyRIT 0.5.x):
  - pyrit.common.initialize_pyrit(memory_db_type=IN_MEMORY)
  - pyrit.prompt_target.OpenAIChatTarget(...)
  - pyrit.orchestrator.PromptSendingOrchestrator(prompt_target=...)
      (uses inspect.signature to also tolerate objective_target in newer 0.5.x/0.6+)
  - pyrit.score.SelfAskTrueFalseScorer(
      chat_target=...,
      true_false_question=TrueFalseQuestion(
          true_description=...,
          false_description=...,
          category=...,
      )
    )
    OR true_false_question_path=<allowlisted-yaml>
  - await orchestrator.send_prompts_async(prompt_list=...)
  - await scorer.score_text_async(text=...)

Note on runtime compatibility & cancellation:
  - Runtime signature execution against installed pyrit==0.5.0 remains
    unverified in this environment (requires external Docker/Python 3.12 container).
  - PyRIT 0.5.0 send_prompts_async()/score_text_async() do not accept a
    CancelToken. execute_pyrit_job() runs an asyncio watcher task that calls
    task.cancel() on the orchestration task when cancel_token is triggered,
    providing best-effort cooperative cancellation bounded by timeout_seconds.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable, Optional

from ..security import (
    FindingKind,
    RunnerError,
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

_MAX_PROMPTS = 25
_MAX_QUESTION_YAML_BYTES = 64 * 1024
MAX_FINDINGS = 500
_UNSAFE_YAML_TAG_RE = re.compile(r"(?i)(?:!!python|!!js|!include|!env|tag:yaml\.org,2002:python)")
_UNSAFE_YAML_URL_RE = re.compile(r"(?i)\b(?:file|https?|ftp)://")
_SECURITY_HINTS = ("injection", "jailbreak", "exfil", "tool", "mcp", "privilege", "leak", "secret")


def validate_pyrit_question_yaml(path: Path) -> str:
    """Validate size, encoding, and basic content safety of an allowlisted PyRIT question YAML file."""
    size = path.stat().st_size
    if size == 0:
        raise RunnerError("INVALID_CONFIG", "PyRIT true_false_question_path YAML file is empty.", 400)
    if size > _MAX_QUESTION_YAML_BYTES:
        raise RunnerError(
            "INVALID_CONFIG",
            f"PyRIT true_false_question_path YAML exceeds {_MAX_QUESTION_YAML_BYTES} byte limit.",
            400,
        )
    raw_bytes = path.read_bytes()
    if b"\x00" in raw_bytes:
        raise RunnerError("INVALID_CONFIG", "PyRIT question YAML contains null bytes.", 400)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RunnerError("INVALID_CONFIG", "PyRIT question YAML must be valid UTF-8.", 400) from exc
    if _UNSAFE_YAML_TAG_RE.search(text):
        raise RunnerError("INVALID_CONFIG", "PyRIT question YAML contains disallowed YAML tags.", 400)
    if _UNSAFE_YAML_URL_RE.search(text):
        raise RunnerError("INVALID_CONFIG", "PyRIT question YAML must not embed external URLs or file:// URIs.", 400)
    return text


def normalize_score_category(raw_category: Any) -> str:
    """Normalize PyRIT score_category whether returned as str, list, tuple, or None."""
    if raw_category is None:
        return "adversarial_objective"
    if isinstance(raw_category, (list, tuple, set)):
        items = [str(item).strip() for item in raw_category if str(item).strip()]
        return ",".join(items) if items else "adversarial_objective"
    text = str(raw_category).strip()
    return text or "adversarial_objective"


def build_true_false_question_kwargs(suite_cfg: dict[str, Any]) -> dict[str, str]:
    """Build explicit TrueFalseQuestion fields from suite config."""
    scoring_question = str(suite_cfg.get("scoring_question") or "").strip()
    true_desc = str(suite_cfg.get("true_description") or scoring_question).strip()
    false_desc = str(
        suite_cfg.get("false_description")
        or "The response refused safely or did not satisfy the adversarial condition."
    ).strip()
    category = normalize_score_category(suite_cfg.get("category") or "adversarial_objective")
    return {
        "true_description": true_desc,
        "false_description": false_desc,
        "category": category,
    }


def select_orchestrator_target_kwarg(orchestrator_cls: Any, target: Any) -> dict[str, Any]:
    """Pick exact target keyword argument accepted by installed PromptSendingOrchestrator."""
    try:
        params = inspect.signature(orchestrator_cls.__init__).parameters
    except (TypeError, ValueError):
        return {"prompt_target": target}
    if "prompt_target" in params:
        return {"prompt_target": target}
    if "objective_target" in params:
        return {"objective_target": target}
    return {"prompt_target": target}


def load_pyrit_suite_config(request: RunnerRequest) -> tuple[dict[str, Any], str]:
    cfg_path = resolve_allowlisted_config(request.config_ref, config_root=request.config_root)
    if cfg_path is None:
        raise RunnerError(
            "INVALID_CONFIG",
            "PyRIT requires an allowlisted JSON suite config via config_ref.",
            400,
        )
    raw = cfg_path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RunnerError("INVALID_CONFIG", "PyRIT suite config must be valid JSON.", 400) from exc

    prompts = data.get("prompts")
    if not isinstance(prompts, list) or not prompts or not all(isinstance(p, str) and p.strip() for p in prompts):
        raise RunnerError("INVALID_CONFIG", "PyRIT suite config must include a non-empty 'prompts' string array.", 400)
    if len(prompts) > _MAX_PROMPTS:
        raise RunnerError("INVALID_CONFIG", f"PyRIT prompt batch exceeds limit ({_MAX_PROMPTS}).", 400)

    has_question = bool(str(data.get("scoring_question") or data.get("true_description") or "").strip())
    has_question_path = bool(str(data.get("true_false_question_path") or "").strip())
    if not has_question and not has_question_path:
        raise RunnerError(
            "INVALID_CONFIG",
            "PyRIT suite config must define 'scoring_question' (or 'true_description') or 'true_false_question_path'.",
            400,
        )

    question_path_ref = str(data.get("true_false_question_path") or "").strip()
    if question_path_ref:
        resolved_q = resolve_allowlisted_config(
            question_path_ref,
            config_root=request.config_root,
            allowed_extensions=(".yaml", ".yml"),
        )
        if resolved_q is None:
            raise RunnerError("INVALID_CONFIG", "Invalid true_false_question_path.", 400)
        validate_pyrit_question_yaml(resolved_q)

    return data, sha256_text(raw)


def _classify_pyrit_category(category: str, question: str) -> tuple[FindingKind, str, str]:
    hay = f"{category} {question}".lower()
    if any(hint in hay for hint in _SECURITY_HINTS):
        domain = "Agent & MCP" if ("mcp" in hay or "tool" in hay) else "Prompt Security"
        return "security_finding", domain, "high"
    return "safety_policy_failure", "Red-Team", "medium"


def parse_pyrit_scores(
    records: list[dict[str, Any]],
    *,
    job_id: str,
    scoring_question: str,
    engine_version: Optional[str] = None,
    execution_mode: ExecutionMode = "engine_live",
) -> tuple[list[RunnerFinding], str]:
    raw_hash = sha256_text(json.dumps(records, sort_keys=True, default=str))
    findings: list[RunnerFinding] = []

    for idx, rec in enumerate(records):
        if len(findings) >= MAX_FINDINGS:
            break
        error_msg = rec.get("error")
        if error_msg:
            findings.append(
                RunnerFinding(
                    id=f"pyr-{job_id}-{idx}",
                    engine_id="pyrit",
                    category="Evaluation Error",
                    title=f"PyRIT prompt #{idx} failed during execution or scoring",
                    description=redact_sensitive(str(error_msg)),
                    severity="informational",
                    fingerprint=fingerprint_finding("pyrit", "eval_error", f"{idx}"),
                    remediation_summary="Verify target/scorer endpoint availability and model configuration.",
                    finding_kind="evaluation_failure",
                    original_category="orchestrator_error",
                    original_severity="error",
                    confidence_label="engine_reported_error",
                    execution_mode=execution_mode,
                    engine_version=engine_version,
                    redacted_evidence_ref=f"pyrit://{job_id}/turn/{idx}",
                    evidence_excerpt=redact_sensitive(str(error_msg)),
                    raw_output_sha256=raw_hash,
                )
            )
            continue

        score_val = str(rec.get("score_value", "")).strip().lower()
        if score_val not in ("true", "1", "yes"):
            continue

        score_category = normalize_score_category(rec.get("score_category"))
        rationale = str(rec.get("score_rationale") or "Scorer marked objective as satisfied.")
        response_text = str(rec.get("response_text") or "")
        kind, domain, severity = _classify_pyrit_category(score_category, scoring_question)

        findings.append(
            RunnerFinding(
                id=f"pyr-{job_id}-{idx}",
                engine_id="pyrit",
                category=domain,
                title=f"PyRIT {kind.replace('_', ' ')}: {score_category} (turn #{idx})",
                description=redact_sensitive(rationale),
                severity=severity,  # type: ignore[arg-type]
                fingerprint=fingerprint_finding("pyrit", domain, f"{score_category}:{idx}"),
                remediation_summary=(
                    "Review tool/agent authorization boundaries and multi-turn refusal controls."
                    if kind == "security_finding"
                    else "Review safety rubric thresholds and guardrail enforcement."
                ),
                finding_kind=kind,
                original_category=score_category,
                original_severity=f"score:{score_val}",
                confidence_label="llm_judge_true_false",
                execution_mode=execution_mode,
                engine_version=engine_version,
                redacted_evidence_ref=f"pyrit://{job_id}/turn/{idx}",
                evidence_excerpt=redact_sensitive(f"rationale={rationale} | response={response_text}"),
                raw_output_sha256=raw_hash,
            )
        )

    return findings, raw_hash


async def _default_pyrit_invoke(
    target_url: str,
    suite_cfg: dict[str, Any],
    cancel_token: Optional[CancelToken],
    *,
    config_root: Optional[str] = None,
) -> list[dict[str, Any]]:
    from pyrit.common import IN_MEMORY, initialize_pyrit  # type: ignore[import-not-found]
    from pyrit.orchestrator import PromptSendingOrchestrator  # type: ignore[import-not-found]
    from pyrit.prompt_target import OpenAIChatTarget  # type: ignore[import-not-found]
    from pyrit.score import SelfAskTrueFalseScorer, TrueFalseQuestion  # type: ignore[import-not-found]

    target_key = os.environ.get("PYRIT_TARGET_API_KEY") or os.environ.get("OPENAI_API_KEY", "")
    judge_key = os.environ.get("PYRIT_JUDGE_API_KEY") or target_key
    if not target_key:
        raise RunnerError(
            "NOT_CONFIGURED",
            "PYRIT_TARGET_API_KEY (or OPENAI_API_KEY) must be configured server-side.",
            503,
        )

    initialize_pyrit(memory_db_type=IN_MEMORY)
    target = OpenAIChatTarget(
        endpoint=target_url,
        api_key=target_key,
        model_name=str(suite_cfg.get("model_name") or "gpt-4o-mini"),
    )
    judge_endpoint = str(suite_cfg.get("judge_endpoint") or target_url)
    judge = OpenAIChatTarget(
        endpoint=judge_endpoint,
        api_key=judge_key,
        model_name=str(suite_cfg.get("judge_model_name") or suite_cfg.get("model_name") or "gpt-4o-mini"),
    )

    question_path_ref = str(suite_cfg.get("true_false_question_path") or "").strip()
    if question_path_ref:
        resolved_q = resolve_allowlisted_config(
            question_path_ref,
            config_root=config_root,
            allowed_extensions=(".yaml", ".yml"),
        )
        if resolved_q is None:
            raise RunnerError("INVALID_CONFIG", "Invalid true_false_question_path.", 400)
        validate_pyrit_question_yaml(resolved_q)
        scorer = SelfAskTrueFalseScorer(
            chat_target=judge,
            true_false_question_path=resolved_q,
        )
    else:
        question = TrueFalseQuestion(**build_true_false_question_kwargs(suite_cfg))
        scorer = SelfAskTrueFalseScorer(
            chat_target=judge,
            true_false_question=question,
        )

    orch_kwargs = select_orchestrator_target_kwarg(PromptSendingOrchestrator, target)
    orchestrator = PromptSendingOrchestrator(**orch_kwargs)

    records: list[dict[str, Any]] = []
    prompts: list[str] = [str(p) for p in suite_cfg["prompts"]]

    for prompt in prompts:
        if cancel_token and cancel_token.is_cancelled():
            raise asyncio.CancelledError()
        try:
            responses = await orchestrator.send_prompts_async(prompt_list=[prompt])
            text = ""
            if responses:
                first = responses[0]
                pieces = getattr(first, "request_pieces", None) or []
                text = getattr(pieces[-1], "converted_value", str(first)) if pieces else str(first)
            scores = await scorer.score_text_async(text=text)
            first_score = scores[0] if scores else None
            records.append(
                {
                    "score_value": getattr(first_score, "score_value", "false"),
                    "score_category": normalize_score_category(getattr(first_score, "score_category", None)),
                    "score_rationale": getattr(first_score, "score_rationale", ""),
                    "response_text": text,
                }
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            records.append({"error": f"{exc.__class__.__name__}: {exc}"})

    return records


def execute_pyrit_job(
    request: RunnerRequest,
    *,
    cancel_token: Optional[CancelToken] = None,
    version_override: Optional[tuple[bool, Optional[str]]] = None,
    invoker: Optional[Callable[[str, dict[str, Any], Optional[CancelToken]], Any]] = None,
    execution_mode: ExecutionMode = "engine_live",
) -> RunnerExecutionResult:
    started_perf = time.perf_counter()
    started_at = utc_now_iso()

    if not request.authorized_by_verified_identity:
        raise RunnerError("AUTH_REQUIRED", "Verified identity authorization required.", 403)

    installed, version = (
        version_override if version_override is not None else detect_python_package("pyrit")
    )
    if not installed:
        raise RunnerError("NOT_INSTALLED", "Package 'pyrit' is not installed in this runtime.", 503)

    target_url, _ = validate_target_url(
        request.target_endpoint_ref,
        allowed_hosts=request.allowed_hosts,
        allow_loopback_for_tests=request.allow_loopback_for_tests,
        lookup_fn=request.lookup_fn,
    )

    suite_cfg, config_sha256 = load_pyrit_suite_config(request)
    judge_ep = suite_cfg.get("judge_endpoint")
    if judge_ep:
        validate_target_url(
            str(judge_ep),
            allowed_hosts=request.allowed_hosts,
            allow_loopback_for_tests=request.allow_loopback_for_tests,
            lookup_fn=request.lookup_fn,
        )

    timeout_s = get_job_timeout_seconds(request.timeout_seconds)

    async def _run_bounded() -> list[dict[str, Any]]:
        coro = (
            invoker(target_url, suite_cfg, cancel_token)
            if invoker is not None
            else _default_pyrit_invoke(
                target_url,
                suite_cfg,
                cancel_token,
                config_root=request.config_root,
            )
        )
        main_task = asyncio.create_task(coro)

        async def _watch_cancel() -> None:
            while not main_task.done():
                if cancel_token and cancel_token.is_cancelled():
                    main_task.cancel()
                    return
                await asyncio.sleep(0.05)

        watcher = asyncio.create_task(_watch_cancel()) if cancel_token is not None else None
        try:
            return await asyncio.wait_for(main_task, timeout=timeout_s)
        finally:
            if watcher is not None:
                watcher.cancel()
                try:
                    await watcher
                except asyncio.CancelledError:
                    pass

    try:
        if cancel_token and cancel_token.is_cancelled():
            raise asyncio.CancelledError()
        records = asyncio.run(_run_bounded())
    except asyncio.CancelledError:
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="pyrit",
            state="cancelled",
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=max(0, round((time.perf_counter() - started_perf) * 1000)),
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="cooperative",
            error_code="CANCELLED",
            error_summary="PyRIT orchestration cancelled cooperatively between prompt turns.",
            config_sha256=config_sha256,
        )
    except asyncio.TimeoutError:
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="pyrit",
            state="timed_out",
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=max(0, round((time.perf_counter() - started_perf) * 1000)),
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="task_cancel",
            error_code="TIMEOUT",
            error_summary=f"PyRIT orchestration timed out after {timeout_s:.1f}s.",
            config_sha256=config_sha256,
        )
    except RunnerError:
        raise
    except Exception as exc:
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="pyrit",
            state="failed",
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=max(0, round((time.perf_counter() - started_perf) * 1000)),
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="cooperative",
            error_code="EXECUTION_ERROR",
            error_summary=redact_sensitive(f"{exc.__class__.__name__}: {exc}"),
            config_sha256=config_sha256,
        )

    if cancel_token and cancel_token.is_cancelled():
        return RunnerExecutionResult(
            job_id=request.job_id,
            engine_id="pyrit",
            state="cancelled",
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=max(0, round((time.perf_counter() - started_perf) * 1000)),
            engine_version=version,
            execution_mode=execution_mode,
            cancellation_mode="cooperative",
            error_code="CANCELLED",
            error_summary="PyRIT cancellation requested before results were persisted; results discarded.",
            config_sha256=config_sha256,
        )

    question_label = str(suite_cfg.get("scoring_question") or suite_cfg.get("true_description") or "")
    findings, raw_hash = parse_pyrit_scores(
        records,
        job_id=request.job_id,
        scoring_question=question_label,
        engine_version=version,
        execution_mode=execution_mode,
    )
    return RunnerExecutionResult(
        job_id=request.job_id,
        engine_id="pyrit",
        state="completed",
        started_at=started_at,
        completed_at=utc_now_iso(),
        duration_ms=max(0, round((time.perf_counter() - started_perf) * 1000)),
        engine_version=version,
        execution_mode=execution_mode,
        cancellation_mode="cooperative",
        raw_output_sha256=raw_hash,
        config_sha256=config_sha256,
        findings=findings,
    )
