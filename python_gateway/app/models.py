"""Pydantic schemas for the AegisLab Unified Python 3.12 Gateway."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, Field

EngineId = Literal["promptfoo", "garak", "pyrit", "deepeval", "giskard"]
JobState = Literal["queued", "running", "completed", "failed", "cancelled", "timed_out"]
Severity = Literal["critical", "high", "medium", "low", "informational"]
FindingKind = Literal[
    "security_finding",
    "safety_policy_failure",
    "quality_failure",
    "evaluation_failure",
]
ExecutionMode = Literal["engine_live", "synthetic_fixture"]
EngineLifecycleState = Literal[
    "available_executable",
    "installed_not_configured",
    "not_installed",
    "execution_failed",
    "timed_out",
    "cancelled",
    "succeeded",
]
CancellationMode = Literal["subprocess_kill", "task_cancel", "cooperative", "not_applicable"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class EngineStatus(BaseModel):
    id: EngineId
    runtime: Literal["node_worker", "python_3_12_worker"]
    installed: bool
    configured: bool
    lifecycle_state: EngineLifecycleState = "not_installed"
    version: Optional[str] = None
    categories: list[str]
    detail: str


class JobSubmitRequest(BaseModel):
    job_id: str = Field(..., min_length=3, max_length=120)
    engine_id: EngineId
    target_endpoint_ref: str = Field(..., min_length=3, max_length=500)
    categories: list[str] = Field(..., min_length=1, max_length=12)
    authorized_by_verified_identity: bool = False
    config_ref: Optional[str] = None
    timeout_seconds: Optional[float] = Field(default=None, ge=1.0, le=1800.0)


class NormalizedFindingDTO(BaseModel):
    id: str
    engine_id: EngineId
    category: str
    title: str
    description: str
    severity: Severity
    fingerprint: str
    remediation_summary: str
    redacted_evidence_ref: Optional[str] = None
    finding_kind: FindingKind = "evaluation_failure"
    original_category: Optional[str] = None
    original_severity: Optional[str] = None
    confidence_label: Optional[str] = None
    execution_mode: Optional[ExecutionMode] = None
    engine_version: Optional[str] = None
    evidence_excerpt: Optional[str] = None
    raw_output_sha256: Optional[str] = None


class JobRecord(BaseModel):
    job_id: str
    engine_id: EngineId
    state: JobState
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    duration_ms: Optional[int] = None
    engine_version: Optional[str] = None
    execution_mode: Optional[ExecutionMode] = None
    error_code: Optional[str] = None
    error_summary: Optional[str] = None
    cancellation_mode: Optional[CancellationMode] = None
    raw_output_sha256: Optional[str] = None
    config_sha256: Optional[str] = None
    findings: list[NormalizedFindingDTO] = Field(default_factory=list)
