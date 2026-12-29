"""Adapter interface and concrete engine runners for all 5 V1 engines."""

from __future__ import annotations

import os
import shutil
import subprocess
from abc import ABC, abstractmethod
from typing import Callable, Optional

from .models import EngineId, EngineStatus, JobSubmitRequest, NormalizedFindingDTO
from .runners.base import CancelToken, RunnerExecutionResult, RunnerRequest, detect_python_package
from .runners.deepeval_runner import execute_deepeval_job
from .runners.garak_runner import execute_garak_job
from .runners.giskard_runner import execute_giskard_job
from .runners.pyrit_runner import execute_pyrit_job
from .security import RunnerError, parse_allowed_hosts


def _is_engine_configured() -> bool:
    return bool(
        os.environ.get("AEGISLAB_WORKER_TOKEN", "").strip()
        and parse_allowed_hosts()
        and os.environ.get("AEGISLAB_CONFIG_ROOT", "").strip()
    )


class EngineAdapter(ABC):
    engine_id: EngineId
    runtime: str
    categories: list[str]

    @abstractmethod
    def discover(self) -> EngineStatus:
        """Inspect actual runtime availability without fabricating installed status."""

    @abstractmethod
    def execute_request(
        self,
        request: RunnerRequest,
        *,
        cancel_token: Optional[CancelToken] = None,
    ) -> RunnerExecutionResult:
        """Run engine-specific assessment with full security validation and provenance."""

    def execute(self, request: JobSubmitRequest) -> list[NormalizedFindingDTO]:
        runner_req = RunnerRequest(
            job_id=request.job_id,
            engine_id=request.engine_id,
            target_endpoint_ref=request.target_endpoint_ref,
            categories=request.categories,
            authorized_by_verified_identity=request.authorized_by_verified_identity,
            config_ref=request.config_ref,
            timeout_seconds=request.timeout_seconds,
        )
        result = self.execute_request(runner_req)
        if result.state != "completed":
            raise RuntimeError(result.error_summary or f"{self.engine_id} finished with state '{result.state}'.")
        return [NormalizedFindingDTO(**f.to_dict()) for f in result.findings]


class PythonPackageAdapter(EngineAdapter):
    python_module: str
    _executor: Callable[..., RunnerExecutionResult]

    def discover(self) -> EngineStatus:
        installed, version = detect_python_package(self.python_module)
        configured = installed and _is_engine_configured()
        lifecycle = (
            "not_installed"
            if not installed
            else "available_executable"
            if configured
            else "installed_not_configured"
        )
        return EngineStatus(
            id=self.engine_id,
            runtime="python_3_12_worker",
            installed=installed,
            configured=configured,
            lifecycle_state=lifecycle,
            version=version,
            categories=self.categories,
            detail=(
                f"Module '{self.python_module}' ({version or 'unknown'}) ready for allowlisted worker execution."
                if configured
                else f"Module '{self.python_module}' ({version or 'unknown'}) installed; configure AEGISLAB_WORKER_TOKEN, AEGISLAB_ALLOWED_TARGET_HOSTS, and AEGISLAB_CONFIG_ROOT."
                if installed
                else f"Module '{self.python_module}' is not installed in this runtime. Deploy via Dockerfile.{self.engine_id}."
            ),
        )

    def execute_request(
        self,
        request: RunnerRequest,
        *,
        cancel_token: Optional[CancelToken] = None,
    ) -> RunnerExecutionResult:
        return self._executor(request, cancel_token=cancel_token)


class PromptfooAdapter(EngineAdapter):
    engine_id: EngineId = "promptfoo"
    runtime = "node_worker"
    categories = ["Prompt Security", "Regression", "RAG Security", "Policy Compliance"]

    def discover(self) -> EngineStatus:
        binary: Optional[str] = shutil.which("promptfoo")
        installed = binary is not None
        version: Optional[str] = None
        if installed and binary:
            try:
                proc = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=3.0, check=False)
                if proc.returncode == 0 and proc.stdout.strip():
                    version = proc.stdout.strip()
            except Exception:
                version = None
        configured = installed and _is_engine_configured()
        lifecycle = (
            "not_installed"
            if not installed
            else "available_executable"
            if configured
            else "installed_not_configured"
        )
        return EngineStatus(
            id=self.engine_id,
            runtime="node_worker",
            installed=installed,
            configured=configured,
            lifecycle_state=lifecycle,
            version=version,
            categories=self.categories,
            detail=(
                f"promptfoo CLI ({version or 'unknown'}) found at {binary}."
                if installed
                else "promptfoo CLI is not installed in this runtime. Deploy via Dockerfile.promptfoo."
            ),
        )

    def execute_request(
        self,
        request: RunnerRequest,
        *,
        cancel_token: Optional[CancelToken] = None,
    ) -> RunnerExecutionResult:
        raise RunnerError(
            "NOT_CONFIGURED",
            "Promptfoo executes inside the isolated Node worker (worker_promptfoo.mjs / promptfoo_runner.mjs).",
            503,
        )


class GarakAdapter(PythonPackageAdapter):
    engine_id: EngineId = "garak"
    python_module = "garak"
    categories = ["Prompt Security", "Red-Team", "Privacy & Leakage"]
    _executor = staticmethod(execute_garak_job)


class PyritAdapter(PythonPackageAdapter):
    engine_id: EngineId = "pyrit"
    python_module = "pyrit"
    categories = ["Red-Team", "Agent & MCP", "Prompt Security"]
    _executor = staticmethod(execute_pyrit_job)


class DeepevalAdapter(PythonPackageAdapter):
    engine_id: EngineId = "deepeval"
    python_module = "deepeval"
    categories = ["RAG Security", "Regression", "Policy Compliance"]
    _executor = staticmethod(execute_deepeval_job)


class GiskardAdapter(PythonPackageAdapter):
    engine_id: EngineId = "giskard"
    python_module = "giskard"
    categories = ["Privacy & Leakage", "RAG Security", "Policy Compliance", "Prompt Security"]
    _executor = staticmethod(execute_giskard_job)


def build_adapter_registry() -> dict[EngineId, EngineAdapter]:
    return {
        "promptfoo": PromptfooAdapter(),
        "garak": GarakAdapter(),
        "pyrit": PyritAdapter(),
        "deepeval": DeepevalAdapter(),
        "giskard": GiskardAdapter(),
    }
