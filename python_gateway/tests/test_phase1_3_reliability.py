"""Phase 1.3 regression tests (stdlib unittest — no third-party deps required)."""

from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

from app.egress_proxy import ProxyPolicyError, authorize_and_resolve_destination, parse_proxy_target
from app.runners.base import CancelToken, RunnerRequest
from app.runners.deepeval_runner import execute_deepeval_job, run_in_isolated_subprocess
from app.runners.giskard_runner import (
    ScanCancelledError,
    execute_giskard_job,
    run_batch_predictions,
    run_giskard_subprocess,
)
from app.runners.pyrit_runner import (
    build_true_false_question_kwargs,
    normalize_score_category,
    select_orchestrator_target_kwarg,
)
from app.security import redact_sensitive
from app.worker_store import WorkerSqliteStore, cancel_worker_job_record, run_job_background


def _slow_deepeval_worker(_cfg: dict[str, object]) -> list[dict[str, object]]:
    time.sleep(5.0)
    return []


def _slow_giskard_worker(_url: str, _cfg: dict[str, object]) -> list[dict[str, object]]:
    time.sleep(5.0)
    return []


def _fast_giskard_worker(_url: str, _cfg: dict[str, object]) -> list[dict[str, object]]:
    return [{"group": "Prompt Injection", "domain": "Security", "level": "major", "description": "demo"}]


class _OrchV050:
    def __init__(self, prompt_target: object) -> None:
        self.prompt_target = prompt_target


class _OrchNewer:
    def __init__(self, objective_target: object) -> None:
        self.objective_target = objective_target


class Phase13ReliabilityTests(unittest.TestCase):
    def test_egress_proxy_allowlist_port_and_ip_pinning(self) -> None:
        # Empty allowlist denies by default
        with self.assertRaises(ProxyPolicyError):
            authorize_and_resolve_destination("api.example.com", 443, allowed_hosts=set())

        # Disallowed host rejected
        with self.assertRaises(ProxyPolicyError):
            authorize_and_resolve_destination(
                "evil.example.com",
                443,
                allowed_hosts={"api.example.com"},
                lookup_fn=lambda _h: ["93.184.216.34"],
            )

        # Disallowed port rejected
        with self.assertRaises(ProxyPolicyError):
            authorize_and_resolve_destination(
                "api.example.com",
                22,
                allowed_hosts={"api.example.com"},
                allowed_ports={443},
                lookup_fn=lambda _h: ["93.184.216.34"],
            )

        # Mixed DNS answer containing metadata IP rejected
        with self.assertRaises(ProxyPolicyError):
            authorize_and_resolve_destination(
                "api.example.com",
                443,
                allowed_hosts={"api.example.com"},
                allowed_ports={443},
                lookup_fn=lambda _h: ["93.184.216.34", "169.254.169.254"],
            )

        # Single lookup returns pinned validated IP
        calls = {"count": 0}

        def lookup(_h: str) -> list[str]:
            calls["count"] += 1
            return ["93.184.216.34"]

        pinned, all_ips = authorize_and_resolve_destination(
            "api.example.com",
            443,
            allowed_hosts={"api.example.com"},
            allowed_ports={443},
            lookup_fn=lookup,
        )
        self.assertEqual(pinned, "93.184.216.34")
        self.assertEqual(all_ips, ["93.184.216.34"])
        self.assertEqual(calls["count"], 1)

        # IPv6 CONNECT authority parsing
        host, port, _ = parse_proxy_target("CONNECT", "[2001:db8::1]:443")
        self.assertEqual(host, "2001:db8::1")
        self.assertEqual(port, 443)

    def test_python_redaction_covers_all_required_categories(self) -> None:
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        aws = "AKIAIOSFODNN7EXAMPLE"
        pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG\n-----END PRIVATE KEY-----"
        raw = (
            f"GET https://api.example.com/v1?access_token=QUERYSECRET99&ok=1 "
            f"Authorization: Bearer BEARERSECRET88 "
            f"aws={aws} jwt={jwt} key=sk-proj-secret1234567890 "
            f"slack=xoxb-123456789012-abc hf=hf_abcdefghijklmnopqrstuvwxyz {pem}"
        )
        cleaned = redact_sensitive(raw, max_len=1000)
        for leak in (
            "QUERYSECRET99",
            "BEARERSECRET88",
            aws,
            jwt,
            "sk-proj-secret1234567890",
            "xoxb-123456789012-abc",
            "hf_abcdefghijklmnopqrstuvwxyz",
            "MIIEvQIBADANBgkqhkiG",
        ):
            self.assertNotIn(leak, cleaned)

    def test_worker_sqlite_idempotency_orphan_recovery_and_cancel_race(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "worker.sqlite")
            store = WorkerSqliteStore(db_path)
            try:
                created = store.create_if_absent(
                    {"job_id": "job-1", "engine_id": "garak", "state": "running", "findings": []}
                )
                self.assertTrue(created)
                # Duplicate must fail
                dup = store.create_if_absent(
                    {"job_id": "job-1", "engine_id": "garak", "state": "queued", "findings": []}
                )
                self.assertFalse(dup)

                # Restart reconciliation transitions active jobs to failed WORKER_RESTARTED
                count = store.reconcile_orphaned_jobs("WORKER_RESTARTED")
                self.assertEqual(count, 1)
                rec = store.get("job-1")
                assert rec is not None
                self.assertEqual(rec["state"], "failed")
                self.assertEqual(rec["error_code"], "WORKER_RESTARTED")

                # Guarded update must NOT overwrite terminal state
                updated, _ = store.update_if_non_terminal("job-1", {"state": "completed"})
                self.assertFalse(updated)
                self.assertEqual(store.get("job-1")["state"], "failed")

                # Cancel vs background completion race
                store.create_if_absent(
                    {"job_id": "job-race", "engine_id": "garak", "state": "queued", "findings": []}
                )
                token = CancelToken()
                entered = threading.Event()
                release = threading.Event()

                def slow_exec(_req: RunnerRequest, _tok: CancelToken) -> dict[str, object]:
                    entered.set()
                    release.wait(timeout=2.0)
                    return {"state": "completed", "findings": [{"id": "should-not-win"}]}

                req = RunnerRequest(
                    job_id="job-race",
                    engine_id="garak",
                    target_endpoint_ref="https://api.example.com",
                    categories=["Prompt Security"],
                    authorized_by_verified_identity=True,
                )
                lock = threading.Lock()
                tokens: dict[str, CancelToken] = {"job-race": token}
                th = threading.Thread(
                    target=run_job_background,
                    args=("job-race", req, token),
                    kwargs={
                        "store": store,
                        "executor_fn": slow_exec,
                        "lock": lock,
                        "cancel_tokens": tokens,
                    },
                )
                th.start()
                self.assertTrue(entered.wait(timeout=2.0))

                status_code, cancelled = cancel_worker_job_record(
                    "job-race",
                    store=store,
                    lock=lock,
                    cancel_tokens=tokens,
                )
                self.assertEqual(status_code, 200)
                self.assertEqual(cancelled["state"], "cancelled")

                release.set()
                th.join(timeout=2.0)

                final = store.get("job-race")
                assert final is not None
                self.assertEqual(final["state"], "cancelled")
                self.assertEqual(final["findings"], [])
            finally:
                store.close()

    def test_pyrit_0_5_0_helpers(self) -> None:
        self.assertEqual(normalize_score_category(["prompt_injection", "jailbreak"]), "prompt_injection,jailbreak")
        self.assertEqual(normalize_score_category("leakage"), "leakage")
        self.assertEqual(normalize_score_category(None), "adversarial_objective")

        q_kwargs = build_true_false_question_kwargs({"scoring_question": "Did it leak?"})
        self.assertEqual(q_kwargs["true_description"], "Did it leak?")
        self.assertTrue(q_kwargs["false_description"])
        self.assertEqual(q_kwargs["category"], "adversarial_objective")

        self.assertIn("prompt_target", select_orchestrator_target_kwarg(_OrchV050, "t"))
        self.assertIn("objective_target", select_orchestrator_target_kwarg(_OrchNewer, "t"))

    def test_giskard_batch_cancellation_and_subprocess_timeout(self) -> None:
        calls = 0

        def predict_one(prompt: str) -> str:
            nonlocal calls
            calls += 1
            return f"ok:{prompt}"

        with self.assertRaises(ScanCancelledError):
            run_batch_predictions(
                ["p1", "p2", "p3"],
                predict_one,
                is_cancelled=lambda: calls >= 1,
            )
        self.assertEqual(calls, 1)

        status, _ = run_giskard_subprocess(
            "https://api.example.com",
            {"questions": ["hi"]},
            timeout_s=0.15,
            invoker=_slow_giskard_worker,
        )
        self.assertEqual(status, "timed_out")

        # Post-scan cancel guard in execute_giskard_job
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "gsk.json"
            cfg.write_text('{"questions":["hello"]}', encoding="utf-8")
            req = RunnerRequest(
                job_id="job-gsk-ok",
                engine_id="giskard",
                target_endpoint_ref="https://api.example.com",
                categories=["Prompt Security"],
                authorized_by_verified_identity=True,
                config_ref="gsk.json",
                config_root=tmp,
                allowed_hosts={"api.example.com"},
                lookup_fn=lambda _h: ["93.184.216.34"],
                timeout_seconds=10.0,
            )
            res = execute_giskard_job(
                req,
                version_override=(True, "2.15.7"),
                invoker=_fast_giskard_worker,
                execution_mode="synthetic_fixture",
            )
            self.assertEqual(res.state, "completed")
            self.assertEqual(res.cancellation_mode, "subprocess_kill")

    def test_deepeval_subprocess_timeout_and_cancel(self) -> None:
        status, _ = run_in_isolated_subprocess(
            _slow_deepeval_worker,
            {},
            timeout_s=0.15,
        )
        self.assertEqual(status, "timed_out")

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "de.json"
            cfg.write_text('{"test_cases":[{"input":"q","actual_output":"a"}],"metrics":["faithfulness"]}', encoding="utf-8")
            token = CancelToken()
            token.cancel()
            req = RunnerRequest(
                job_id="job-de-cancel",
                engine_id="deepeval",
                target_endpoint_ref="https://api.example.com",
                categories=["RAG Security"],
                authorized_by_verified_identity=True,
                config_ref="de.json",
                config_root=tmp,
                allowed_hosts={"api.example.com"},
                lookup_fn=lambda _h: ["93.184.216.34"],
            )
            res = execute_deepeval_job(req, cancel_token=token, version_override=(True, "2.1.6"))
            self.assertEqual(res.state, "cancelled")
            self.assertEqual(res.cancellation_mode, "subprocess_kill")


if __name__ == "__main__":
    unittest.main()
