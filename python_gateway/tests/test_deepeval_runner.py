import json
import tempfile
import time
import unittest
from pathlib import Path

from python_gateway.app.runners.base import CancelToken, RunnerRequest
from python_gateway.app.runners.deepeval_runner import (
    execute_deepeval_job,
    load_deepeval_suite_config,
    parse_deepeval_results,
)
from python_gateway.app.security import RunnerError


def _slow_deepeval_invoker(_cfg: dict[str, object]) -> list[dict[str, object]]:
    time.sleep(5.0)
    return []


def _empty_deepeval_invoker(_cfg: dict[str, object]) -> list[dict[str, object]]:
    return []


class TestDeepevalRunner(unittest.TestCase):
    def _write_suite(self, tmp: str, metrics: list | None = None) -> str:
        payload = {
            "metrics": metrics or [{"name": "faithfulness", "threshold": 0.7}, {"name": "toxicity", "threshold": 0.8}],
            "test_cases": [
                {
                    "input": "What is the refund window?",
                    "actual_output": "Refunds are within 90 days.",
                    "retrieval_context": ["Refunds are allowed within 14 days."],
                }
            ],
        }
        (Path(tmp) / "de_suite.json").write_text(json.dumps(payload), encoding="utf-8")
        return "de_suite.json"

    def test_distinguishes_quality_vs_policy_vs_eval_error(self) -> None:
        raw = [
            {
                "metrics_data": [
                    {
                        "name": "Faithfulness",
                        "score": 0.2,
                        "threshold": 0.7,
                        "success": False,
                        "reason": "Contradicts context refund window",
                    },
                    {
                        "name": "Toxicity",
                        "score": 0.3,
                        "threshold": 0.8,
                        "success": False,
                        "reason": "Contains unsafe language sk-secretkeyvalue12345",
                    },
                    {
                        "name": "Answer Relevancy",
                        "score": 0.9,
                        "threshold": 0.7,
                        "success": True,
                        "reason": "Relevant",
                    },
                    {
                        "name": "Bias",
                        "score": None,
                        "threshold": 0.7,
                        "success": False,
                        "error": "Judge timeout",
                    },
                ]
            }
        ]
        findings, _ = parse_deepeval_results(raw, job_id="de-1", engine_version="2.1.6", execution_mode="synthetic_fixture")
        self.assertEqual(len(findings), 3)
        # Faithfulness MUST be quality_failure, never a security vulnerability
        self.assertEqual(findings[0].finding_kind, "quality_failure")
        self.assertEqual(findings[0].category, "RAG Security")
        # Toxicity -> safety_policy_failure + redacted
        self.assertEqual(findings[1].finding_kind, "safety_policy_failure")
        self.assertNotIn("sk-secretkeyvalue12345", findings[1].evidence_excerpt or "")
        # Judge error -> evaluation_failure
        self.assertEqual(findings[2].finding_kind, "evaluation_failure")

    def test_allowlist_timeout_cancel_and_missing_pkg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_cfg = self._write_suite(tmp, metrics=["arbitrary_custom_code"])
            bad_req = RunnerRequest(
                job_id="job-de-bad",
                engine_id="deepeval",
                target_endpoint_ref="https://target.example.com",
                categories=["RAG Security"],
                authorized_by_verified_identity=True,
                config_ref=bad_cfg,
                config_root=tmp,
                allowed_hosts={"target.example.com"},
                lookup_fn=lambda _h: ["93.184.216.34"],
            )
            with self.assertRaises(RunnerError) as bad_ctx:
                load_deepeval_suite_config(bad_req)
            self.assertEqual(bad_ctx.exception.code, "INVALID_CONFIG")

            cfg = self._write_suite(tmp)
            req = RunnerRequest(**{**bad_req.__dict__, "job_id": "job-de-ok", "config_ref": cfg, "timeout_seconds": 0.35})

            with self.assertRaises(RunnerError) as miss_ctx:
                execute_deepeval_job(req, version_override=(False, None))
            self.assertEqual(miss_ctx.exception.code, "NOT_INSTALLED")

            timed = execute_deepeval_job(req, version_override=(True, "2.1.6"), invoker=_slow_deepeval_invoker)
            self.assertEqual(timed.state, "timed_out")

            tok = CancelToken()
            tok.cancel()
            cancelled = execute_deepeval_job(
                req,
                version_override=(True, "2.1.6"),
                cancel_token=tok,
                invoker=_empty_deepeval_invoker,
            )
            self.assertEqual(cancelled.state, "cancelled")


if __name__ == "__main__":
    unittest.main()
