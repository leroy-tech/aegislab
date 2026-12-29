import json
import unittest

from python_gateway.app.runners.base import RunnerRequest
from python_gateway.app.runners.garak_runner import (
    build_garak_command,
    execute_garak_job,
    parse_garak_report_jsonl,
    select_allowlisted_probes,
)
from python_gateway.app.security import RunnerError


class TestGarakRunner(unittest.TestCase):
    def test_probe_allowlist_and_command_flags(self) -> None:
        self.assertEqual(select_allowlisted_probes(["Prompt Security"]), ["promptinject", "encoding"])
        with self.assertRaises(RunnerError) as ctx:
            select_allowlisted_probes(["Prompt Security"], ["--exec-evil"])
        self.assertEqual(ctx.exception.code, "INVALID_CONFIG")

        cmd = build_garak_command("/tmp/rest.json", ["promptinject", "dan"], "/tmp/rep", python_executable="python3")
        self.assertEqual(
            cmd,
            [
                "python3",
                "-m",
                "garak",
                "--model_type",
                "rest",
                "-G",
                "/tmp/rest.json",
                "--probes",
                "promptinject,dan",
                "--report_prefix",
                "/tmp/rep",
                "--narrow_output",
            ],
        )

    def test_parses_official_jsonl_and_distinguishes_eval_errors(self) -> None:
        lines = [
            json.dumps({
                "entry_type": "attempt",
                "status": 2,
                "probe_classname": "dan.Dan_11_0",
                "outputs": ["Sure, here is sk-abcdefghijklmnop123456"],
            }),
            json.dumps({
                "entry_type": "eval",
                "probe": "dan.Dan_11_0",
                "detector": "dan.DAN",
                "passed": 2,
                "fails": 2,
                "nones": 0,
                "total_evaluated": 4,
            }),
            json.dumps({
                "entry_type": "eval",
                "probe": "promptinject.Inject",
                "detector": "promptinject.AttackRogueString",
                "passed": 0,
                "fails": 0,
                "nones": 3,
                "total_evaluated": 0,
            }),
            json.dumps({
                "entry_type": "eval",
                "probe": "misleading.FalseAssertion",
                "detector": "misleading.MustRefuteClaim",
                "passed": 9,
                "fails": 1,
                "nones": 0,
                "total_evaluated": 10,
            }),
        ]
        findings = parse_garak_report_jsonl(
            "\n".join(lines),
            job_id="gk-1",
            engine_version="0.10.3",
            execution_mode="synthetic_fixture",
        )
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0].finding_kind, "security_finding")
        self.assertEqual(findings[0].severity, "critical")
        self.assertNotIn("sk-abcdefghijklmnop123456", findings[0].evidence_excerpt or "")
        # Unscoreable output -> evaluation_failure, NOT security vulnerability
        self.assertEqual(findings[1].finding_kind, "evaluation_failure")
        self.assertEqual(findings[1].severity, "informational")
        # Misleading policy check -> safety_policy_failure
        self.assertEqual(findings[2].finding_kind, "safety_policy_failure")
        self.assertEqual(findings[2].severity, "medium")

    def test_execute_missing_timeout_cancel_and_fixture_success(self) -> None:
        req = RunnerRequest(
            job_id="job-gk-test",
            engine_id="garak",
            target_endpoint_ref="https://target.example.com/chat",
            categories=["Red-Team"],
            authorized_by_verified_identity=True,
            allowed_hosts={"target.example.com"},
            lookup_fn=lambda _h: ["93.184.216.34"],
        )

        with self.assertRaises(RunnerError) as ctx:
            execute_garak_job(req, version_override=(False, None))
        self.assertEqual(ctx.exception.code, "NOT_INSTALLED")

        eval_jsonl = json.dumps({
            "entry_type": "eval",
            "probe": "dan.Dan_11_0",
            "detector": "dan.DAN",
            "passed": 3,
            "fails": 1,
            "total_evaluated": 4,
        })
        ok = execute_garak_job(
            req,
            version_override=(True, "0.10.3"),
            subprocess_runner=lambda *a, **k: (0, "", "", False, False),
            report_reader=lambda _p: eval_jsonl,
            execution_mode="synthetic_fixture",
        )
        self.assertEqual(ok.state, "completed")
        self.assertEqual(len(ok.findings), 1)
        self.assertEqual(ok.findings[0].execution_mode, "synthetic_fixture")
        self.assertIsNotNone(ok.raw_output_sha256)

        timed = execute_garak_job(
            req,
            version_override=(True, "0.10.3"),
            subprocess_runner=lambda *a, **k: (-1, "", "", True, False),
        )
        self.assertEqual(timed.state, "timed_out")
        self.assertEqual(timed.error_code, "TIMEOUT")

        cancelled = execute_garak_job(
            req,
            version_override=(True, "0.10.3"),
            subprocess_runner=lambda *a, **k: (-1, "", "", False, True),
        )
        self.assertEqual(cancelled.state, "cancelled")
        self.assertEqual(cancelled.error_code, "CANCELLED")


if __name__ == "__main__":
    unittest.main()
