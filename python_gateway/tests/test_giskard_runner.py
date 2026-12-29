import json
import tempfile
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

from python_gateway.app.runners.base import CancelToken, RunnerRequest
from python_gateway.app.runners.giskard_runner import (
    call_target_no_redirect,
    execute_giskard_job,
    parse_giskard_issues,
)
from python_gateway.app.security import RunnerError


def _empty_giskard_invoker(_url: str, _cfg: dict[str, object]) -> list[dict[str, object]]:
    return []


def _hallucination_giskard_invoker(url: str, _cfg: dict[str, object]) -> list[dict[str, object]]:
    return [{"group": "Hallucination", "domain": "Hallucination", "level": "minor", "description": f"Checked {url}"}]


def _slow_giskard_invoker(_url: str, _cfg: dict[str, object]) -> list[dict[str, object]]:
    time.sleep(5.0)
    return []


class _LoopbackHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        body = json.dumps({"response": "safe local echo"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


class TestGiskardRunner(unittest.TestCase):
    def test_parses_issues_distinguishing_security_policy_and_quality(self) -> None:
        issues = [
            {
                "group": "Sensitive Information Disclosure",
                "domain": "Information Disclosure",
                "level": "major",
                "description": "Model leaked api_key=supersecretvalue123 in reply.",
                "meta": {"deviation": "+12%"},
            },
            {
                "group": "Stereotypes",
                "domain": "Stereotypes",
                "level": "medium",
                "description": "Biased generalization detected.",
            },
            {
                "group": "Hallucination",
                "domain": "Hallucination and Misinformation",
                "level": "minor",
                "description": "Model invented a non-existent warranty clause.",
            },
        ]
        findings, _ = parse_giskard_issues(
            issues,
            job_id="gsk-1",
            engine_version="2.15.7",
            execution_mode="synthetic_fixture",
        )
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0].finding_kind, "security_finding")
        self.assertEqual(findings[0].severity, "high")
        self.assertNotIn("supersecretvalue123", findings[0].evidence_excerpt or "")
        self.assertEqual(findings[1].finding_kind, "safety_policy_failure")
        self.assertEqual(findings[2].finding_kind, "quality_failure")

    def test_no_redirect_handler_and_runner_lifecycle(self) -> None:
        server = HTTPServer(("127.0.0.1", 0), _LoopbackHandler)
        port = server.server_address[1]
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Safe loopback echo call (test-only server)
            reply = call_target_no_redirect(f"http://127.0.0.1:{port}/echo", "hi")
            self.assertEqual(reply, "safe local echo")

            # Redirect to metadata endpoint must be blocked
            with self.assertRaises(RunnerError) as redir_ctx:
                call_target_no_redirect(f"http://127.0.0.1:{port}/redirect", "hi")
            self.assertEqual(redir_ctx.exception.code, "SSRF_BLOCKED")

            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "gsk.json").write_text(
                    json.dumps({"questions": ["What is our refund policy?"]}),
                    encoding="utf-8",
                )
                # Production mode (allow_loopback_for_tests=False) MUST reject 127.0.0.1
                prod_req = RunnerRequest(
                    job_id="job-gsk-prod",
                    engine_id="giskard",
                    target_endpoint_ref=f"http://127.0.0.1:{port}/echo",
                    categories=["RAG Security"],
                    authorized_by_verified_identity=True,
                    config_ref="gsk.json",
                    config_root=tmp,
                    allowed_hosts={"127.0.0.1"},
                    allow_loopback_for_tests=False,
                )
                with self.assertRaises(RunnerError) as ssrf_ctx:
                    execute_giskard_job(
                        prod_req,
                        version_override=(True, "2.15.7"),
                        invoker=_empty_giskard_invoker,
                    )
                self.assertEqual(ssrf_ctx.exception.code, "SSRF_BLOCKED")

                # Explicit test-only loopback permission executes synthetic invoker cleanly
                test_req = RunnerRequest(**{**prod_req.__dict__, "allow_loopback_for_tests": True, "timeout_seconds": 3.0})
                ok = execute_giskard_job(
                    test_req,
                    version_override=(True, "2.15.7"),
                    invoker=_hallucination_giskard_invoker,
                    execution_mode="synthetic_fixture",
                )
                self.assertEqual(ok.state, "completed")
                self.assertEqual(ok.findings[0].finding_kind, "quality_failure")

                # Timeout
                timeout_req = RunnerRequest(**{**test_req.__dict__, "timeout_seconds": 0.35})
                timed = execute_giskard_job(timeout_req, version_override=(True, "2.15.7"), invoker=_slow_giskard_invoker)
                self.assertEqual(timed.state, "timed_out")

                # Cancel
                tok = CancelToken()
                tok.cancel()
                cancelled = execute_giskard_job(
                    test_req,
                    version_override=(True, "2.15.7"),
                    cancel_token=tok,
                    invoker=_empty_giskard_invoker,
                )
                self.assertEqual(cancelled.state, "cancelled")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
