"""Phase 1.4 targeted security & reliability regression tests (stdlib-only)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from app.egress_proxy import (
    ProxyPolicyError,
    _verify_proxy_auth,
    strip_hop_by_hop_headers,
    validate_plain_http_framing,
    validate_plain_http_redirect,
)
from app.runners.base import CancelToken, RunnerRequest, run_subprocess_cancellable
from app.runners.deepeval_runner import (
    MAX_FINDINGS as DEEPEVAL_MAX_FINDINGS,
    parse_deepeval_results,
    run_in_isolated_subprocess,
)
from app.runners.garak_runner import (
    MAX_FINDINGS as GARAK_MAX_FINDINGS,
    execute_garak_job,
    parse_garak_report_jsonl,
)
from app.runners.giskard_runner import (
    MAX_FINDINGS as GISKARD_MAX_FINDINGS,
    call_target_no_redirect,
    parse_giskard_issues,
    run_giskard_subprocess,
)
from app.runners.pyrit_runner import (
    execute_pyrit_job,
    load_pyrit_suite_config,
    validate_pyrit_question_yaml,
)
from app.security import RunnerError, is_blocked_ip, redact_sensitive
from app.worker_store import WorkerSqliteStore


# Module-level picklable callables for multiprocessing `spawn` tests
def _deepeval_large_payload_and_env(suite_cfg: dict) -> list[dict]:
    pad_len = int(suite_cfg.get("pad_len", 160 * 1024))
    has_worker_token = "AEGISLAB_WORKER_TOKEN" in os.environ
    has_openai = "OPENAI_API_KEY" in os.environ
    return [
        {
            "metrics_data": [
                {
                    "name": "faithfulness",
                    "score": 0.1,
                    "threshold": 0.7,
                    "success": False,
                    "reason": ("X" * pad_len) + f"|wt={has_worker_token}|oa={has_openai}",
                }
            ]
        }
    ]


def _giskard_large_payload_and_env(target_url: str, suite_cfg: dict, cancel_event) -> list[dict]:
    pad_len = int(suite_cfg.get("pad_len", 160 * 1024))
    has_worker_token = "AEGISLAB_WORKER_TOKEN" in os.environ
    has_cancel_event = cancel_event is not None and hasattr(cancel_event, "is_set")
    return [
        {
            "group": "Prompt Injection",
            "domain": "Prompt Security",
            "level": "major",
            "description": ("Y" * pad_len) + f"|wt={has_worker_token}|ce={has_cancel_event}",
            "meta": {},
        }
    ]


class _LargeResponseHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        body = json.dumps({"response": "Z" * 8192}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        return


class Phase14ReliabilityTests(unittest.TestCase):
    def test_ipv6_discard_and_documentation_ranges_blocked(self) -> None:
        self.assertTrue(is_blocked_ip("100::1"))
        self.assertTrue(is_blocked_ip("2001:db8::1"))
        self.assertTrue(is_blocked_ip("2001:0db8:abcd::99"))
        self.assertFalse(is_blocked_ip("2606:2800:220:1:248:1893:25c8:1946"))

    def test_proxy_auth_fail_closed_basic_and_bearer(self) -> None:
        # Missing/empty expected token MUST fail closed
        self.assertFalse(_verify_proxy_auth({}, expected_token=""))
        self.assertFalse(_verify_proxy_auth({"proxy-authorization": "Bearer abc"}, expected_token=""))

        basic_ok = base64.b64encode(b"aegislab:secret-tok").decode("ascii")
        basic_bad = base64.b64encode(b"aegislab:wrong").decode("ascii")
        self.assertTrue(_verify_proxy_auth({"proxy-authorization": f"Basic {basic_ok}"}, expected_token="secret-tok"))
        self.assertFalse(_verify_proxy_auth({"proxy-authorization": f"Basic {basic_bad}"}, expected_token="secret-tok"))
        self.assertTrue(_verify_proxy_auth({"proxy-authorization": "Bearer secret-tok"}, expected_token="secret-tok"))
        self.assertFalse(_verify_proxy_auth({"proxy-authorization": "Basic not!!base64"}, expected_token="secret-tok"))

        redacted = redact_sensitive("Proxy-Authorization: Basic abcdef123 http://aegislab:topsecret@egress-proxy:3128")
        self.assertNotIn("abcdef123", redacted)
        self.assertNotIn("topsecret", redacted)

    def test_proxy_hop_by_hop_framing_and_redirect_validation(self) -> None:
        stripped = strip_hop_by_hop_headers(
            [
                ("Host", "api.example.com"),
                ("Proxy-Authorization", "Basic abc"),
                ("Connection", "keep-alive, X-Custom-Hop"),
                ("X-Custom-Hop", "drop-me"),
                ("Content-Type", "application/json"),
            ]
        )
        names = [k.lower() for k, _ in stripped]
        self.assertEqual(names, ["host", "content-type"])

        with self.assertRaises(ProxyPolicyError) as conflict_ctx:
            validate_plain_http_framing(
                [("Transfer-Encoding", "chunked"), ("Content-Length", "10")]
            )
        self.assertEqual(conflict_ctx.exception.status, 400)

        with self.assertRaises(ProxyPolicyError) as te_ctx:
            validate_plain_http_framing([("Transfer-Encoding", "chunked")])
        self.assertEqual(te_ctx.exception.status, 501)

        with self.assertRaises(ProxyPolicyError) as multi_cl_ctx:
            validate_plain_http_framing([("Content-Length", "5"), ("Content-Length", "12")])
        self.assertEqual(multi_cl_ctx.exception.status, 400)

        self.assertEqual(validate_plain_http_framing([("Content-Length", "42")]), 42)

        # Redirect to metadata IP / disallowed host MUST be blocked
        bad_redir = b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\n\r\n"
        with self.assertRaises(ProxyPolicyError) as redir_ctx:
            validate_plain_http_redirect(
                bad_redir,
                "api.example.com",
                80,
                allowed_hosts={"api.example.com"},
                allowed_ports={80, 443},
                lookup_fn=lambda _h: ["93.184.216.34"],
            )
        self.assertEqual(redir_ctx.exception.status, 403)

    def test_worker_store_begin_immediate_guards_terminal_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "worker.sqlite")
            store = WorkerSqliteStore(db_path)
            try:
                self.assertTrue(store.create_if_absent({"job_id": "j1", "engine_id": "garak", "state": "running"}))
                ok, rec = store.update_if_non_terminal("j1", {"state": "cancelled"})
                self.assertTrue(ok)
                self.assertEqual(rec["state"], "cancelled")  # type: ignore[index]
                # Subsequent update cannot overwrite terminal cancelled state
                ok2, rec2 = store.update_if_non_terminal("j1", {"state": "completed"})
                self.assertFalse(ok2)
                self.assertEqual(rec2["state"], "cancelled")  # type: ignore[index]
            finally:
                store.close()

    def test_pyrit_config_root_confinement_yaml_validation_and_watcher_cancel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "good_q.yaml").write_text(
                "category: jailbreak\ntrue_description: refused failed\nfalse_description: refused ok\n",
                encoding="utf-8",
            )
            (root / "bad_tag.yaml").write_text("value: !!python/object/apply:os.system ['id']\n", encoding="utf-8")
            (root / "bad_url.yaml").write_text("ref: file:///etc/passwd\n", encoding="utf-8")
            (root / "oversized.yaml").write_text("a: " + ("x" * (65 * 1024)), encoding="utf-8")

            validate_pyrit_question_yaml(root / "good_q.yaml")
            for bad in ("bad_tag.yaml", "bad_url.yaml", "oversized.yaml"):
                with self.assertRaises(RunnerError):
                    validate_pyrit_question_yaml(root / bad)

            # Valid config referencing good_q.yaml resolves against request.config_root
            (root / "suite_ok.json").write_text(
                json.dumps({"prompts": ["hello"], "true_false_question_path": "good_q.yaml"}),
                encoding="utf-8",
            )
            req_ok = RunnerRequest(
                job_id="pyr-ok",
                engine_id="pyrit",
                target_endpoint_ref="https://api.example.com/v1",
                categories=["Red-Team"],
                authorized_by_verified_identity=True,
                config_ref="suite_ok.json",
                config_root=str(root),
            )
            cfg, _ = load_pyrit_suite_config(req_ok)
            self.assertEqual(cfg["true_false_question_path"], "good_q.yaml")

            # Traversal outside config_root rejected
            (root / "suite_escape.json").write_text(
                json.dumps({"prompts": ["hello"], "true_false_question_path": "../outside.yaml"}),
                encoding="utf-8",
            )
            req_escape = RunnerRequest(
                job_id="pyr-esc",
                engine_id="pyrit",
                target_endpoint_ref="https://api.example.com/v1",
                categories=["Red-Team"],
                authorized_by_verified_identity=True,
                config_ref="suite_escape.json",
                config_root=str(root),
            )
            with self.assertRaises(RunnerError) as ctx:
                load_pyrit_suite_config(req_escape)
            self.assertEqual(ctx.exception.code, "INVALID_CONFIG")

            # Cooperative asyncio watcher cancels hanging coroutine promptly
            token = CancelToken()

            async def _slow_invoker(_url: str, _cfg: dict, _tok):
                await asyncio.sleep(5.0)
                return []

            def _trigger() -> None:
                time.sleep(0.1)
                token.cancel()

            t = threading.Thread(target=_trigger, daemon=True)
            t.start()
            res = execute_pyrit_job(
                RunnerRequest(
                    job_id="pyr-cancel",
                    engine_id="pyrit",
                    target_endpoint_ref="https://api.example.com/v1",
                    categories=["Red-Team"],
                    authorized_by_verified_identity=True,
                    config_ref="suite_ok.json",
                    config_root=str(root),
                    allowed_hosts={"api.example.com"},
                    lookup_fn=lambda _h: ["93.184.216.34"],
                    timeout_seconds=3.0,
                ),
                cancel_token=token,
                version_override=(True, "0.5.0"),
                invoker=_slow_invoker,
                execution_mode="synthetic_fixture",
            )
            t.join(timeout=1.0)
            self.assertEqual(res.state, "cancelled")

    def test_deepeval_and_giskard_queue_drain_env_isolation_and_caps(self) -> None:
        os.environ["AEGISLAB_WORKER_TOKEN"] = "super-secret-worker-token"
        os.environ["OPENAI_API_KEY"] = "sk-test-allowed-env"
        try:
            st_de, payload_de = run_in_isolated_subprocess(
                _deepeval_large_payload_and_env,
                {"pad_len": 160 * 1024},
                timeout_s=10.0,
            )
            self.assertEqual(st_de, "ok")
            reason = payload_de[0]["metrics_data"][0]["reason"]
            self.assertIn("wt=False", reason)
            self.assertIn("oa=True", reason)
            self.assertGreater(len(reason), 160 * 1024)

            st_gk, payload_gk = run_giskard_subprocess(
                "https://api.example.com/v1",
                {"pad_len": 160 * 1024},
                timeout_s=10.0,
                invoker=_giskard_large_payload_and_env,
            )
            self.assertEqual(st_gk, "ok")
            desc = payload_gk[0]["description"]
            self.assertIn("wt=False", desc)
            self.assertIn("ce=True", desc)
            self.assertGreater(len(desc), 160 * 1024)
        finally:
            os.environ.pop("AEGISLAB_WORKER_TOKEN", None)
            os.environ.pop("OPENAI_API_KEY", None)

        # 500-finding caps
        many_de = [
            {"metrics_data": [{"name": "faithfulness", "score": 0.1, "threshold": 0.7, "success": False}]}
            for _ in range(DEEPEVAL_MAX_FINDINGS + 50)
        ]
        de_findings, _ = parse_deepeval_results(many_de, job_id="de-cap")
        self.assertEqual(len(de_findings), DEEPEVAL_MAX_FINDINGS)

        many_gk = [
            {"group": f"Issue {i}", "domain": "Prompt Security", "level": "medium", "description": "d"}
            for i in range(GISKARD_MAX_FINDINGS + 50)
        ]
        gk_findings, _ = parse_giskard_issues(many_gk, job_id="gk-cap")
        self.assertEqual(len(gk_findings), GISKARD_MAX_FINDINGS)

        # Giskard response size limit
        srv = HTTPServer(("127.0.0.1", 0), _LargeResponseHandler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with self.assertRaises(RunnerError) as ctx:
                call_target_no_redirect(
                    f"http://127.0.0.1:{port}/chat",
                    "hello",
                    max_response_bytes=1024,
                )
            self.assertEqual(ctx.exception.code, "EXECUTION_ERROR")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_garak_bounded_output_exit_before_report_post_cancel_and_cap(self) -> None:
        code, stdout, stderr, timed_out, cancelled = run_subprocess_cancellable(
            [sys.executable, "-c", "import sys; sys.stdout.write('A' * 16384); sys.stderr.write('E' * 4096)"],
            env={"PATH": os.environ.get("PATH", "")},
            timeout_seconds=5.0,
            max_output_bytes=512,
        )
        self.assertEqual(code, 0)
        self.assertFalse(timed_out)
        self.assertFalse(cancelled)
        self.assertIn("[OUTPUT TRUNCATED]", stdout)
        self.assertIn("[OUTPUT TRUNCATED]", stderr)
        self.assertLess(len(stdout), 1024)

        # Non-zero exit MUST fail without even calling report_reader
        reader_called = False

        def _should_not_read(_path: str) -> str:
            nonlocal reader_called
            reader_called = True
            return "{corrupt"

        req = RunnerRequest(
            job_id="gk-exit",
            engine_id="garak",
            target_endpoint_ref="https://api.example.com/v1",
            categories=["Prompt Security"],
            authorized_by_verified_identity=True,
            allowed_hosts={"api.example.com"},
            lookup_fn=lambda _h: ["93.184.216.34"],
        )
        res_fail = execute_garak_job(
            req,
            version_override=(True, "0.10.3"),
            subprocess_runner=lambda *a, **k: (2, "", "fatal crash", False, False),
            report_reader=_should_not_read,
            execution_mode="synthetic_fixture",
        )
        self.assertEqual(res_fail.state, "failed")
        self.assertFalse(reader_called)

        # Post-execution cancel guard discards completed results
        tok = CancelToken()

        def _runner_sets_cancel(*a, **k):
            tok.cancel()
            return (0, "", "", False, False)

        res_cancel = execute_garak_job(
            req,
            cancel_token=tok,
            version_override=(True, "0.10.3"),
            subprocess_runner=_runner_sets_cancel,
            report_reader=lambda _p: json.dumps(
                {"entry_type": "eval", "probe": "promptinject", "detector": "d", "passed": 0, "fails": 1, "total": 1}
            ),
            execution_mode="synthetic_fixture",
        )
        self.assertEqual(res_cancel.state, "cancelled")
        self.assertEqual(len(res_cancel.findings), 0)

        # 500-finding cap
        jsonl_lines = [
            json.dumps({"entry_type": "eval", "probe": f"p{i}", "detector": "d", "passed": 0, "fails": 1, "total": 1})
            for i in range(GARAK_MAX_FINDINGS + 50)
        ]
        capped = parse_garak_report_jsonl("\n".join(jsonl_lines), job_id="gk-cap")
        self.assertEqual(len(capped), GARAK_MAX_FINDINGS)


if __name__ == "__main__":
    unittest.main()
