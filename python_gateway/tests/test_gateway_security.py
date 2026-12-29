import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from python_gateway.app.runners.base import CancelToken, run_subprocess_cancellable
from python_gateway.app.security import (
    RunnerError,
    build_safe_subprocess_env,
    is_blocked_ip,
    redact_sensitive,
    resolve_allowlisted_config,
    validate_target_url,
)


class TestGatewaySecurity(unittest.TestCase):
    def test_blocked_ips_and_target_allowlist(self) -> None:
        for ip in ("127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.10", "169.254.169.254", "100.64.0.5", "::1", "fc00::1", "::ffff:127.0.0.1"):
            self.assertTrue(is_blocked_ip(ip), f"Expected blocked IP: {ip}")
        self.assertFalse(is_blocked_ip("93.184.216.34"))

        # Empty allowlist denies everything by default
        with self.assertRaises(RunnerError) as ctx:
            validate_target_url("https://api.example.com", allowed_hosts=set(), lookup_fn=lambda _h: ["93.184.216.34"])
        self.assertEqual(ctx.exception.code, "TARGET_NOT_ALLOWED")

        # Embedded credentials blocked
        with self.assertRaises(RunnerError) as cred_ctx:
            validate_target_url(
                "https://user:pass@api.example.com",
                allowed_hosts={"api.example.com"},
                lookup_fn=lambda _h: ["93.184.216.34"],
            )
        self.assertEqual(cred_ctx.exception.code, "SSRF_BLOCKED")

        # DNS resolving to private IP blocked
        with self.assertRaises(RunnerError) as dns_ctx:
            validate_target_url(
                "https://rebind.example.com",
                allowed_hosts={"rebind.example.com"},
                lookup_fn=lambda _h: ["192.168.0.5"],
            )
        self.assertEqual(dns_ctx.exception.code, "SSRF_BLOCKED")

    def test_config_confinement_redaction_and_env_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            good = Path(root) / "ok.json"
            good.write_text("{}", encoding="utf-8")
            bad = Path(outside) / "ext.json"
            bad.write_text("{}", encoding="utf-8")
            link = Path(root) / "sym.json"
            link.symlink_to(bad)

            self.assertEqual(resolve_allowlisted_config("ok.json", config_root=root), good.resolve())
            for ref in ("../ext.json", "sym.json", "file:///etc/passwd", "script.py"):
                with self.assertRaises(RunnerError):
                    resolve_allowlisted_config(ref, config_root=root)

        redacted = redact_sensitive("Authorization: Bearer abc123def sk-1234567890abcdef1234 alice@corp.example")
        self.assertNotIn("abc123def", redacted)
        self.assertNotIn("sk-1234567890abcdef1234", redacted)
        self.assertNotIn("alice@corp.example", redacted)

        os.environ["AEGIS_UNRELATED_SECRET"] = "must-not-leak"
        try:
            env = build_safe_subprocess_env(("GARAK_TARGET_API_KEY",))
            self.assertNotIn("AEGIS_UNRELATED_SECRET", env)
        finally:
            os.environ.pop("AEGIS_UNRELATED_SECRET", None)

    def test_real_subprocess_cancellation_and_timeout(self) -> None:
        token = CancelToken()

        def cancel_soon() -> None:
            time.sleep(0.15)
            token.cancel()

        t = threading.Thread(target=cancel_soon, daemon=True)
        t.start()
        _rc, _out, _err, timed_out, cancelled = run_subprocess_cancellable(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            env=build_safe_subprocess_env(),
            timeout_seconds=5.0,
            cancel_token=token,
        )
        t.join(timeout=2.0)
        self.assertTrue(cancelled)
        self.assertFalse(timed_out)

        _rc2, _out2, _err2, timed_out2, cancelled2 = run_subprocess_cancellable(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            env=build_safe_subprocess_env(),
            timeout_seconds=0.15,
        )
        self.assertTrue(timed_out2)
        self.assertFalse(cancelled2)


if __name__ == "__main__":
    unittest.main()
