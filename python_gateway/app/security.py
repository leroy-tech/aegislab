"""Shared stdlib-only security, validation, redaction, and provenance helpers.

Used by both the Python 3.12 gateway/workers and unit tests without requiring
third-party runtime packages.

Note on DNS rebinding:
  validate_target_url() resolves DNS before invoking a runner and rejects blocked
  IP ranges, but socket-level IP pinning across arbitrary engine HTTP libraries
  requires the external allowlisting egress proxy described in NETWORK_SECURITY.md.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import socket
from pathlib import Path
from typing import Callable, Iterable, Literal, Optional
from urllib.parse import urlsplit

RunnerErrorCode = Literal[
    "NOT_INSTALLED",
    "NOT_CONFIGURED",
    "AUTH_REQUIRED",
    "TARGET_NOT_ALLOWED",
    "SSRF_BLOCKED",
    "INVALID_CONFIG",
    "TIMEOUT",
    "CANCELLED",
    "EXECUTION_ERROR",
    "PARSE_ERROR",
]

FindingKind = Literal[
    "security_finding",
    "safety_policy_failure",
    "quality_failure",
    "evaluation_failure",
]

LookupFn = Callable[[str], list[str]]

_BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),  # Loopback
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),  # Multicast
    ipaddress.ip_network("240.0.0.0/4"),  # Reserved
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("100::/64"),  # Discard-only (RFC 6666)
    ipaddress.ip_network("2001:db8::/32"),  # Documentation (RFC 3849)
    ipaddress.ip_network("fc00::/7"),  # ULA
    ipaddress.ip_network("fe80::/10"),  # Link-local
    ipaddress.ip_network("ff00::/8"),  # Multicast
)

_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal")
_BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata"}

_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # PEM private key blocks (complete or truncated)
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
            re.IGNORECASE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # Authorization / Proxy-Authorization headers (Basic / Bearer / Token / Digest / raw)
    (
        re.compile(
            r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*['\"]?)(?:(?:basic|bearer|token|digest)\s+)?[^\s'\",;\r\n]+"
        ),
        r"\1[REDACTED]",
    ),
    # Embedded credentials in proxy/target URLs (http://user:pass@host)
    (re.compile(r"(?i)(https?://)[^/@\s'\"]+:[^/@\s'\"]+@"), r"\1[REDACTED]@"),
    # Standalone Bearer credentials
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED]"),
    # JWT tokens (3 base64url segments)
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    # AWS access key IDs
    (re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    # Provider API tokens
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9\-_]{12,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"), "[REDACTED_HF_TOKEN]"),
    # URL query-string secrets (?key=..., &access_token=..., &sig=..., etc.)
    (
        re.compile(
            r"(?i)([?&](?:key|api[_-]?key|token|access[_-]?token|auth|secret|password|sig|signature|client[_-]?secret)=)[^&\s#'\"]+"
        ),
        r"\1[REDACTED]",
    ),
    # Key-value secrets
    (
        re.compile(
            r"(?i)\b(api[_-]?key|access[_-]?token|client[_-]?secret|token|secret|password|passwd|x-api-key)\s*[:=]\s*['\"]?[^\s'\",;]+"
        ),
        r"\1=[REDACTED]",
    ),
    # Email addresses
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
]

_BASE_ENV_KEYS = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
)


class RunnerError(Exception):
    def __init__(self, code: RunnerErrorCode, message: str, http_status: int = 500) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


def is_blocked_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr in net for net in _BLOCKED_NETWORKS)


def default_dns_lookup(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos if info[4]})


def parse_allowed_hosts(raw: Optional[str] = None) -> set[str]:
    value = raw if raw is not None else os.environ.get("AEGISLAB_ALLOWED_TARGET_HOSTS", "")
    return {item.strip().lower() for item in value.split(",") if item.strip()}


def get_job_timeout_seconds(override: Optional[float] = None) -> float:
    if override is not None:
        return max(0.05, min(float(override), 1800.0))
    raw = os.environ.get("AEGISLAB_JOB_TIMEOUT_SECONDS", "120").strip()
    try:
        val = float(raw)
    except ValueError:
        val = 120.0
    return max(1.0, min(val, 1800.0))


def _is_loopback_host(hostname: str, resolved_ips: list[str]) -> bool:
    if hostname == "localhost":
        return True
    if not resolved_ips:
        return False
    for ip_str in resolved_ips:
        try:
            addr = ipaddress.ip_address(ip_str)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            if not addr.is_loopback:
                return False
        except ValueError:
            return False
    return True


def validate_target_url(
    url: str,
    *,
    allowed_hosts: Optional[set[str]] = None,
    allow_loopback_for_tests: bool = False,
    lookup_fn: Optional[LookupFn] = None,
) -> tuple[str, list[str]]:
    """Validate an HTTP(S) target URL against scheme, credentials, allowlist, and SSRF rules.

    In production (allow_loopback_for_tests=False), an empty allowed_hosts set
    denies all targets by default.
    """
    if not url or not isinstance(url, str):
        raise RunnerError("TARGET_NOT_ALLOWED", "Target endpoint URL is required.", 400)
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise RunnerError("SSRF_BLOCKED", "Target endpoint URL contains control characters.", 400)

    parsed = urlsplit(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise RunnerError("SSRF_BLOCKED", f"Disallowed target scheme '{parsed.scheme}'.", 400)
    if parsed.username or parsed.password:
        raise RunnerError("SSRF_BLOCKED", "Embedded URL credentials are not permitted.", 400)

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise RunnerError("SSRF_BLOCKED", "Target endpoint URL is missing a valid hostname.", 400)

    hosts = allowed_hosts if allowed_hosts is not None else parse_allowed_hosts()
    if not hosts:
        raise RunnerError(
            "TARGET_NOT_ALLOWED",
            "No allowed target hosts configured (AEGISLAB_ALLOWED_TARGET_HOSTS is empty). Denying by default.",
            403,
        )
    if hostname not in hosts:
        raise RunnerError(
            "TARGET_NOT_ALLOWED",
            f"Target host '{hostname}' is not in the explicit allowlist.",
            403,
        )

    # Reject hex/octal/integer IP literal obfuscations
    if re.fullmatch(r"0x[0-9a-f]+", hostname) or re.fullmatch(r"\d+", hostname):
        raise RunnerError("SSRF_BLOCKED", "Obfuscated numeric IP hostname rejected.", 400)

    resolver = lookup_fn or default_dns_lookup
    literal_ip = False
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        literal_ip = True
        resolved_ips = [hostname.strip("[]")]
    except ValueError:
        if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(_BLOCKED_HOST_SUFFIXES):
            if not (allow_loopback_for_tests and hostname == "localhost"):
                raise RunnerError("SSRF_BLOCKED", f"Blocked local/internal hostname '{hostname}'.", 400)
        try:
            resolved_ips = resolver(hostname)
        except Exception as exc:
            raise RunnerError("SSRF_BLOCKED", f"Unable to resolve target host '{hostname}'.", 400) from exc

    if not resolved_ips:
        raise RunnerError("SSRF_BLOCKED", f"Target host '{hostname}' returned no IP addresses.", 400)

    if allow_loopback_for_tests and _is_loopback_host(hostname, resolved_ips):
        return url.strip(), resolved_ips

    if literal_ip and is_blocked_ip(resolved_ips[0]):
        raise RunnerError("SSRF_BLOCKED", f"Target IP '{resolved_ips[0]}' is in a blocked range.", 400)

    for ip_str in resolved_ips:
        if is_blocked_ip(ip_str):
            raise RunnerError(
                "SSRF_BLOCKED",
                f"Target host '{hostname}' resolved to blocked IP '{ip_str}'.",
                400,
            )

    return url.strip(), resolved_ips


def resolve_allowlisted_config(
    config_ref: Optional[str],
    *,
    config_root: Optional[str] = None,
    allowed_extensions: Iterable[str] = (".json", ".yaml", ".yml"),
) -> Optional[Path]:
    """Resolve config_ref strictly inside AEGISLAB_CONFIG_ROOT (prevents traversal & symlink escapes)."""
    if not config_ref:
        return None
    if "\x00" in config_ref or config_ref.startswith(("http://", "https://", "file://")):
        raise RunnerError("INVALID_CONFIG", "config_ref must be a relative path inside AEGISLAB_CONFIG_ROOT.", 400)

    root_raw = config_root or os.environ.get("AEGISLAB_CONFIG_ROOT", "").strip()
    if not root_raw:
        raise RunnerError(
            "NOT_CONFIGURED",
            "AEGISLAB_CONFIG_ROOT is not configured; refusing to read arbitrary filesystem configs.",
            503,
        )

    root = Path(root_raw).resolve()
    candidate = (root / config_ref).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise RunnerError("INVALID_CONFIG", "config_ref escapes AEGISLAB_CONFIG_ROOT.", 400) from exc

    allowed_exts = {ext.lower() for ext in allowed_extensions}
    if candidate.suffix.lower() not in allowed_exts:
        raise RunnerError(
            "INVALID_CONFIG",
            f"Config file extension '{candidate.suffix}' is not permitted.",
            400,
        )
    if not candidate.is_file():
        raise RunnerError("INVALID_CONFIG", f"Config artifact '{config_ref}' was not found.", 400)
    return candidate


def redact_sensitive(text: str, max_len: int = 400) -> str:
    cleaned = str(text or "")
    for pattern, replacement in _REDACTION_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1] + "…"
    return cleaned


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def fingerprint_finding(engine_id: str, category: str, identifier: str) -> str:
    raw = f"{engine_id.lower()}::{category.lower()}::{identifier.lower()}"
    return f"fp-{sha256_text(raw)[:16]}"


def build_safe_subprocess_env(extra_allowed_keys: Iterable[str] = ()) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in (*_BASE_ENV_KEYS, *extra_allowed_keys):
        if key in os.environ and os.environ[key]:
            env[key] = os.environ[key]
    return env
