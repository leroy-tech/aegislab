"""Allowlisting HTTP/HTTPS CONNECT forward egress proxy with IP pinning.

Stdlib-only Python 3.12 service designed to run as the sole outbound network
path for isolated engine workers attached to Docker `aegis-internal`.

Security properties enforced by source code:
- Mandatory fail-closed proxy authentication via AEGISLAB_EGRESS_PROXY_TOKEN:
  - Missing/empty token refuses all proxied requests (HTTP 407) and exits on startup.
  - Supports standard HTTP Basic proxy auth (`http://aegislab:<token>@egress-proxy:3128`)
    for httpx/urllib/curl/Node compatibility, plus Bearer token auth.
  - Constant-time comparison via hmac.compare_digest.
- Default-deny when AEGISLAB_ALLOWED_TARGET_HOSTS is empty.
- Explicit allowlist for destination hostnames and ports (default: 443).
- Resolves DNS once per connection, rejects any response containing a blocked
  IP (loopback, RFC1918, CGNAT, link-local / cloud metadata, IPv6 discard/docs/
  ULA/link-local/mapped private), and connects directly to the validated IP
  (socket IP pinning prevents DNS rebinding between lookup and connect).
- HTTPS CONNECT relays encrypted TLS bytes verbatim so client-side TLS SNI and
  certificate verification remain fully intact.
- Plain HTTP mode strips hop-by-hop headers, rejects conflicting Content-Length /
  Transfer-Encoding framing, and blocks forwarding 3xx Location redirects to
  disallowed hosts/ports/IPs.
- Bounded concurrent connection semaphore returns HTTP 503 when saturated.
- Note: Full network enforcement requires external Docker Compose deployment so
  workers have no direct outbound route bypassing this proxy.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import ipaddress
import os
import re
import select
import socket
import socketserver
import threading
from typing import Callable, Optional
from urllib.parse import urljoin, urlsplit

from .security import default_dns_lookup, is_blocked_ip, parse_allowed_hosts

LookupFn = Callable[[str], list[str]]

DEFAULT_PORT = 3128
DEFAULT_MAX_CONNECTIONS = 64
_HEADER_LIMIT_BYTES = 32 * 1024
_RELAY_TIMEOUT_S = 120.0
_CONNECT_TIMEOUT_S = 15.0
_BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata"}
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal")
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


class ProxyPolicyError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def parse_allowed_ports(raw: Optional[str] = None) -> set[int]:
    value = raw if raw is not None else os.environ.get("AEGISLAB_ALLOWED_EGRESS_PORTS", "443")
    ports: set[int] = set()
    for part in value.split(","):
        item = part.strip()
        if not item:
            continue
        try:
            port = int(item)
        except ValueError:
            continue
        if 1 <= port <= 65535:
            ports.add(port)
    return ports


def parse_max_connections(raw: Optional[str] = None) -> int:
    value = raw if raw is not None else os.environ.get("AEGISLAB_PROXY_MAX_CONNECTIONS", str(DEFAULT_MAX_CONNECTIONS))
    try:
        parsed = int(str(value).strip())
    except ValueError:
        return DEFAULT_MAX_CONNECTIONS
    return max(1, min(parsed, 512))


def parse_proxy_target(method: str, target: str) -> tuple[str, int, str]:
    """Return (hostname, port, upstream_path) from CONNECT authority or absolute HTTP URI."""
    cleaned = target.strip()
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ProxyPolicyError(400, "Target contains control characters.")

    if method.upper() == "CONNECT":
        if cleaned.startswith("["):
            end = cleaned.find("]")
            if end == -1 or end + 2 > len(cleaned) or cleaned[end + 1] != ":":
                raise ProxyPolicyError(400, "Malformed IPv6 CONNECT authority.")
            host = cleaned[1:end].lower().rstrip(".")
            port_str = cleaned[end + 2 :]
        else:
            if ":" not in cleaned:
                raise ProxyPolicyError(400, "CONNECT authority must include port.")
            host, port_str = cleaned.rsplit(":", 1)
            host = host.strip().lower().rstrip(".")
        try:
            port = int(port_str)
        except ValueError as exc:
            raise ProxyPolicyError(400, "Invalid CONNECT port.") from exc
        if not (1 <= port <= 65535) or not host:
            raise ProxyPolicyError(400, "Invalid CONNECT host or port.")
        return host, port, ""

    parsed = urlsplit(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ProxyPolicyError(403, f"Disallowed proxy URI scheme '{parsed.scheme}'.")
    if parsed.username or parsed.password:
        raise ProxyPolicyError(400, "Embedded URI credentials are prohibited.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ProxyPolicyError(400, "Missing destination hostname.")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return host, port, path


def authorize_and_resolve_destination(
    hostname: str,
    port: int,
    *,
    allowed_hosts: Optional[set[str]] = None,
    allowed_ports: Optional[set[int]] = None,
    lookup_fn: Optional[LookupFn] = None,
) -> tuple[str, list[str]]:
    """Authorize host/port and resolve DNS ONCE, returning a pinned safe IP.

    Raises ProxyPolicyError if the host is not allowlisted, port is disallowed,
    or ANY resolved IP belongs to a private/loopback/link-local/metadata/discard/docs range.
    """
    host = hostname.strip().lower().rstrip(".").strip("[]")
    if not host:
        raise ProxyPolicyError(400, "Missing destination host.")
    if re.fullmatch(r"0x[0-9a-f]+", host) or re.fullmatch(r"\d+", host):
        raise ProxyPolicyError(403, "Obfuscated numeric IP hostname rejected.")

    hosts = allowed_hosts if allowed_hosts is not None else parse_allowed_hosts()
    if not hosts:
        raise ProxyPolicyError(403, "AEGISLAB_ALLOWED_TARGET_HOSTS is empty; denying egress by default.")
    if host not in hosts:
        raise ProxyPolicyError(403, f"Host '{host}' is not in the egress allowlist.")

    ports = allowed_ports if allowed_ports is not None else parse_allowed_ports()
    if port not in ports:
        raise ProxyPolicyError(403, f"Port {port} is not in the egress allowlist.")

    if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_SUFFIXES):
        raise ProxyPolicyError(403, f"Internal/local hostname '{host}' is blocked.")

    try:
        ipaddress.ip_address(host)
        resolved = [host]
    except ValueError:
        resolver = lookup_fn or default_dns_lookup
        try:
            resolved = resolver(host)
        except Exception as exc:
            raise ProxyPolicyError(502, f"DNS resolution failed for '{host}'.") from exc

    if not resolved:
        raise ProxyPolicyError(502, f"DNS returned no addresses for '{host}'.")

    for ip_str in resolved:
        if is_blocked_ip(ip_str):
            raise ProxyPolicyError(403, f"Resolved IP '{ip_str}' for '{host}' is blocked.")

    return resolved[0], resolved


def _verify_proxy_auth(headers: dict[str, str], expected_token: Optional[str] = None) -> bool:
    """Fail-closed proxy auth verification supporting HTTP Basic and Bearer tokens."""
    expected = (
        expected_token
        if expected_token is not None
        else os.environ.get("AEGISLAB_EGRESS_PROXY_TOKEN", "")
    ).strip()
    if not expected:
        return False

    supplied = headers.get("proxy-authorization", "").strip()
    if not supplied:
        return False

    lower = supplied.lower()
    if lower.startswith("bearer "):
        token = supplied[7:].strip()
        return bool(token) and hmac.compare_digest(token, expected)

    if lower.startswith("basic "):
        encoded = supplied[6:].strip()
        if not encoded:
            return False
        try:
            decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return False
        if ":" not in decoded:
            return False
        username, password = decoded.split(":", 1)
        if not username:
            return False
        return hmac.compare_digest(password, expected)

    return False


def _connection_header_tokens(raw_headers: list[tuple[str, str]]) -> set[str]:
    tokens: set[str] = set()
    for name, value in raw_headers:
        if name.lower() == "connection":
            for part in value.split(","):
                tok = part.strip().lower()
                if tok:
                    tokens.add(tok)
    return tokens


def strip_hop_by_hop_headers(raw_headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Strip RFC 9110 hop-by-hop headers and any header listed in Connection."""
    dynamic_hop = _connection_header_tokens(raw_headers)
    blocked = _HOP_BY_HOP_HEADERS | dynamic_hop
    return [(name, value) for name, value in raw_headers if name.lower() not in blocked]


def validate_plain_http_framing(raw_headers: list[tuple[str, str]]) -> Optional[int]:
    """Validate Content-Length / Transfer-Encoding headers to prevent request smuggling.

    Returns parsed Content-Length (or None if absent). Raises ProxyPolicyError on
    conflicting or unsupported framing.
    """
    content_lengths = [v.strip() for k, v in raw_headers if k.lower() == "content-length"]
    transfer_encodings = [v.strip() for k, v in raw_headers if k.lower() == "transfer-encoding"]

    if transfer_encodings and content_lengths:
        raise ProxyPolicyError(400, "Conflicting Transfer-Encoding and Content-Length headers rejected.")
    if transfer_encodings:
        raise ProxyPolicyError(501, "Transfer-Encoding is not supported in plain HTTP proxy mode; use HTTPS CONNECT.")

    if not content_lengths:
        return None
    if len(content_lengths) > 1 and len(set(content_lengths)) > 1:
        raise ProxyPolicyError(400, "Multiple conflicting Content-Length headers rejected.")
    raw_len = content_lengths[0]
    if not raw_len.isdigit():
        raise ProxyPolicyError(400, "Invalid Content-Length header value.")
    return int(raw_len)


def validate_plain_http_redirect(
    response_head: bytes,
    origin_host: str,
    origin_port: int,
    *,
    allowed_hosts: Optional[set[str]] = None,
    allowed_ports: Optional[set[int]] = None,
    lookup_fn: Optional[LookupFn] = None,
) -> None:
    """Block forwarding plain HTTP 3xx responses whose Location escapes allowlist/SSRF rules."""
    lines = response_head.decode("latin-1", errors="replace").split("\r\n")
    if not lines:
        return
    parts = lines[0].split(" ", 2)
    if len(parts) < 2:
        return
    try:
        status_code = int(parts[1])
    except ValueError:
        return
    if status_code not in _REDIRECT_STATUSES:
        return

    location = ""
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        if name.strip().lower() == "location":
            location = value.strip()
            break
    if not location:
        return

    base = f"http://{origin_host}" if origin_port == 80 else f"http://{origin_host}:{origin_port}"
    resolved_url = urljoin(base + "/", location)
    parsed = urlsplit(resolved_url)
    if parsed.scheme not in ("http", "https"):
        raise ProxyPolicyError(403, f"Redirect to disallowed scheme '{parsed.scheme}' blocked.")
    if parsed.username or parsed.password:
        raise ProxyPolicyError(403, "Redirect containing embedded credentials blocked.")
    redir_host = (parsed.hostname or "").strip().lower().rstrip(".")
    redir_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    authorize_and_resolve_destination(
        redir_host,
        redir_port,
        allowed_hosts=allowed_hosts,
        allowed_ports=allowed_ports,
        lookup_fn=lookup_fn,
    )


def _send_error(
    sock: socket.socket,
    status: int,
    reason: str,
    message: str,
    extra_headers: Optional[list[str]] = None,
) -> None:
    body = f"{message}\n".encode("utf-8")
    headers = [
        f"HTTP/1.1 {status} {reason}",
        "Content-Type: text/plain; charset=utf-8",
        f"Content-Length: {len(body)}",
    ]
    if extra_headers:
        headers.extend(extra_headers)
    headers.append("Connection: close")
    resp = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body
    try:
        sock.sendall(resp)
    except OSError:
        pass


def _relay_bidirectional(client: socket.socket, upstream: socket.socket) -> None:
    sockets = [client, upstream]
    try:
        while True:
            readable, _, exceptional = select.select(sockets, [], sockets, _RELAY_TIMEOUT_S)
            if exceptional or not readable:
                break
            for src in readable:
                dst = upstream if src is client else client
                data = src.recv(65536)
                if not data:
                    return
                dst.sendall(data)
    except OSError:
        return


def _read_http_head(sock: socket.socket) -> tuple[bytes, bytes]:
    raw = bytearray()
    while b"\r\n\r\n" not in raw:
        if len(raw) >= _HEADER_LIMIT_BYTES:
            raise ProxyPolicyError(431, "Header limit exceeded.")
        chunk = sock.recv(4096)
        if not chunk:
            return b"", b""
        raw.extend(chunk)
    head_end = raw.index(b"\r\n\r\n")
    return bytes(raw[:head_end]), bytes(raw[head_end + 4 :])


def _filter_plain_http_response_head(head_bytes: bytes) -> bytes:
    lines = head_bytes.decode("latin-1", errors="replace").split("\r\n")
    if not lines:
        return head_bytes
    status_line = lines[0]
    raw_headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        raw_headers.append((name.strip(), value.strip()))
    filtered = strip_hop_by_hop_headers(raw_headers)
    rebuilt = [status_line] + [f"{k}: {v}" for k, v in filtered] + ["Connection: close"]
    return ("\r\n".join(rebuilt) + "\r\n\r\n").encode("latin-1")


class _EgressProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        client: socket.socket = self.request
        client.settimeout(_CONNECT_TIMEOUT_S)
        try:
            head_bytes, leftover = _read_http_head(client)
        except ProxyPolicyError as exc:
            _send_error(client, exc.status, "Request Header Fields Too Large", exc.message)
            return
        if not head_bytes:
            return

        lines = head_bytes.decode("latin-1", errors="replace").split("\r\n")
        if not lines or len(lines[0].split(" ")) < 3:
            _send_error(client, 400, "Bad Request", "Malformed proxy request line.")
            return

        method, target, version = lines[0].split(" ", 2)
        if method.upper() == "GET" and target == "/health":
            body = b'{"status":"ok","service":"aegislab-egress-proxy"}\n'
            client.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + body
            )
            return

        headers: dict[str, str] = {}
        raw_headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if ":" not in line:
                continue
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
            raw_headers.append((name.strip(), value.strip()))

        if not _verify_proxy_auth(headers):
            _send_error(
                client,
                407,
                "Proxy Authentication Required",
                "Valid proxy credentials required.",
                extra_headers=['Proxy-Authenticate: Basic realm="AegisLab Egress Proxy"'],
            )
            return

        try:
            host, port, upstream_path = parse_proxy_target(method, target)
            if method.upper() != "CONNECT":
                validate_plain_http_framing(raw_headers)
            pinned_ip, _ = authorize_and_resolve_destination(host, port)
        except ProxyPolicyError as exc:
            reason = {
                400: "Bad Request",
                403: "Forbidden",
                501: "Not Implemented",
                502: "Bad Gateway",
            }.get(exc.status, "Forbidden")
            _send_error(client, exc.status, reason, exc.message)
            return

        try:
            # Connect directly to the validated pinned IP (no second DNS lookup).
            upstream = socket.create_connection((pinned_ip, port), timeout=_CONNECT_TIMEOUT_S)
        except OSError:
            _send_error(client, 502, "Bad Gateway", "Upstream connection failed.")
            return

        with upstream:
            if method.upper() == "CONNECT":
                # Blind encrypted tunnel: client TLS stack validates SNI & server certificate.
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if leftover:
                    upstream.sendall(leftover)
                _relay_bidirectional(client, upstream)
                return

            sanitized_headers = strip_hop_by_hop_headers(raw_headers)
            rebuilt = [f"{method} {upstream_path} {version}"]
            for name, value in sanitized_headers:
                rebuilt.append(f"{name}: {value}")
            rebuilt.append("Connection: close")
            head_out = ("\r\n".join(rebuilt) + "\r\n\r\n").encode("latin-1")
            upstream.sendall(head_out)
            if leftover:
                upstream.sendall(leftover)

            try:
                upstream.settimeout(_CONNECT_TIMEOUT_S)
                resp_head, resp_leftover = _read_http_head(upstream)
                if not resp_head:
                    return
                validate_plain_http_redirect(resp_head, host, port)
            except ProxyPolicyError as exc:
                _send_error(client, exc.status, "Forbidden", exc.message)
                return
            except OSError:
                _send_error(client, 502, "Bad Gateway", "Upstream response failed.")
                return

            client.sendall(_filter_plain_http_response_head(resp_head))
            if resp_leftover:
                client.sendall(resp_leftover)
            _relay_bidirectional(client, upstream)


class ThreadedEgressProxyServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, server_address: tuple[str, int], handler_cls, max_connections: int = DEFAULT_MAX_CONNECTIONS):
        self._conn_semaphore = threading.BoundedSemaphore(value=max(1, max_connections))
        super().__init__(server_address, handler_cls)

    def process_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        if not self._conn_semaphore.acquire(blocking=False):
            _send_error(request, 503, "Service Unavailable", "Proxy connection limit reached.")
            self.shutdown_request(request)
            return
        thread = threading.Thread(
            target=self._process_request_with_release,
            args=(request, client_address),
            daemon=self.daemon_threads,
        )
        thread.start()

    def _process_request_with_release(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()


def main() -> None:
    if not os.environ.get("AEGISLAB_EGRESS_PROXY_TOKEN", "").strip():
        raise SystemExit("AEGISLAB_EGRESS_PROXY_TOKEN must be set before starting egress_proxy (fail-closed).")
    port = int(os.environ.get("PORT", str(DEFAULT_PORT)))
    bind_host = os.environ.get("BIND_HOST", "0.0.0.0")
    max_conns = parse_max_connections()
    with ThreadedEgressProxyServer((bind_host, port), _EgressProxyHandler, max_connections=max_conns) as server:
        print(f"AegisLab allowlisting egress proxy listening on {bind_host}:{port} (max_conns={max_conns})")
        server.serve_forever()


if __name__ == "__main__":
    main()
