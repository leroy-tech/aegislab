# Controlled Egress & Network Security Architecture

## Honest Enforcement Status

- **Implemented & unit-tested in source code (Levels A–C)**:
  - `POST /api/targets` (`server/validation.ts`) rejects non-HTTP(S) schemes, embedded credentials, loopback, RFC1918 private ranges, CGNAT (`100.64.0.0/10`), link-local / cloud metadata (`169.254.169.254`, `metadata.google.internal`), IPv6 loopback/ULA/link-local/IPv4-mapped/discard/documentation addresses, numeric/hex IP obfuscations, and hostnames whose DNS A/AAAA records resolve to any blocked range.
  - `safeOutboundFetch()` revalidates DNS before every request and manually inspects `Location` redirect targets (blocking disallowed schemes/IPs, stripping `Authorization` on cross-origin redirects, capping hops at 3).
  - Promptfoo config parser (`python_gateway/app/promptfoo_runner.mjs`) parses YAML with `yaml` v2 (AST-level `__proto__`/`constructor`/`prototype` check before `toJS()`, tag blocking, alias caps) and JSON with `JSON.parse`, blocks executable/script/code hooks (`transform`, `transformResponse`, `transformRequest`, `hooks`, `onLoad`, etc.), blocks `exec:`/`file:`/`script:`/`shell:`/`python:`/`node:`/`bash:`/`sh:` globally, restricts `env:` overrides to safe telemetry/update flags, blocks bare script filenames inside `tests`/`defaultTest`/`scenarios`/`vars`, and validates every provider/endpoint URL (`url`, `apiHost`, `apiBase`, `baseUrl`, `basePath`, `endpoint`, `endpointUrl`, `origin`, `server`, etc.) including scheme-less host/port normalization against `AEGISLAB_ALLOWED_TARGET_HOSTS` and SSRF rules (including IPv6 `100::/64` and `2001:db8::/32`).
  - Allowlisting egress proxy (`python_gateway/app/egress_proxy.py`) enforces:
    - Mandatory fail-closed authentication (`AEGISLAB_EGRESS_PROXY_TOKEN` required on startup and every request; supports standard HTTP `Basic` proxy auth for `httpx`/`urllib`/`curl`/Node compatibility plus `Bearer` auth).
    - Default-deny host/port allowlisting, single-lookup DNS resolution, blocked-IP rejection (including IPv6 `100::/64` and `2001:db8::/32`), and direct TCP connection to the validated pinned IP (`socket.create_connection((pinned_ip, port))`).
    - Hop-by-hop header stripping, conflicting `Content-Length`/`Transfer-Encoding` rejection (`400`/`501`), plain-HTTP `3xx` `Location` allowlist validation, and bounded concurrent connections (`AEGISLAB_PROXY_MAX_CONNECTIONS`, HTTP `503` when saturated).
    - Blind encrypted `CONNECT` tunneling so client TLS SNI and certificate verification stay intact.
  - External target execution (`POST /api/jobs`) remains hard-blocked (`403`) while `authConfigured` is `false`.
- **Designed as external deployment architecture (NOT runtime-verified in this environment — Levels D–G unverified)**:
  - Docker Compose network isolation with `aegis-gateway-ingress` (gateway only), `aegis-internal` (`internal: true`, gateway + all 5 workers + egress-proxy), and `aegis-egress` (`egress-proxy` only).
  - Live container builds, proxy packet-level bypass tests (`iptables`/namespace verification), and TLS end-to-end tests through `egress-proxy`.

## Intentional Promptfoo Security Restrictions (Unsupported Config Features)

To eliminate arbitrary code execution and SSRF vectors inside user-supplied Promptfoo configs, the following upstream Promptfoo features are intentionally rejected:
- Local/script/exec providers and code paths (`exec:`, `file:`, `script:`, `shell:`, `python:`, `node:`, `bash:`, `sh:`, `.js`/`.mjs`/`.cjs`/`.ts`/`.py`/`.sh` references anywhere including `tests`, `defaultTest`, `scenarios`, and `vars`).
- Config hooks and transforms (`transform`, `transformResponse`, `transformRequest`, `hooks`, `onLoad`, `postprocess`, `preprocess`, `rubricPrompt` function hooks).
- Arbitrary `env:` overrides (only `PROMPTFOO_DISABLE_TELEMETRY` and `PROMPTFOO_DISABLE_UPDATE` are permitted; `NODE_OPTIONS`, `NODE_TLS_REJECT_UNAUTHORIZED`, proxy overrides, linker flags, and unknown `PROMPTFOO_*` vars are rejected).
- YAML custom tags (`!!js`, `!!python`, `!include`, etc.) and prototype-pollution keys (`__proto__`, `constructor`, `prototype`).
- Template expressions (`{{...}}`) in URL fields, embedded credentials, and non-allowlisted or blocked-IP destinations.

## Required Production Egress Deployment

1. **No direct worker internet access**: All 5 workers attach strictly to `aegis-internal` (`internal: true`). Only `gateway` attaches to `aegis-gateway-ingress` (for host `127.0.0.1:8080` ingress), and only `egress-proxy` attaches to `aegis-egress`.
2. **Mandatory proxy credentials**: Operators must inject `AEGISLAB_EGRESS_PROXY_TOKEN`. Workers connect via `HTTP_PROXY`/`HTTPS_PROXY=http://aegislab:${AEGISLAB_EGRESS_PROXY_TOKEN}@egress-proxy:3128`. Unauthenticated proxy calls return `407 Proxy Authentication Required`.
3. **Allowlist & port policy**: Configure `AEGISLAB_ALLOWED_TARGET_HOSTS` with exact authorized target/model API hostnames and `AEGISLAB_ALLOWED_EGRESS_PORTS=443` (add `80` only if strictly required). Empty allowlist denies all egress.
4. **Redirect enforcement**: Plain-HTTP `3xx` responses are validated by `egress_proxy.py`; for HTTPS `CONNECT`, worker HTTP clients must disable automatic redirects and revalidate every `Location` header against the allowlist and IP policy before issuing the next request.
5. **Runtime verification note**: Docker is not installed in the preview container. Therefore `docker-compose.yml`, all Dockerfiles, live proxy routing, and live worker-to-proxy auth are **not** container-verified until built and tested on a Docker host.
6. **Residual limitation**: If a client library ignores `HTTP_PROXY`/`HTTPS_PROXY`, the `aegis-internal` (`internal: true`) Docker network prevents direct egress (connection fails closed rather than bypassing the proxy).
