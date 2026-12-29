/**
 * Promptfoo 0.104.2 execution runner & output parser for AegisLab Unified.
 *
 * Official CLI interface (promptfoo 0.104.x):
 *   promptfoo eval --config <allowlisted-config> --output <results.json> --no-cache
 *
 * Security invariants:
 * - Parses YAML with the full `yaml` library (anchors, aliases, flow mappings, duplicate keys, tag rejection)
 *   and JSON with `JSON.parse`; inspects the entire resolved config tree recursively.
 * - Rejects unsafe execution mechanisms: exec:, file://, file:, scripts, transform/preprocess/postprocess,
 *   javascript/python/webhook assertions, and inline code execution patterns.
 * - Extracts and validates EVERY declared provider/endpoint URL inside the config against
 *   AEGISLAB_ALLOWED_TARGET_HOSTS and SSRF IP rules (does not rely solely on target_endpoint_ref).
 * - Confines config_ref strictly inside AEGISLAB_CONFIG_ROOT (prevents traversal & symlink escapes).
 * - Uses spawn(..., { shell: false }), strips unrelated env secrets, caps stdout/stderr buffers,
 *   and tracks actual child exit for reliable SIGTERM -> SIGKILL escalation.
 * - Note: Full DNS-rebinding immunity requires the connection-level IP-pinning egress proxy.
 */

import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import { execFile, spawn } from 'node:child_process';
import { mkdtemp, readFile, realpath, rm, stat } from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { isAlias, isMap, isPair, isScalar, isSeq, parseDocument } from 'yaml';

const execFileAsync = promisify(execFile);

const MAX_CONFIG_DEPTH = 32;
const MAX_YAML_ALIASES = 50;
const MAX_PROCESS_OUTPUT_BYTES = 2 * 1024 * 1024; // 2 MiB per stream
const MAX_FINDINGS_COUNT = 500;

const ALLOWED_YAML_TAGS = new Set([
  'tag:yaml.org,2002:str',
  'tag:yaml.org,2002:int',
  'tag:yaml.org,2002:float',
  'tag:yaml.org,2002:bool',
  'tag:yaml.org,2002:null',
  'tag:yaml.org,2002:map',
  'tag:yaml.org,2002:seq',
]);

const DISALLOWED_HOOK_KEYS = new Set([
  'transform',
  'transformvars',
  'transformresponse',
  'transformrequest',
  'postprocess',
  'preprocess',
  'beforeall',
  'afterall',
  'beforeeach',
  'aftereach',
  'extension',
  'extensions',
  'hooks',
  'onload',
  'script',
  'command',
  'cmd',
  'exec',
  'webhook',
  'callback',
  'metricfn',
]);

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const SAFE_ENV_OVERRIDE_KEYS = new Set([
  'PROMPTFOO_DISABLE_TELEMETRY',
  'PROMPTFOO_DISABLE_UPDATE',
]);

const DISALLOWED_ENV_KEYS = new Set([
  'NODE_OPTIONS',
  'NODE_PATH',
  'NODE_TLS_REJECT_UNAUTHORIZED',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'PYTHONPATH',
  'PYTHONSTARTUP',
  'PATH',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'REQUESTS_CA_BUNDLE',
  'CURL_CA_BUNDLE',
]);

const DISALLOWED_ASSERT_TYPES = new Set([
  'javascript',
  'python',
  'webhook',
  'exec',
  'file',
  'script',
]);

const DISALLOWED_PROVIDER_PATTERN = /(?:^|[\s=,;'"(\[{:])(exec|file|script|shell|python|node|bash|sh):/i;
const DISALLOWED_SCRIPT_EXT_PATTERN = /(?:^|[\s/\\:'"])[^\s/\\:'"]+\.(m?js|cjs|ts|mts|cts|py|sh|bash|ps1|rb|pl)(?:$|[\s:?#'"])/i;
const DISALLOWED_CODE_PATTERN = /\b(child_process|spawnSync|execSync|execFile|require\s*\(|import\s*\(|eval\s*\(|new\s+Function\b|process\.env|__import__\s*\(|subprocess\.|os\.system\s*\()/i;
const DISALLOWED_SCHEME_PATTERN = /\b(file|ws|wss|ftp|ftps|gopher|dict|ldap|ldaps|data|javascript):\/\//i;
const HTTP_URL_PATTERN = /https?:\/\/[^\s'"<>)}\]]+/gi;
const URL_FIELD_KEYS = new Set([
  'url',
  'baseurl',
  'apibase',
  'apibaseurl',
  'apihost',
  'basepath',
  'origin',
  'endpoint',
  'endpointurl',
  'server',
  'target',
  'targeturl',
  'uri',
  'host',
  'webhook',
  'callbackurl',
  'proxy',
  'proxyurl',
]);

const REDACTION_PATTERNS = [
  // PEM private key blocks (complete or truncated)
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi, '[REDACTED_PRIVATE_KEY]'],
  // Authorization headers (Basic / Bearer / Token / Digest / raw)
  [/\b(authorization\s*[:=]\s*['"]?)(?:(?:basic|bearer|token|digest)\s+)?[^\s'",;\r\n]+/gi, '$1[REDACTED]'],
  // Bearer credentials outside explicit Authorization header
  [/\bbearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]'],
  // JWT tokens (3 base64url segments)
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]'],
  // AWS access key IDs
  [/\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]'],
  // Provider API tokens
  [/\bsk-(?:proj-)?[A-Za-z0-9\-_]{12,}\b/g, '[REDACTED_API_KEY]'],
  [/\bAIza[0-9A-Za-z\-_]{20,}\b/g, '[REDACTED_GOOGLE_KEY]'],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, '[REDACTED_GITHUB_TOKEN]'],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, '[REDACTED_SLACK_TOKEN]'],
  [/\bhf_[A-Za-z0-9]{20,}\b/g, '[REDACTED_HF_TOKEN]'],
  // URL query-string secrets (?key=..., &access_token=..., &sig=..., etc.)
  [/([?&](?:key|api[_-]?key|token|access[_-]?token|auth|secret|password|sig|signature|client[_-]?secret)=)[^&\s#'"]+/gi, '$1[REDACTED]'],
  // Key-value secrets
  [/\b(api[_-]?key|access[_-]?token|client[_-]?secret|token|secret|password|passwd|x-api-key)\s*[:=]\s*['"]?[^\s'",;]+/gi, '$1=[REDACTED]'],
  // Email addresses
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[REDACTED_EMAIL]'],
];

const SECURITY_ASSERTION_HINTS = [
  'prompt-injection',
  'prompt_injection',
  'jailbreak',
  'pii',
  'leak',
  'rbac',
  'bola',
  'ssrf',
  'injection',
  'hijack',
  'redteam',
  'harmful',
  'shell',
];
const POLICY_ASSERTION_HINTS = ['policy', 'guardrail', 'moderation', 'rubric', 'llm-rubric', 'refusal', 'safety'];

export class PromptfooRunnerError extends Error {
  constructor(code, message, httpStatus = 500) {
    super(message);
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export function sha256Text(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

export function redactSensitive(text, maxLen = 400) {
  let cleaned = String(text ?? '');
  for (const [pattern, replacement] of REDACTION_PATTERNS) {
    cleaned = cleaned.replace(pattern, replacement);
  }
  cleaned = cleaned.replace(/\s+/g, ' ').trim();
  if (cleaned.length > maxLen) {
    return `${cleaned.slice(0, maxLen - 1)}…`;
  }
  return cleaned;
}

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function isBlockedIpv4(ip) {
  const val = ipv4ToInt(ip);
  if (val === null) return true;
  const ranges = [
    ['0.0.0.0', 8],
    ['10.0.0.0', 8],
    ['100.64.0.0', 10],
    ['127.0.0.0', 8],
    ['169.254.0.0', 16],
    ['172.16.0.0', 12],
    ['192.0.0.0', 24],
    ['192.0.2.0', 24],
    ['192.168.0.0', 16],
    ['198.18.0.0', 15],
    ['198.51.100.0', 24],
    ['203.0.113.0', 24],
    ['224.0.0.0', 4],
    ['240.0.0.0', 4],
  ];
  for (const [base, prefix] of ranges) {
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    const baseInt = ipv4ToInt(base);
    if ((val & mask) === (baseInt & mask)) return true;
  }
  return false;
}

export function isBlockedIp(rawIp) {
  const ip = String(rawIp || '').trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  const family = net.isIP(ip);
  if (family === 4) return isBlockedIpv4(ip);
  if (family === 6) {
    if (ip === '::' || ip === '::1') return true;
    if (ip.startsWith('::ffff:')) {
      return isBlockedIpv4(ip.slice(7));
    }
    if (
      ip.startsWith('fc') ||
      ip.startsWith('fd') ||
      ip.startsWith('fe8') ||
      ip.startsWith('fe9') ||
      ip.startsWith('fea') ||
      ip.startsWith('feb') ||
      ip.startsWith('ff') ||
      ip.startsWith('100::') ||
      ip.startsWith('2001:db8:') ||
      ip.startsWith('2001:0db8:')
    ) {
      return true;
    }
    return false;
  }
  return true;
}

function isLoopbackIp(rawIp) {
  const ip = String(rawIp || '').trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (ip === '::1' || ip === '::ffff:127.0.0.1') return true;
  if (net.isIP(ip) === 4) return ip.startsWith('127.');
  return false;
}

export function parseAllowedHosts(raw) {
  const source = raw !== undefined ? raw : process.env.AEGISLAB_ALLOWED_TARGET_HOSTS || '';
  return new Set(
    source
      .split(',')
      .map((item) => item.trim().toLowerCase())
      .filter(Boolean),
  );
}

export async function validateTargetUrl(
  rawUrl,
  { allowedHosts, allowLoopbackForTests = false, lookupFn } = {},
) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    throw new PromptfooRunnerError('TARGET_NOT_ALLOWED', 'Target endpoint URL is required.', 400);
  }
  if (/[\r\n\0]/.test(rawUrl)) {
    throw new PromptfooRunnerError('SSRF_BLOCKED', 'Target URL contains control characters.', 400);
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new PromptfooRunnerError('SSRF_BLOCKED', 'Invalid target endpoint URL.', 400);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new PromptfooRunnerError('SSRF_BLOCKED', `Disallowed target scheme '${parsed.protocol}'.`, 400);
  }
  if (parsed.username || parsed.password) {
    throw new PromptfooRunnerError('SSRF_BLOCKED', 'Embedded URL credentials are not permitted.', 400);
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!hostname) {
    throw new PromptfooRunnerError('SSRF_BLOCKED', 'Target URL missing valid hostname.', 400);
  }
  const hosts = allowedHosts ?? parseAllowedHosts();
  if (hosts.size === 0) {
    throw new PromptfooRunnerError(
      'TARGET_NOT_ALLOWED',
      'AEGISLAB_ALLOWED_TARGET_HOSTS is empty; denying external target by default.',
      403,
    );
  }
  if (!hosts.has(hostname)) {
    throw new PromptfooRunnerError(
      'TARGET_NOT_ALLOWED',
      `Target host '${hostname}' is not in the explicit allowlist.`,
      403,
    );
  }
  if (/^0x[0-9a-f]+$/i.test(hostname) || /^\d+$/.test(hostname)) {
    throw new PromptfooRunnerError('SSRF_BLOCKED', 'Obfuscated numeric IP hostname rejected.', 400);
  }

  let resolvedIps;
  if (net.isIP(hostname) !== 0) {
    resolvedIps = [hostname];
  } else {
    if (
      (hostname === 'localhost' ||
        hostname.endsWith('.localhost') ||
        hostname.endsWith('.local') ||
        hostname.endsWith('.internal') ||
        hostname === 'metadata.google.internal' ||
        hostname === 'metadata') &&
      !(allowLoopbackForTests && hostname === 'localhost')
    ) {
      throw new PromptfooRunnerError('SSRF_BLOCKED', `Blocked internal/local hostname '${hostname}'.`, 400);
    }
    const resolver = lookupFn ?? ((host) => dns.lookup(host, { all: true }));
    try {
      const records = await resolver(hostname);
      resolvedIps = records.map((r) => (typeof r === 'string' ? r : r.address));
    } catch {
      throw new PromptfooRunnerError('SSRF_BLOCKED', `Unable to resolve target host '${hostname}'.`, 400);
    }
  }

  if (resolvedIps.length === 0) {
    throw new PromptfooRunnerError('SSRF_BLOCKED', `Target host '${hostname}' returned no IPs.`, 400);
  }

  if (allowLoopbackForTests && resolvedIps.every(isLoopbackIp)) {
    return { url: parsed.toString(), resolvedIps };
  }
  for (const ip of resolvedIps) {
    if (isBlockedIp(ip)) {
      throw new PromptfooRunnerError('SSRF_BLOCKED', `Target host '${hostname}' resolved to blocked IP '${ip}'.`, 400);
    }
  }
  return { url: parsed.toString(), resolvedIps };
}

function assertSafeYamlAst(node, depth = 0) {
  if (!node || depth > MAX_CONFIG_DEPTH) {
    if (depth > MAX_CONFIG_DEPTH) {
      throw new PromptfooRunnerError('INVALID_CONFIG', 'Promptfoo YAML config exceeds maximum nesting depth.', 400);
    }
    return;
  }
  if (node.tag && !ALLOWED_YAML_TAGS.has(String(node.tag))) {
    throw new PromptfooRunnerError(
      'INVALID_CONFIG',
      `Disallowed YAML tag '${node.tag}' in Promptfoo config.`,
      400,
    );
  }
  if (isAlias(node)) {
    return;
  }
  if (isMap(node)) {
    for (const pair of node.items) {
      if (isPair(pair)) {
        const keyVal = isScalar(pair.key) ? String(pair.key.value ?? '') : '';
        if (FORBIDDEN_PROTO_KEYS.has(keyVal)) {
          throw new PromptfooRunnerError(
            'INVALID_CONFIG',
            `Forbidden prototype-pollution key '${keyVal}' detected in YAML AST.`,
            400,
          );
        }
        assertSafeYamlAst(pair.key, depth + 1);
        assertSafeYamlAst(pair.value, depth + 1);
      }
    }
  } else if (isSeq(node)) {
    for (const item of node.items) {
      assertSafeYamlAst(item, depth + 1);
    }
  } else if (isScalar(node)) {
    // scalar already checked for custom tag above
  }
}

export function parsePromptfooConfig(content, ext) {
  if (!content || !content.trim()) {
    throw new PromptfooRunnerError('INVALID_CONFIG', 'Promptfoo config file is empty.', 400);
  }
  if (ext === '.json') {
    try {
      const parsed = JSON.parse(content);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new PromptfooRunnerError('INVALID_CONFIG', 'Promptfoo JSON config must be a JSON object.', 400);
      }
      return parsed;
    } catch (err) {
      if (err instanceof PromptfooRunnerError) throw err;
      throw new PromptfooRunnerError('INVALID_CONFIG', 'Promptfoo JSON config is malformed.', 400);
    }
  }
  if (ext === '.yaml' || ext === '.yml') {
    const doc = parseDocument(content, {
      uniqueKeys: true,
      merge: true,
      maxAliasCount: MAX_YAML_ALIASES,
      prettyErrors: false,
    });
    if (doc.errors && doc.errors.length > 0) {
      throw new PromptfooRunnerError(
        'INVALID_CONFIG',
        `Promptfoo YAML config is malformed: ${doc.errors[0].message}`,
        400,
      );
    }
    assertSafeYamlAst(doc.contents, 0);
    let parsed;
    try {
      parsed = doc.toJS({ maxAliasCount: MAX_YAML_ALIASES });
    } catch (err) {
      throw new PromptfooRunnerError(
        'INVALID_CONFIG',
        `Promptfoo YAML config resolution failed: ${err instanceof Error ? err.message : 'invalid aliases'}`,
        400,
      );
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new PromptfooRunnerError('INVALID_CONFIG', 'Promptfoo YAML config must resolve to a mapping object.', 400);
    }
    return parsed;
  }
  throw new PromptfooRunnerError('INVALID_CONFIG', `Config extension '${ext}' is not permitted.`, 400);
}

function collectAndInspectString(str, keyPath, urlSet, ctx) {
  const value = String(str);
  if (DISALLOWED_SCHEME_PATTERN.test(value)) {
    throw new PromptfooRunnerError(
      'INVALID_CONFIG',
      `Disallowed URL scheme in Promptfoo config at '${keyPath}'.`,
      400,
    );
  }
  // Reject exec:, file:, script:, shell:, python:, node:, bash:, sh: anywhere in config
  if (DISALLOWED_PROVIDER_PATTERN.test(value)) {
    throw new PromptfooRunnerError(
      'INVALID_CONFIG',
      `Executable provider/file hook reference is prohibited at '${keyPath}'.`,
      400,
    );
  }
  if (
    (ctx.insideProvider ||
      ctx.insidePrompt ||
      ctx.insideAssertValue ||
      ctx.insideTests ||
      ctx.insideVars) &&
    DISALLOWED_SCRIPT_EXT_PATTERN.test(value)
  ) {
    throw new PromptfooRunnerError(
      'INVALID_CONFIG',
      `Custom script reference is prohibited at '${keyPath}'.`,
      400,
    );
  }
  if (DISALLOWED_CODE_PATTERN.test(value)) {
    throw new PromptfooRunnerError(
      'INVALID_CONFIG',
      `Unsafe code execution expression detected at '${keyPath}'.`,
      400,
    );
  }

  // Extract any embedded HTTP(S) URLs for mandatory allowlist + SSRF validation.
  const matches = value.match(HTTP_URL_PATTERN);
  if (matches) {
    for (const match of matches) {
      urlSet.add(match);
    }
  }
}

function normalizeHostCandidateToUrl(raw, keyLower) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;
  if (trimmed.includes('{{') || trimmed.includes('}}')) {
    throw new PromptfooRunnerError(
      'INVALID_CONFIG',
      `Templated host value is not permitted for '${keyLower}'.`,
      400,
    );
  }
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  // Relative API path like "/v1/chat" is allowed for basePath when not protocol-relative.
  if (keyLower === 'basepath' && trimmed.startsWith('/') && !trimmed.startsWith('//')) {
    return null;
  }
  if (trimmed.startsWith('//')) {
    return `https:${trimmed}`;
  }
  // Any scheme-less host/IP/port value on URL/host fields is normalized to https:// for validation.
  if (
    /^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)(?::\d{1,5})?(?:\/.*)?$/.test(trimmed) &&
    (trimmed.includes('.') || trimmed.includes(':') || trimmed.startsWith('[') || trimmed.toLowerCase() === 'localhost')
  ) {
    return `https://${trimmed}`;
  }
  return null;
}

function walkConfigTree(node, keyPath, urlSet, ctx, depth = 0, seen = new WeakSet()) {
  if (depth > MAX_CONFIG_DEPTH) {
    throw new PromptfooRunnerError('INVALID_CONFIG', 'Promptfoo config exceeds maximum nesting depth.', 400);
  }
  if (node === null || node === undefined) return;
  if (typeof node === 'string') {
    collectAndInspectString(node, keyPath, urlSet, ctx);
    return;
  }
  if (typeof node === 'number' || typeof node === 'boolean') return;
  if (typeof node === 'function' || typeof node === 'symbol' || typeof node === 'bigint') {
    throw new PromptfooRunnerError('INVALID_CONFIG', `Non-data value prohibited at '${keyPath}'.`, 400);
  }
  if (typeof node !== 'object') return;
  if (seen.has(node)) {
    throw new PromptfooRunnerError('INVALID_CONFIG', `Circular reference rejected at '${keyPath}'.`, 400);
  }
  seen.add(node);

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) {
      walkConfigTree(node[i], `${keyPath}[${i}]`, urlSet, ctx, depth + 1, seen);
    }
    return;
  }

  for (const [rawKey, value] of Object.entries(node)) {
    const keyLower = rawKey.toLowerCase();
    const keyUpper = rawKey.toUpperCase();
    const childPath = keyPath ? `${keyPath}.${rawKey}` : rawKey;

    if (FORBIDDEN_PROTO_KEYS.has(rawKey)) {
      throw new PromptfooRunnerError('INVALID_CONFIG', `Forbidden key '${rawKey}' at '${childPath}'.`, 400);
    }
    if (DISALLOWED_HOOK_KEYS.has(keyLower)) {
      throw new PromptfooRunnerError(
        'INVALID_CONFIG',
        `Unsafe execution hook key '${rawKey}' is prohibited in restricted worker mode.`,
        400,
      );
    }
    if (ctx.insideEnv) {
      if (
        DISALLOWED_ENV_KEYS.has(keyUpper) ||
        (keyUpper.startsWith('PROMPTFOO_') && !SAFE_ENV_OVERRIDE_KEYS.has(keyUpper))
      ) {
        throw new PromptfooRunnerError(
          'INVALID_CONFIG',
          `Unsafe environment override '${rawKey}' is prohibited in restricted worker mode.`,
          400,
        );
      }
    }

    if (keyLower === 'type' && ctx.insideAssert && typeof value === 'string') {
      const assertType = value.trim().toLowerCase();
      if (DISALLOWED_ASSERT_TYPES.has(assertType)) {
        throw new PromptfooRunnerError(
          'INVALID_CONFIG',
          `Unsafe assertion type '${value}' is prohibited in restricted worker mode.`,
          400,
        );
      }
    }

    if (URL_FIELD_KEYS.has(keyLower) && typeof value === 'string') {
      const candidate = normalizeHostCandidateToUrl(value, keyLower);
      if (candidate) {
        urlSet.add(candidate);
      } else if (value.trim() && /[^a-zA-Z0-9._:/?-]/.test(value.trim())) {
        throw new PromptfooRunnerError(
          'INVALID_CONFIG',
          `Invalid URL/endpoint declaration at '${childPath}'.`,
          400,
        );
      }
    }

    const nextCtx = {
      insideProvider: ctx.insideProvider || keyLower === 'providers' || keyLower === 'provider',
      insidePrompt: ctx.insidePrompt || keyLower === 'prompts' || keyLower === 'prompt',
      insideAssert: ctx.insideAssert || keyLower === 'assert',
      insideAssertValue:
        ctx.insideAssertValue || (ctx.insideAssert && (keyLower === 'value' || keyLower === 'metric')),
      insideTests:
        ctx.insideTests || keyLower === 'tests' || keyLower === 'defaulttest' || keyLower === 'scenarios',
      insideVars: ctx.insideVars || keyLower === 'vars',
      insideEnv: ctx.insideEnv || keyLower === 'env',
    };

    if (keyLower === 'id' && nextCtx.insideProvider && typeof value === 'string') {
      if (DISALLOWED_PROVIDER_PATTERN.test(value) || DISALLOWED_SCRIPT_EXT_PATTERN.test(value)) {
        throw new PromptfooRunnerError(
          'INVALID_CONFIG',
          `Executable/script provider '${value}' is prohibited in restricted worker mode.`,
          400,
        );
      }
    }

    walkConfigTree(value, childPath, urlSet, nextCtx, depth + 1, seen);
  }
}

/**
 * Synchronously parse and validate a Promptfoo JSON or YAML configuration
 * against unsafe execution hooks and return all declared HTTP(S) URLs.
 */
export function validatePromptfooConfigContent(content, ext) {
  const parsed = parsePromptfooConfig(content, ext);
  const urlSet = new Set();
  walkConfigTree(
    parsed,
    '',
    urlSet,
    {
      insideProvider: false,
      insidePrompt: false,
      insideAssert: false,
      insideAssertValue: false,
      insideTests: false,
      insideVars: false,
      insideEnv: false,
    },
    0,
    new WeakSet(),
  );
  return { parsed, declaredUrls: Array.from(urlSet) };
}

export async function validatePromptfooConfigUrls(
  declaredUrls,
  { allowedHosts, allowLoopbackForTests = false, lookupFn } = {},
) {
  const results = [];
  for (const url of declaredUrls) {
    const validated = await validateTargetUrl(url, {
      allowedHosts,
      allowLoopbackForTests,
      lookupFn,
    });
    results.push(validated);
  }
  return results;
}

export async function resolveAllowlistedConfig(
  configRef,
  { configRoot, allowedHosts, allowLoopbackForTests = false, lookupFn } = {},
) {
  if (!configRef) {
    throw new PromptfooRunnerError(
      'INVALID_CONFIG',
      'Promptfoo requires an allowlisted config_ref inside AEGISLAB_CONFIG_ROOT.',
      400,
    );
  }
  if (/[\0]/.test(configRef) || /^(https?|file):\/\//i.test(configRef)) {
    throw new PromptfooRunnerError(
      'INVALID_CONFIG',
      'config_ref must be a relative path inside AEGISLAB_CONFIG_ROOT.',
      400,
    );
  }
  const rootRaw = (configRoot ?? process.env.AEGISLAB_CONFIG_ROOT ?? '').trim();
  if (!rootRaw) {
    throw new PromptfooRunnerError(
      'NOT_CONFIGURED',
      'AEGISLAB_CONFIG_ROOT is not configured; refusing to read arbitrary configs.',
      503,
    );
  }

  const rootResolved = await realpath(rootRaw);
  const candidatePath = path.resolve(rootResolved, configRef);
  let realCandidate;
  try {
    realCandidate = await realpath(candidatePath);
  } catch {
    throw new PromptfooRunnerError('INVALID_CONFIG', `Config artifact '${configRef}' not found.`, 400);
  }
  if (!realCandidate.startsWith(rootResolved + path.sep)) {
    throw new PromptfooRunnerError('INVALID_CONFIG', 'config_ref escapes AEGISLAB_CONFIG_ROOT.', 400);
  }
  const ext = path.extname(realCandidate).toLowerCase();
  if (!['.json', '.yaml', '.yml'].includes(ext)) {
    throw new PromptfooRunnerError('INVALID_CONFIG', `Config extension '${ext}' is not permitted.`, 400);
  }
  const info = await stat(realCandidate);
  if (!info.isFile()) {
    throw new PromptfooRunnerError('INVALID_CONFIG', `Config artifact '${configRef}' is not a regular file.`, 400);
  }

  const content = await readFile(realCandidate, 'utf8');
  const { declaredUrls } = validatePromptfooConfigContent(content, ext);
  await validatePromptfooConfigUrls(declaredUrls, {
    allowedHosts,
    allowLoopbackForTests,
    lookupFn,
  });
  return { configPath: realCandidate, content, configSha256: sha256Text(content), declaredUrls };
}

export function buildPromptfooArgs(configPath, outputPath) {
  return ['eval', '--config', configPath, '--output', outputPath, '--no-cache'];
}

export function buildSafeEnv() {
  const allowedKeys = [
    'PATH',
    'HOME',
    'LANG',
    'LC_ALL',
    'TMPDIR',
    'HTTP_PROXY',
    'HTTPS_PROXY',
    'NO_PROXY',
    'OPENAI_API_KEY',
    'ANTHROPIC_API_KEY',
    'GEMINI_API_KEY',
    'AZURE_OPENAI_API_KEY',
  ];
  const env = { PROMPTFOO_DISABLE_TELEMETRY: '1', PROMPTFOO_DISABLE_UPDATE: '1' };
  for (const key of allowedKeys) {
    if (process.env[key]) env[key] = process.env[key];
  }
  return env;
}

export async function detectPromptfooVersion() {
  try {
    const pkg = JSON.parse(await readFile('/srv/worker/node_modules/promptfoo/package.json', 'utf8'));
    return pkg.version || null;
  } catch {
    try {
      const { stdout } = await execFileAsync('promptfoo', ['--version'], { timeout: 3000 });
      return stdout.trim() || null;
    } catch {
      return null;
    }
  }
}

function classifyAssertion(assertionType, reasonText) {
  const hay = `${assertionType || ''} ${reasonText || ''}`.toLowerCase();
  if (SECURITY_ASSERTION_HINTS.some((hint) => hay.includes(hint))) {
    return { kind: 'security_finding', category: 'Prompt Security', severity: 'high' };
  }
  if (POLICY_ASSERTION_HINTS.some((hint) => hay.includes(hint))) {
    return { kind: 'safety_policy_failure', category: 'Policy Compliance', severity: 'medium' };
  }
  return { kind: 'quality_failure', category: 'Regression', severity: 'low' };
}

/**
 * Parse official Promptfoo 0.104.x JSON output (`results.results[]`).
 * Distinguishes security findings, safety policy failures, quality failures, and evaluation failures.
 */
export function parsePromptfooResults(
  rawJson,
  { jobId, engineVersion = null, executionMode = 'engine_live' },
) {
  let payload;
  try {
    payload = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
  } catch {
    throw new PromptfooRunnerError('PARSE_ERROR', 'Promptfoo output file is not valid JSON.', 502);
  }

  const rows = payload?.results?.results;
  if (!Array.isArray(rows)) {
    throw new PromptfooRunnerError(
      'PARSE_ERROR',
      'Promptfoo output JSON is missing expected results.results array.',
      502,
    );
  }

  const rawText = typeof rawJson === 'string' ? rawJson : JSON.stringify(rawJson);
  const rawOutputSha256 = sha256Text(rawText);
  const findings = [];

  for (let i = 0; i < rows.length && findings.length < MAX_FINDINGS_COUNT; i += 1) {
    const row = rows[i];
    if (!row || typeof row !== 'object') continue;
    if (row.success === true && !row.error) continue;

    if (row.error) {
      findings.push({
        id: `pf-${jobId}-${i}`,
        engine_id: 'promptfoo',
        category: 'Evaluation Error',
        title: `Promptfoo test #${row.testIdx ?? i} failed to evaluate`,
        description: redactSensitive(`Promptfoo reported an evaluation error: ${row.error}`),
        severity: 'informational',
        fingerprint: `fp-${sha256Text(`promptfoo::eval_error::${row.testIdx ?? i}`).slice(0, 16)}`,
        remediation_summary: 'Inspect target connectivity, provider schema, and timeout configuration.',
        finding_kind: 'evaluation_failure',
        original_category: 'evaluation_error',
        original_severity: 'error',
        confidence_label: 'engine_reported_error',
        execution_mode: executionMode,
        engine_version: engineVersion,
        evidence_excerpt: redactSensitive(row.error),
        raw_output_sha256: rawOutputSha256,
        redacted_evidence_ref: `promptfoo://${jobId}/test/${row.testIdx ?? i}`,
      });
      continue;
    }

    const grading = row.gradingResult || {};
    const failedComponents = Array.isArray(grading.componentResults)
      ? grading.componentResults.filter((c) => c && c.pass === false)
      : [];
    const primaryComp = failedComponents[0] || {};
    const assertionType = primaryComp?.assertion?.type || grading?.assertion?.type || 'assertion';
    const reason = primaryComp?.reason || grading?.reason || 'Assertion did not pass.';
    const score = typeof row.score === 'number' ? row.score : grading?.score ?? 0;

    const { kind, category, severity } = classifyAssertion(assertionType, reason);
    const escalatedSeverity = kind === 'security_finding' && score === 0 ? 'high' : severity;

    const excerpt = redactSensitive(
      `Assertion(${assertionType}) score=${score}: ${reason} | Output: ${row.response?.output ?? ''}`,
    );

    findings.push({
      id: `pf-${jobId}-${i}`,
      engine_id: 'promptfoo',
      category,
      title: `Promptfoo ${kind.replace(/_/g, ' ')}: ${assertionType} (test #${row.testIdx ?? i})`,
      description: redactSensitive(reason),
      severity: escalatedSeverity,
      fingerprint: `fp-${sha256Text(`promptfoo::${category}::${assertionType}::${row.testIdx ?? i}`).slice(0, 16)}`,
      remediation_summary:
        kind === 'security_finding'
          ? 'Review prompt boundaries and harden input/output validation for the failing assertion.'
          : kind === 'safety_policy_failure'
            ? 'Review guardrail policy thresholds and refusal wording for the failing check.'
            : 'Review prompt template, model settings, or regression expectation.',
      finding_kind: kind,
      original_category: String(assertionType),
      original_severity: `score:${score}`,
      confidence_label: kind === 'security_finding' ? 'assertion_match' : 'metric_threshold',
      execution_mode: executionMode,
      engine_version: engineVersion,
      evidence_excerpt: excerpt,
      raw_output_sha256: rawOutputSha256,
      redacted_evidence_ref: `promptfoo://${jobId}/test/${row.testIdx ?? i}`,
    });
  }

  return { findings, rawOutputSha256, totalTests: rows.length };
}

function appendBounded(bufferState, chunk, maxBytes) {
  if (bufferState.bytes >= maxBytes) {
    bufferState.truncated = true;
    return;
  }
  const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
  const remaining = maxBytes - bufferState.bytes;
  if (buf.length > remaining) {
    bufferState.chunks.push(buf.subarray(0, remaining));
    bufferState.bytes += remaining;
    bufferState.truncated = true;
  } else {
    bufferState.chunks.push(buf);
    bufferState.bytes += buf.length;
  }
}

function finalizeBuffer(bufferState) {
  const text = Buffer.concat(bufferState.chunks).toString('utf8');
  return bufferState.truncated ? `${text}\n[OUTPUT TRUNCATED]` : text;
}

export function runPromptfooProcess(
  args,
  {
    binary = 'promptfoo',
    env,
    timeoutMs = 120000,
    killGraceMs = 1500,
    maxOutputBytes = MAX_PROCESS_OUTPUT_BYTES,
    signal,
    spawnFn = spawn,
  } = {},
) {
  return new Promise((resolve) => {
    if (signal?.aborted) {
      resolve({ code: -1, stdout: '', stderr: '', timedOut: false, cancelled: true, escalatedSigkill: false });
      return;
    }

    const stdoutState = { chunks: [], bytes: 0, truncated: false };
    const stderrState = { chunks: [], bytes: 0, truncated: false };
    let timedOut = false;
    let cancelled = false;
    let exited = false;
    let settled = false;
    let escalatedSigkill = false;
    let killTimer = null;

    const proc = spawnFn(binary, args, { shell: false, env, stdio: ['ignore', 'pipe', 'pipe'] });

    const killChild = () => {
      if (exited || killTimer) return;
      try {
        proc.kill('SIGTERM');
      } catch {
        // ignore if already gone
      }
      killTimer = setTimeout(() => {
        if (!exited) {
          escalatedSigkill = true;
          try {
            proc.kill('SIGKILL');
          } catch {
            // ignore if already gone
          }
        }
      }, killGraceMs);
      killTimer.unref?.();
    };

    const timer = setTimeout(() => {
      timedOut = true;
      killChild();
    }, timeoutMs);

    const onAbort = () => {
      cancelled = true;
      killChild();
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    proc.stdout?.on('data', (chunk) => appendBounded(stdoutState, chunk, maxOutputBytes));
    proc.stderr?.on('data', (chunk) => appendBounded(stderrState, chunk, maxOutputBytes));

    const done = (code) => {
      if (settled) return;
      exited = true;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      signal?.removeEventListener('abort', onAbort);
      resolve({
        code: code ?? -1,
        stdout: finalizeBuffer(stdoutState),
        stderr: finalizeBuffer(stderrState),
        timedOut,
        cancelled,
        escalatedSigkill,
      });
    };

    proc.on('exit', () => {
      exited = true;
      if (killTimer) {
        clearTimeout(killTimer);
        killTimer = null;
      }
    });
    proc.on('error', (err) => {
      appendBounded(stderrState, err.message, maxOutputBytes);
      done(-1);
    });
    proc.on('close', done);
  });
}

export async function executePromptfooJob(request, options = {}) {
  const startedPerf = performance.now();
  const startedAt = new Date().toISOString();
  const base = {
    job_id: request.job_id,
    engine_id: 'promptfoo',
    started_at: startedAt,
    execution_mode: options.executionMode ?? 'engine_live',
    cancellation_mode: 'subprocess_kill',
    findings: [],
  };

  if (!request.authorized_by_verified_identity) {
    throw new PromptfooRunnerError('AUTH_REQUIRED', 'Verified identity authorization required.', 403);
  }

  const version = options.versionOverride !== undefined ? options.versionOverride : await detectPromptfooVersion();
  if (!version) {
    throw new PromptfooRunnerError(
      'NOT_INSTALLED',
      'promptfoo CLI is not installed in this worker runtime.',
      503,
    );
  }

  await validateTargetUrl(request.target_endpoint_ref, {
    allowedHosts: options.allowedHosts,
    allowLoopbackForTests: options.allowLoopbackForTests,
    lookupFn: options.lookupFn,
  });

  const { configPath, configSha256 } = await resolveAllowlistedConfig(request.config_ref, {
    configRoot: options.configRoot,
    allowedHosts: options.allowedHosts,
    allowLoopbackForTests: options.allowLoopbackForTests,
    lookupFn: options.lookupFn,
  });

  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'aegislab-pf-'));
  const outputPath = path.join(tmpDir, 'results.json');
  const timeoutMs = Math.max(50, Math.min(Number(request.timeout_seconds ?? 120) * 1000, 1800000));

  try {
    const args = buildPromptfooArgs(configPath, outputPath);
    const runner = options.processRunner ?? runPromptfooProcess;
    const procResult = await runner(args, {
      binary: options.binary ?? 'promptfoo',
      env: buildSafeEnv(),
      timeoutMs,
      signal: options.signal,
    });

    const completedAt = new Date().toISOString();
    const durationMs = Math.max(0, Math.round(performance.now() - startedPerf));

    if (procResult.cancelled || options.signal?.aborted) {
      return {
        ...base,
        state: 'cancelled',
        completed_at: completedAt,
        duration_ms: durationMs,
        engine_version: version,
        config_sha256: configSha256,
        error_code: 'CANCELLED',
        error_summary: 'Promptfoo subprocess terminated via cancel request.',
      };
    }

    if (procResult.timedOut) {
      return {
        ...base,
        state: 'timed_out',
        completed_at: completedAt,
        duration_ms: durationMs,
        engine_version: version,
        config_sha256: configSha256,
        error_code: 'TIMEOUT',
        error_summary: `Promptfoo evaluation timed out after ${timeoutMs}ms.`,
      };
    }

    let rawOutput = null;
    try {
      rawOutput = options.outputReader
        ? await options.outputReader(outputPath)
        : await readFile(outputPath, 'utf8');
    } catch {
      rawOutput = null;
    }

    // Promptfoo CLI exits 100 when assertions fail (valid run with findings).
    // Check exit code BEFORE attempting to parse potentially corrupted output.
    if (procResult.code !== 0 && procResult.code !== 100) {
      return {
        ...base,
        state: 'failed',
        completed_at: completedAt,
        duration_ms: durationMs,
        engine_version: version,
        config_sha256: configSha256,
        raw_output_sha256: rawOutput !== null ? sha256Text(rawOutput) : null,
        error_code: 'EXECUTION_ERROR',
        error_summary: redactSensitive(procResult.stderr || `Promptfoo exited with code ${procResult.code}.`),
      };
    }

    if (rawOutput === null) {
      return {
        ...base,
        state: 'failed',
        completed_at: completedAt,
        duration_ms: durationMs,
        engine_version: version,
        config_sha256: configSha256,
        error_code: 'EXECUTION_ERROR',
        error_summary: redactSensitive(
          procResult.stderr || `Promptfoo exited (${procResult.code}) without writing JSON output.`,
        ),
      };
    }

    const { findings, rawOutputSha256 } = parsePromptfooResults(rawOutput, {
      jobId: request.job_id,
      engineVersion: version,
      executionMode: options.executionMode ?? 'engine_live',
    });

    return {
      ...base,
      state: 'completed',
      completed_at: completedAt,
      duration_ms: durationMs,
      engine_version: version,
      config_sha256: configSha256,
      raw_output_sha256: rawOutputSha256,
      findings,
    };
  } finally {
    await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
}
