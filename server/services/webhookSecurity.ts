import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import type { WebhookSecurityConfig } from '../config';

export const WEBHOOK_SIGNATURE_HEADER = 'x-aegis-signature';
export const WEBHOOK_TIMESTAMP_HEADER = 'x-aegis-timestamp';
export const WEBHOOK_IDEMPOTENCY_HEADER = 'x-idempotency-key';

export const SignedWebhookPayloadSchema = z
  .object({
    policyId: z.string().trim().min(1).max(120),
    eventType: z.enum([
      'pull_request',
      'main_merge',
      'scheduled_nightly',
      'manual_cli',
    ]),
    commitSha: z
      .string()
      .trim()
      .regex(/^[a-fA-F0-9]{7,40}$/, 'commitSha must be a 7-40 character hex string.')
      .optional(),
    branch: z.string().trim().min(1).max(120).optional(),
    deliveryId: z.string().trim().min(1).max(160).optional(),
    summary: z.string().trim().max(500).default(''),
  })
  .strict();

export type SignedWebhookPayload = z.infer<typeof SignedWebhookPayloadSchema>;

const IDEMPOTENCY_KEY_REGEX = /^[A-Za-z0-9._:/-]{4,160}$/;

export function sha256RawBytes(rawBody: Buffer | string): string {
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, 'utf8');
  return createHash('sha256').update(bodyBuf).digest('hex');
}

/**
 * Computes an unambiguous canonical HMAC-SHA256 signature binding version, timestamp,
 * idempotency key, and raw-body SHA-256 digest:
 *   v1\n<timestampSeconds>\n<idempotencyKey>\n<payloadSha256Hex>
 */
export function computeWebhookSignature(
  secret: string,
  timestampSeconds: string | number,
  idempotencyKey: string,
  rawBody: Buffer | string,
): string {
  const payloadSha256 = sha256RawBytes(rawBody);
  const canonical = `v1\n${timestampSeconds}\n${idempotencyKey}\n${payloadSha256}`;
  const mac = createHmac('sha256', secret);
  mac.update(canonical, 'utf8');
  return `sha256=${mac.digest('hex')}`;
}

export interface WebhookVerificationSuccess {
  ok: true;
  idempotencyKey: string;
  timestampSeconds: number;
  payloadSha256: string;
}

export interface WebhookVerificationFailure {
  ok: false;
  status: number;
  code:
    | 'EXTERNAL_WEBHOOK_BLOCKED'
    | 'RAW_BODY_REQUIRED'
    | 'PAYLOAD_TOO_LARGE'
    | 'WEBHOOK_SIGNATURE_MISSING'
    | 'WEBHOOK_SIGNATURE_MALFORMED'
    | 'WEBHOOK_TIMESTAMP_INVALID'
    | 'WEBHOOK_TIMESTAMP_EXPIRED'
    | 'WEBHOOK_IDEMPOTENCY_MISSING'
    | 'WEBHOOK_SIGNATURE_INVALID';
  error: string;
}

export type WebhookVerificationResult =
  | WebhookVerificationSuccess
  | WebhookVerificationFailure;

export function verifyWebhookRequest(input: {
  rawBody: unknown;
  signatureHeader: string | undefined;
  timestampHeader: string | undefined;
  idempotencyKeyHeader: string | undefined;
  webhookConfig: WebhookSecurityConfig;
  nowSeconds?: number;
}): WebhookVerificationResult {
  if (!input.webhookConfig.configured || !input.webhookConfig.hmacSecret) {
    return {
      ok: false,
      status: 403,
      code: 'EXTERNAL_WEBHOOK_BLOCKED',
      error:
        'External CI/CD webhook intake is blocked until HMAC signature verification is configured. Use POST /api/cicd/events/local for safe local evaluation.',
    };
  }

  if (!Buffer.isBuffer(input.rawBody)) {
    return {
      ok: false,
      status: 400,
      code: 'RAW_BODY_REQUIRED',
      error: 'Webhook verification requires an exact raw byte buffer payload.',
    };
  }

  if (input.rawBody.byteLength > input.webhookConfig.maxPayloadBytes) {
    return {
      ok: false,
      status: 413,
      code: 'PAYLOAD_TOO_LARGE',
      error: `Webhook payload exceeds maximum allowed size (${input.webhookConfig.maxPayloadBytes} bytes).`,
    };
  }

  const sig = (input.signatureHeader ?? '').trim();
  if (!sig) {
    return {
      ok: false,
      status: 401,
      code: 'WEBHOOK_SIGNATURE_MISSING',
      error: `Missing required ${WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const sigMatch = sig.match(/^sha256=([a-fA-F0-9]{64})$/);
  if (!sigMatch) {
    return {
      ok: false,
      status: 401,
      code: 'WEBHOOK_SIGNATURE_MALFORMED',
      error: 'Webhook signature must use the format "sha256=<64-hex-characters>".',
    };
  }

  const tsRaw = typeof input.timestampHeader === 'string' ? input.timestampHeader : '';
  if (!/^[1-9]\d{8,11}$/.test(tsRaw)) {
    return {
      ok: false,
      status: 401,
      code: 'WEBHOOK_TIMESTAMP_INVALID',
      error: `Missing or invalid ${WEBHOOK_TIMESTAMP_HEADER} Unix timestamp header.`,
    };
  }

  const timestampSeconds = Number(tsRaw);
  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (Math.abs(nowSeconds - timestampSeconds) > input.webhookConfig.maxSkewSeconds) {
    return {
      ok: false,
      status: 401,
      code: 'WEBHOOK_TIMESTAMP_EXPIRED',
      error: `Webhook timestamp is outside the permitted ±${input.webhookConfig.maxSkewSeconds}s replay window.`,
    };
  }

  // Verify HMAC over the exact received header value (no silent trimming before verification).
  const idempotencyKey = typeof input.idempotencyKeyHeader === 'string' ? input.idempotencyKeyHeader : '';
  const payloadSha256 = sha256RawBytes(input.rawBody);

  // Verify HMAC over canonical message (binding idempotency key) BEFORE header semantics checks.
  const expected = computeWebhookSignature(
    input.webhookConfig.hmacSecret,
    tsRaw,
    idempotencyKey,
    input.rawBody,
  );
  const expectedBuf = Buffer.from(expected.toLowerCase(), 'utf8');
  const providedBuf = Buffer.from(sig.toLowerCase(), 'utf8');

  if (expectedBuf.length !== providedBuf.length || !timingSafeEqual(expectedBuf, providedBuf)) {
    return {
      ok: false,
      status: 401,
      code: 'WEBHOOK_SIGNATURE_INVALID',
      error: 'Webhook HMAC-SHA256 signature verification failed.',
    };
  }

  if (!IDEMPOTENCY_KEY_REGEX.test(idempotencyKey)) {
    return {
      ok: false,
      status: 400,
      code: 'WEBHOOK_IDEMPOTENCY_MISSING',
      error: `Missing or invalid ${WEBHOOK_IDEMPOTENCY_HEADER} header (4-160 characters: letters, digits, ., _, :, /, -).`,
    };
  }

  return {
    ok: true,
    idempotencyKey,
    timestampSeconds,
    payloadSha256,
  };
}

