/**
 * Outbound webhook signing, constant-time verification, envelope parsing & idempotent
 * processing helpers matching `crates/ferqora-extension` byte-for-byte.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import {
  ALLOWED_WEBHOOK_EVENT_SET,
  WEBHOOK_API_VERSION,
  type WebhookEventType,
} from './manifest.js';

export const DEFAULT_WEBHOOK_TOLERANCE_SECS = 300;

export const FERQORA_WEBHOOK_HEADERS = {
  SIGNATURE: 'x-ferqora-signature',
  EVENT_ID: 'x-ferqora-event-id',
  EVENT_TYPE: 'x-ferqora-event-type',
  DELIVERY_ATTEMPT: 'x-ferqora-delivery-attempt',
} as const;

export type WebhookSignatureFailureReason =
  | 'MISSING_SIGNATURE_HEADER'
  | 'NO_SIGNING_SECRET_CONFIGURED'
  | 'MALFORMED_SIGNATURE_HEADER'
  | 'TIMESTAMP_OUTSIDE_TOLERANCE'
  | 'SIGNATURE_MISMATCH';

export interface VerifyWebhookSignatureInput {
  readonly signatureHeader: string | undefined | null;
  readonly rawBody: Uint8Array | string;
  readonly secrets: string | readonly string[];
  readonly nowSecs?: number;
  readonly toleranceSecs?: number;
}

export type VerifyWebhookSignatureResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly keyVersion: number | null;
      readonly matchedSecretIndex: number;
    }
  | {
      readonly valid: false;
      readonly reason: WebhookSignatureFailureReason;
    };

export interface WebhookEventEnvelope<TData = Record<string, unknown>> {
  readonly event_id: string;
  readonly event_type: WebhookEventType | string;
  readonly api_version: string;
  readonly created_at: string;
  readonly store_id: string;
  readonly resource_type: string;
  readonly resource_id: string;
  readonly data: TData;
}

export interface VerifiedWebhookDelivery<TData = Record<string, unknown>> {
  readonly eventId: string;
  readonly eventType: WebhookEventType | string;
  readonly deliveryAttempt: number;
  readonly timestamp: number;
  readonly keyVersion: number | null;
  readonly envelope: WebhookEventEnvelope<TData>;
}

export class WebhookVerificationError extends Error {
  public readonly reason: string;
  public readonly httpStatus: number;

  constructor(reason: string, message: string, httpStatus = 401) {
    super(message);
    this.name = 'WebhookVerificationError';
    this.reason = reason;
    this.httpStatus = httpStatus;
  }
}

function toBytes(rawBody: Uint8Array | string): Uint8Array {
  if (rawBody instanceof Uint8Array) return rawBody;
  return new TextEncoder().encode(rawBody);
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Computes `HMAC-SHA256(secret, "<timestampSecs>.<rawBodyBytes>")` hex digest matching
 * `crates/ferqora-extension::compute_webhook_hmac_hex`.
 */
export function computeWebhookSignatureHex(
  secret: string,
  timestampSecs: number,
  rawBody: Uint8Array | string
): string {
  const bodyBytes = toBytes(rawBody);
  return createHmac('sha256', secret)
    .update(`${timestampSecs}.`)
    .update(bodyBytes)
    .digest('hex');
}

/**
 * Generates an `X-Ferqora-Signature` header (`t=<ts>,v1=<hex>[,v1=<prev_hex>],kv=<kv>`)
 * matching `crates/ferqora-extension::sign_webhook_payload_header`.
 */
export function signWebhookHeader(params: {
  readonly primarySecret: string;
  readonly previousSecret?: string | null;
  readonly timestampSecs?: number;
  readonly keyVersion?: number;
  readonly rawBody: Uint8Array | string;
}): string {
  const ts = params.timestampSecs ?? Math.floor(Date.now() / 1000);
  const kv = params.keyVersion ?? 1;
  const sigPrimary = computeWebhookSignatureHex(params.primarySecret, ts, params.rawBody);
  if (params.previousSecret) {
    const sigPrev = computeWebhookSignatureHex(params.previousSecret, ts, params.rawBody);
    return `t=${ts},v1=${sigPrimary},v1=${sigPrev},kv=${kv}`;
  }
  return `t=${ts},v1=${sigPrimary},kv=${kv}`;
}

/**
 * Verifies `X-Ferqora-Signature` against the EXACT raw request body bytes using constant-time
 * comparison, replay tolerance window (`toleranceSecs` default 300s), and optional dual-secret rotation.
 */
export function verifyWebhookSignature(
  input: VerifyWebhookSignatureInput
): VerifyWebhookSignatureResult {
  const { signatureHeader, rawBody, secrets } = input;
  const nowSecs = input.nowSecs ?? Math.floor(Date.now() / 1000);
  const toleranceSecs = input.toleranceSecs ?? DEFAULT_WEBHOOK_TOLERANCE_SECS;

  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }

  const activeSecrets = (Array.isArray(secrets) ? secrets : [secrets]).filter(
    (s): s is string => typeof s === 'string' && s.length > 0
  );
  if (activeSecrets.length === 0) {
    return { valid: false, reason: 'NO_SIGNING_SECRET_CONFIGURED' };
  }

  let timestamp: number | null = null;
  let keyVersion: number | null = null;
  const v1Candidates: string[] = [];

  for (const part of signatureHeader.split(',')) {
    const trimmed = part.trim();
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) continue;
    const rawK = trimmed.slice(0, eqIdx).trim();
    const rawV = trimmed.slice(eqIdx + 1).trim();
    if (!rawV) continue;

    if (rawK === 't') {
      if (/^-?\d+$/.test(rawV)) {
        const parsed = Number.parseInt(rawV, 10);
        if (Number.isSafeInteger(parsed)) timestamp = parsed;
      }
    } else if (rawK === 'v1') {
      if (/^[0-9a-f]{64}$/i.test(rawV)) {
        v1Candidates.push(rawV.toLowerCase());
      }
    } else if (rawK === 'kv') {
      if (/^\d+$/.test(rawV)) {
        const parsed = Number.parseInt(rawV, 10);
        if (Number.isSafeInteger(parsed)) keyVersion = parsed;
      }
    }
  }

  if (timestamp === null || v1Candidates.length === 0) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }

  if (Math.abs(nowSecs - timestamp) > toleranceSecs) {
    return { valid: false, reason: 'TIMESTAMP_OUTSIDE_TOLERANCE' };
  }

  for (let i = 0; i < activeSecrets.length; i++) {
    const secret = activeSecrets[i]!;
    const expected = hexToBytes(computeWebhookSignatureHex(secret, timestamp, rawBody));
    for (const candidateHex of v1Candidates) {
      const candidate = hexToBytes(candidateHex);
      if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
        return {
          valid: true,
          timestamp,
          keyVersion,
          matchedSecretIndex: i,
        };
      }
    }
  }

  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function readHeader(
  headers: Record<string, string | readonly string[] | undefined>,
  name: string
): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      if (Array.isArray(v)) return v[0];
      return typeof v === 'string' ? v : undefined;
    }
  }
  return undefined;
}

/**
 * Verifies the webhook signature over exact raw body bytes FIRST, then parses and validates
 * the `WebhookEventEnvelope` (`api_version: "2026-01"`).
 */
export function parseWebhookRequest<TData = Record<string, unknown>>(params: {
  readonly headers: Record<string, string | readonly string[] | undefined>;
  readonly rawBody: Uint8Array | string;
  readonly secrets: string | readonly string[];
  readonly nowSecs?: number;
  readonly toleranceSecs?: number;
  readonly strictEventAllowlist?: boolean;
}): VerifiedWebhookDelivery<TData> {
  const sigHeader = readHeader(params.headers, FERQORA_WEBHOOK_HEADERS.SIGNATURE);
  const sigResult = verifyWebhookSignature({
    signatureHeader: sigHeader,
    rawBody: params.rawBody,
    secrets: params.secrets,
    nowSecs: params.nowSecs,
    toleranceSecs: params.toleranceSecs,
  });

  if (!sigResult.valid) {
    throw new WebhookVerificationError(
      sigResult.reason,
      `Webhook signature verification failed: ${sigResult.reason}`,
      401
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(toBytes(params.rawBody)));
  } catch {
    throw new WebhookVerificationError('INVALID_JSON', 'Webhook body is not valid JSON', 400);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new WebhookVerificationError(
      'INVALID_ENVELOPE',
      'Webhook body must be a JSON object',
      400
    );
  }

  const obj = parsed as Record<string, unknown>;
  const headerEventId = readHeader(params.headers, FERQORA_WEBHOOK_HEADERS.EVENT_ID)?.trim() ?? '';
  const headerEventType =
    readHeader(params.headers, FERQORA_WEBHOOK_HEADERS.EVENT_TYPE)?.trim() ?? '';
  const attemptRaw =
    readHeader(params.headers, FERQORA_WEBHOOK_HEADERS.DELIVERY_ATTEMPT)?.trim() ?? '1';
  const deliveryAttempt = Number.parseInt(attemptRaw, 10);

  const bodyEventId = typeof obj['event_id'] === 'string' ? obj['event_id'].trim() : '';
  const bodyEventType = typeof obj['event_type'] === 'string' ? obj['event_type'].trim() : '';
  const eventId = headerEventId || bodyEventId;
  const eventType = headerEventType || bodyEventType;

  if (!eventId) {
    throw new WebhookVerificationError(
      'MISSING_EVENT_ID',
      'Webhook delivery is missing X-Ferqora-Event-Id and envelope.event_id',
      400
    );
  }
  if (!eventType) {
    throw new WebhookVerificationError(
      'MISSING_EVENT_TYPE',
      'Webhook delivery is missing X-Ferqora-Event-Type and envelope.event_type',
      400
    );
  }
  if (headerEventId && bodyEventId && headerEventId !== bodyEventId) {
    throw new WebhookVerificationError(
      'EVENT_ID_MISMATCH',
      'X-Ferqora-Event-Id header does not match envelope.event_id',
      400
    );
  }
  if (headerEventType && bodyEventType && headerEventType !== bodyEventType) {
    throw new WebhookVerificationError(
      'EVENT_TYPE_MISMATCH',
      'X-Ferqora-Event-Type header does not match envelope.event_type',
      400
    );
  }
  if (params.strictEventAllowlist && !ALLOWED_WEBHOOK_EVENT_SET.has(eventType)) {
    throw new WebhookVerificationError(
      'UNSUPPORTED_EVENT_TYPE',
      `Event type '${eventType}' is not in FERQORA v1 allowlist`,
      400
    );
  }

  const envelope: WebhookEventEnvelope<TData> = {
    event_id: eventId,
    event_type: eventType,
    api_version: typeof obj['api_version'] === 'string' ? obj['api_version'] : WEBHOOK_API_VERSION,
    created_at: typeof obj['created_at'] === 'string' ? obj['created_at'] : new Date().toISOString(),
    store_id: typeof obj['store_id'] === 'string' ? obj['store_id'] : '',
    resource_type: typeof obj['resource_type'] === 'string' ? obj['resource_type'] : '',
    resource_id: typeof obj['resource_id'] === 'string' ? obj['resource_id'] : '',
    data: (obj['data'] ?? obj) as TData,
  };

  return {
    eventId,
    eventType,
    deliveryAttempt: Number.isFinite(deliveryAttempt) && deliveryAttempt > 0 ? deliveryAttempt : 1,
    timestamp: sigResult.timestamp,
    keyVersion: sigResult.keyVersion,
    envelope,
  };
}

/**
 * Storage contract for idempotent at-least-once webhook processing.
 * Production deployments should back this with PostgreSQL or Redis.
 */
export interface WebhookIdempotencyStore {
  hasProcessed(eventId: string): Promise<boolean> | boolean;
  markProcessed(eventId: string): Promise<void> | void;
}

/**
 * Bounded in-memory idempotency store suitable for local development and tests.
 */
export class InMemoryWebhookIdempotencyStore implements WebhookIdempotencyStore {
  private readonly processed = new Set<string>();
  private readonly maxEntries: number;

  constructor(maxEntries = 10_000) {
    this.maxEntries = Math.max(1, maxEntries);
  }

  hasProcessed(eventId: string): boolean {
    return this.processed.has(eventId);
  }

  markProcessed(eventId: string): void {
    if (this.processed.size >= this.maxEntries) {
      const oldest = this.processed.values().next().value;
      if (oldest !== undefined) this.processed.delete(oldest);
    }
    this.processed.add(eventId);
  }

  size(): number {
    return this.processed.size;
  }
}

export class IdempotentWebhookProcessor<TData = Record<string, unknown>> {
  private readonly store: WebhookIdempotencyStore;
  private readonly handler: (delivery: VerifiedWebhookDelivery<TData>) => Promise<void> | void;

  constructor(
    handler: (delivery: VerifiedWebhookDelivery<TData>) => Promise<void> | void,
    store: WebhookIdempotencyStore = new InMemoryWebhookIdempotencyStore()
  ) {
    this.handler = handler;
    this.store = store;
  }

  async process(
    delivery: VerifiedWebhookDelivery<TData>
  ): Promise<{ readonly deduplicated: boolean; readonly eventId: string }> {
    if (await this.store.hasProcessed(delivery.eventId)) {
      return { deduplicated: true, eventId: delivery.eventId };
    }
    await this.handler(delivery);
    await this.store.markProcessed(delivery.eventId);
    return { deduplicated: false, eventId: delivery.eventId };
  }
}
