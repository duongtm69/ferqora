import { createHmac, timingSafeEqual } from 'node:crypto';

export const DEFAULT_TOLERANCE_SECS = 300;

/**
 * Computes `HMAC-SHA256(secret, "<timestamp>.<rawBody>")` hex digest matching
 * `crates/ferqora-extension::compute_webhook_hmac_hex`.
 */
export function computeWebhookSignatureHex(secret, timestampSecs, rawBody) {
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, 'utf8');
  return createHmac('sha256', secret)
    .update(`${timestampSecs}.`)
    .update(bodyBuf)
    .digest('hex');
}

/**
 * Verifies `X-Ferqora-Signature` (`t=<ts>,v1=<hex>[,v1=<prev_hex>],kv=<kv>`)
 * using constant-time comparison, timestamp replay window, and optional dual-secret rotation.
 */
export function verifyFerqoraWebhookSignature({
  signatureHeader,
  rawBody,
  secrets,
  nowSecs = Math.floor(Date.now() / 1000),
  toleranceSecs = DEFAULT_TOLERANCE_SECS,
}) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }
  const activeSecrets = (Array.isArray(secrets) ? secrets : [secrets]).filter(
    (s) => typeof s === 'string' && s.length > 0
  );
  if (activeSecrets.length === 0) {
    return { valid: false, reason: 'NO_SIGNING_SECRET_CONFIGURED' };
  }

  let timestamp = null;
  const v1Candidates = [];
  for (const part of signatureHeader.split(',')) {
    const [rawK, rawV] = part.trim().split('=', 2);
    if (!rawK || !rawV) continue;
    if (rawK === 't') {
      const parsed = Number.parseInt(rawV, 10);
      if (Number.isFinite(parsed)) timestamp = parsed;
    } else if (rawK === 'v1' && /^[0-9a-f]{64}$/i.test(rawV)) {
      v1Candidates.push(rawV.toLowerCase());
    }
  }

  if (timestamp === null || v1Candidates.length === 0) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }
  if (Math.abs(nowSecs - timestamp) > toleranceSecs) {
    return { valid: false, reason: 'TIMESTAMP_OUTSIDE_TOLERANCE' };
  }

  for (const secret of activeSecrets) {
    const expected = Buffer.from(computeWebhookSignatureHex(secret, timestamp, rawBody), 'hex');
    for (const candidateHex of v1Candidates) {
      const candidate = Buffer.from(candidateHex, 'hex');
      if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
        return { valid: true, timestamp };
      }
    }
  }

  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

/**
 * In-memory idempotency guard for reference/testing (back with PostgreSQL or SQLite in production).
 */
export class IdempotentEventConsumer {
  constructor(handler) {
    this.handler = handler;
    this.processedEventIds = new Set();
  }

  async consume({ eventId, eventType, payload }) {
    if (!eventId || typeof eventId !== 'string') {
      throw new Error('Missing X-Ferqora-Event-Id header');
    }
    if (this.processedEventIds.has(eventId)) {
      return { deduplicated: true, eventId };
    }
    await this.handler({ eventId, eventType, payload });
    this.processedEventIds.add(eventId);
    return { deduplicated: false, eventId };
  }
}
