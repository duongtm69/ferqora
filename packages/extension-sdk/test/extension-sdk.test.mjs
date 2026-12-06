import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import util from 'node:util';
import { fileURLToPath } from 'node:url';

import {
  ALLOWED_EXTENSION_PERMISSIONS,
  ALLOWED_WEBHOOK_EVENT_TYPES,
  FerqoraExtensionClient,
  FerqoraExtensionApiError,
  IdempotentWebhookProcessor,
  InMemoryWebhookIdempotencyStore,
  ExtensionValidationError,
  WebhookVerificationError,
  checkExtensionCompatibility,
  computeWebhookSignatureHex,
  parseExtensionManifest,
  parseWebhookRequest,
  prepareAppInstallPayload,
  redactSensitiveFields,
  signWebhookHeader,
  validateExtensionManifest,
  verifyWebhookSignature,
} from '../dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..', '..', '..');

const VALID_MANIFEST = {
  schema_version: 1,
  app_identifier: 'com.acme.order-notifier',
  name: 'Acme Order Notifier',
  description: 'Receives order.placed.v1 webhooks and reads order status.',
  version: '1.0.0',
  publisher: 'Acme Commerce Tools',
  license: 'Apache-2.0',
  sdk_constraint: '^1.0.0',
  ferqora_compatibility: '^0.5.0',
  homepage_url: 'https://acme.example.com/ferqora-app',
  permissions: ['orders.read', 'webhooks.read'],
  supported_events: ['order.placed.v1', 'payment.captured.v1'],
  entrypoints: {
    webhook_path: '/ferqora/webhooks',
    health_path: '/healthz',
  },
};

test('valid extension manifest parses cleanly and builds POST /api/v1/admin/apps payload', () => {
  const res = validateExtensionManifest(VALID_MANIFEST);
  assert.equal(res.valid, true, JSON.stringify(res.errors));
  assert.equal(res.errors.length, 0);

  const parsed = parseExtensionManifest(JSON.stringify(VALID_MANIFEST));
  assert.equal(parsed.app_identifier, 'com.acme.order-notifier');

  const payload = prepareAppInstallPayload(parsed);
  assert.deepEqual(payload.permissions, ['orders.read', 'webhooks.read']);
  assert.deepEqual(payload.supported_events, ['order.placed.v1', 'payment.captured.v1']);
  assert.equal(payload.sdk_constraint, '^1.0.0');
});

test('manifest validation rejects privileged admin scopes, unknown scopes, unsupported events, and wildcards', () => {
  const bad = {
    schema_version: 2,
    app_identifier: 'BAD ID!',
    name: '<script>evil</script>',
    description: 'Uses <script>alert(1)</script>',
    version: '1.0',
    publisher: '',
    license: '',
    sdk_constraint: '*',
    permissions: ['orders.read', 'apps.manage', 'refunds.approve', 'nonexistent.scope', 'orders.read'],
    supported_events: ['order.placed.v1', 'secret.admin.event.v1'],
    entrypoints: { webhook_path: '../etc/passwd', health_path: 'no-leading-slash' },
    unknown_top_field: 123,
  };
  const res = validateExtensionManifest(bad);
  assert.equal(res.valid, false);
  const codes = new Set(res.errors.map((e) => e.code));
  assert.ok(codes.has('UNKNOWN_MANIFEST_FIELD'));
  assert.ok(codes.has('UNSUPPORTED_EXTENSION_SCHEMA_VERSION'));
  assert.ok(codes.has('INVALID_APP_IDENTIFIER'));
  assert.ok(codes.has('INVALID_APP_NAME'));
  assert.ok(codes.has('INVALID_APP_DESCRIPTION'));
  assert.ok(codes.has('UNSUPPORTED_SDK_CONSTRAINT'));
  assert.ok(codes.has('SCOPE_FORBIDDEN_FOR_EXTENSION_APP'));
  assert.ok(codes.has('UNDECLARED_OR_UNKNOWN_APP_SCOPE'));
  assert.ok(codes.has('DUPLICATE_APP_SCOPE'));
  assert.ok(codes.has('UNSUPPORTED_WEBHOOK_EVENT_TYPE'));
  assert.ok(codes.has('INVALID_WEBHOOK_PATH'));
  assert.ok(codes.has('INVALID_HEALTH_PATH'));

  assert.throws(() => parseExtensionManifest(bad), ExtensionValidationError);
  assert.equal(checkExtensionCompatibility('^1.0.0').compatible, true);
  assert.equal(checkExtensionCompatibility('^2.0.0').compatible, false);
});

test('webhook signature verification validates HMAC-SHA256, dual-secret rotation, tampering, replay & malformed headers', () => {
  const primary = 'whsec_primary_test_secret_0123456789abcdef';
  const previous = 'whsec_previous_test_secret_fedcba9876543210';
  const now = 1_763_650_000;
  const rawBody = Buffer.from(
    JSON.stringify({
      event_id: '01955555-5555-7000-8000-000000000001',
      event_type: 'order.placed.v1',
      api_version: '2026-01',
      created_at: '2026-11-20T12:00:00Z',
      store_id: '01955555-5555-7000-8000-000000000002',
      resource_type: 'order',
      resource_id: '01955555-5555-7000-8000-000000000003',
      data: { order_number: 'FQ-1001', total_minor: 3732 },
    }),
    'utf8'
  );

  // Dual-secret signed header
  const sigHeader = signWebhookHeader({
    primarySecret: primary,
    previousSecret: previous,
    timestampSecs: now,
    keyVersion: 2,
    rawBody,
  });
  assert.match(sigHeader, /^t=\d+,v1=[0-9a-f]{64},v1=[0-9a-f]{64},kv=2$/);

  // Primary verifies
  const ok1 = verifyWebhookSignature({ signatureHeader: sigHeader, rawBody, secrets: primary, nowSecs: now + 10 });
  assert.equal(ok1.valid, true);
  assert.equal(ok1.keyVersion, 2);

  // Previous secret also verifies during rotation window
  const ok2 = verifyWebhookSignature({ signatureHeader: sigHeader, rawBody, secrets: [previous], nowSecs: now + 10 });
  assert.equal(ok2.valid, true);

  // Tampered body rejected
  const tampered = Buffer.from(rawBody.toString('utf8').replace('3732', '100'), 'utf8');
  const badTamper = verifyWebhookSignature({ signatureHeader: sigHeader, rawBody: tampered, secrets: primary, nowSecs: now + 10 });
  assert.equal(badTamper.valid, false);
  assert.equal(badTamper.reason, 'SIGNATURE_MISMATCH');

  // Wrong secret rejected
  const badSecret = verifyWebhookSignature({ signatureHeader: sigHeader, rawBody, secrets: 'whsec_wrong_secret', nowSecs: now + 10 });
  assert.equal(badSecret.valid, false);
  assert.equal(badSecret.reason, 'SIGNATURE_MISMATCH');

  // Replay outside tolerance rejected
  const badReplay = verifyWebhookSignature({ signatureHeader: sigHeader, rawBody, secrets: primary, nowSecs: now + 600 });
  assert.equal(badReplay.valid, false);
  assert.equal(badReplay.reason, 'TIMESTAMP_OUTSIDE_TOLERANCE');

  // Malformed header rejected
  const badHeader = verifyWebhookSignature({ signatureHeader: 'v1=not-hex', rawBody, secrets: primary, nowSecs: now });
  assert.equal(badHeader.valid, false);
  assert.equal(badHeader.reason, 'MALFORMED_SIGNATURE_HEADER');

  // parseWebhookRequest + IdempotentWebhookProcessor deduplicates redeliveries
  const delivery = parseWebhookRequest({
    headers: {
      'x-ferqora-signature': sigHeader,
      'x-ferqora-event-id': '01955555-5555-7000-8000-000000000001',
      'x-ferqora-event-type': 'order.placed.v1',
      'x-ferqora-delivery-attempt': '2',
    },
    rawBody,
    secrets: primary,
    nowSecs: now + 5,
    strictEventAllowlist: true,
  });
  assert.equal(delivery.deliveryAttempt, 2);
  assert.equal(delivery.eventType, 'order.placed.v1');
  assert.equal(computeWebhookSignatureHex(primary, now, rawBody).length, 64);

  // Event ID mismatch rejected with 400
  assert.throws(
    () =>
      parseWebhookRequest({
        headers: {
          'x-ferqora-signature': sigHeader,
          'x-ferqora-event-id': 'different-event-id',
          'x-ferqora-event-type': 'order.placed.v1',
        },
        rawBody,
        secrets: primary,
        nowSecs: now + 5,
      }),
    WebhookVerificationError
  );
});

test('IdempotentWebhookProcessor executes handler exactly once per event_id', async () => {
  let calls = 0;
  const store = new InMemoryWebhookIdempotencyStore(100);
  const processor = new IdempotentWebhookProcessor(async () => {
    calls += 1;
  }, store);

  const delivery = {
    eventId: 'evt-1',
    eventType: 'order.placed.v1',
    deliveryAttempt: 1,
    timestamp: 1_763_650_000,
    keyVersion: 1,
    envelope: {
      event_id: 'evt-1',
      event_type: 'order.placed.v1',
      api_version: '2026-01',
      created_at: '2026-11-20T12:00:00Z',
      store_id: 'store-1',
      resource_type: 'order',
      resource_id: 'ord-1',
      data: {},
    },
  };

  const r1 = await processor.process(delivery);
  const r2 = await processor.process({ ...delivery, deliveryAttempt: 2 });
  assert.equal(r1.deduplicated, false);
  assert.equal(r2.deduplicated, true);
  assert.equal(calls, 1);
  assert.equal(store.size(), 1);
});

test('FerqoraExtensionClient handles auth headers, pagination, idempotency, retries, timeouts & secret redaction', async () => {
  const apiKey = 'int_app_super_secret_key_0123456789';
  let callCount = 0;
  const seenHeaders = [];

  const mockFetch = async (url, init) => {
    callCount += 1;
    seenHeaders.push(init.headers);
    const u = String(url);

    // Simulate transient 503 on first GET, then 200 with pagination
    if (u.includes('/integrations/orders') && !u.includes('cursor=p2')) {
      if (callCount === 1) {
        return new Response(JSON.stringify({ code: 'TEMPORARY_UNAVAILABLE', message: 'busy' }), {
          status: 503,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify({
          items: [{ id: 'ord-1', order_number: 'FQ-1', order_status: 'confirmed', financial_status: 'paid', fulfillment_status: 'unfulfilled', currency: 'USD' }],
          next_cursor: 'p2',
        }),
        { status: 200, headers: { 'content-type': 'application/json', 'x-request-id': 'req-1' } }
      );
    }

    if (u.includes('cursor=p2')) {
      return new Response(
        JSON.stringify({
          items: [{ id: 'ord-2', order_number: 'FQ-2', order_status: 'confirmed', financial_status: 'paid', fulfillment_status: 'fulfilled', currency: 'USD' }],
          next_cursor: null,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    }

    if (u.includes('/integrations/inventory/balances')) {
      return new Response(
        JSON.stringify({ code: 'FORBIDDEN_SCOPE', message: 'missing inventory.write', request_id: 'req-403' }),
        { status: 403, headers: { 'content-type': 'application/json' } }
      );
    }

    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };

  const client = new FerqoraExtensionClient({
    baseUrl: 'http://127.0.0.1:8080/api/v1',
    apiKey,
    retryBaseDelayMs: 5,
    maxRetries: 2,
    fetchImpl: mockFetch,
  });

  // Secret redaction in JSON and util.inspect
  assert.equal(JSON.stringify(client).includes(apiKey), false);
  assert.equal(util.inspect(client).includes(apiKey), false);
  const redacted = redactSensitiveFields({
    authorization: `Bearer ${apiKey}`,
    webhook_secret: 'whsec_abc123',
    nested: { safe: 'ok', key: apiKey },
  });
  assert.equal(redacted.authorization, '[REDACTED]');
  assert.equal(redacted.webhook_secret, '[REDACTED]');
  assert.equal(redacted.nested.key, '[REDACTED]');
  assert.equal(redacted.nested.safe, 'ok');

  // Pagination + safe GET retry
  const orders = [];
  for await (const o of client.iterateOrders({ limit: 1, requestId: 'trace-123' })) {
    orders.push(o.order_number);
  }
  assert.deepEqual(orders, ['FQ-1', 'FQ-2']);
  assert.equal(seenHeaders[0]['Authorization'], `Bearer ${apiKey}`);
  assert.equal(seenHeaders[0]['X-Request-Id'], 'trace-123');

  // 403 error is non-retryable and structured
  const beforeForbidden = callCount;
  await assert.rejects(
    () =>
      client.syncInventoryBalance(
        { sku: 'SKU-1', location_code: 'wh-1', on_hand: 10, reason: 'sync' },
        { idempotencyKey: 'idem-key-12345678' }
      ),
    (err) => {
      assert.ok(err instanceof FerqoraExtensionApiError);
      assert.equal(err.status, 403);
      assert.equal(err.code, 'FORBIDDEN_SCOPE');
      assert.equal(err.retryable, false);
      return true;
    }
  );
  assert.equal(callCount, beforeForbidden + 1, 'Must NOT retry 403 Forbidden');

  // Short Idempotency-Key rejected client-side
  await assert.rejects(
    () =>
      client.syncInventoryBalance(
        { sku: 'SKU-1', location_code: 'wh-1', on_hand: 10, reason: 'sync' },
        { idempotencyKey: 'short' }
      ),
    /Idempotency-Key/
  );

  // Timeout handling
  const slowClient = new FerqoraExtensionClient({
    baseUrl: 'http://127.0.0.1:8080/api/v1',
    apiKey,
    timeoutMs: 100,
    maxRetries: 0,
    fetchImpl: async (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener('abort', () => {
          const e = new Error('aborted');
          e.name = 'AbortError';
          reject(e);
        });
      }),
  });
  await assert.rejects(
    () => slowClient.listOrders(),
    (err) => err instanceof FerqoraExtensionApiError && err.code === 'REQUEST_TIMEOUT'
  );
});

test('authoritative JSON Schema matches ALLOWED_EXTENSION_PERMISSIONS and ALLOWED_WEBHOOK_EVENT_TYPES', () => {
  const schema = JSON.parse(
    fs.readFileSync(
      path.join(ROOT, 'packages', 'extension-sdk', 'schemas', 'extension-manifest.v1.schema.json'),
      'utf8'
    )
  );
  assert.deepEqual(schema.properties.permissions.items.enum, [...ALLOWED_EXTENSION_PERMISSIONS]);
  assert.deepEqual(schema.properties.supported_events.items.enum, [...ALLOWED_WEBHOOK_EVENT_TYPES]);
});
