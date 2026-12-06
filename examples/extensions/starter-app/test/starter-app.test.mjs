import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeWebhookSignatureHex, verifyFerqoraWebhookSignature } from '../src/webhook.mjs';
import { createStarterAppServer } from '../src/server.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));

test('starter-app manifest conforms to packages/theme-sdk/extension-manifest.schema.json & least privilege', () => {
  const manifest = JSON.parse(readFileSync(resolve(__dirname, '../manifest.json'), 'utf8'));
  const schema = JSON.parse(
    readFileSync(resolve(__dirname, '../../../../packages/theme-sdk/extension-manifest.schema.json'), 'utf8')
  );

  for (const field of schema.required) {
    assert.ok(manifest[field] !== undefined, `Missing required manifest field: ${field}`);
  }
  const allowedPerms = new Set(schema.properties.permissions.items.enum);
  for (const perm of manifest.permissions) {
    assert.ok(allowedPerms.has(perm), `Disallowed permission: ${perm}`);
  }
  // Least privilege: does not request write scopes it does not use
  assert.deepEqual(manifest.permissions, ['orders.read']);
  assert.ok(manifest.webhook_target_url.startsWith('https://'));
});

test('webhook verification validates HMAC-SHA256, dual-secret rotation, replay tolerance & tampering', () => {
  const rawBody = Buffer.from(JSON.stringify({ order_id: 'ord-123', event: 'order.placed.v1' }));
  const now = 1_763_600_000;
  const primary = 'whsec_primary_rotation_test_secret_01';
  const previous = 'whsec_previous_rotation_test_secret_00';

  const sigPrimary = computeWebhookSignatureHex(primary, now, rawBody);
  const sigPrev = computeWebhookSignatureHex(previous, now, rawBody);
  const dualHeader = `t=${now},v1=${sigPrimary},v1=${sigPrev},kv=2`;

  assert.equal(
    verifyFerqoraWebhookSignature({
      signatureHeader: dualHeader,
      rawBody,
      secrets: [primary],
      nowSecs: now + 10,
    }).valid,
    true
  );

  // Previous secret still accepted during rotation grace period
  assert.equal(
    verifyFerqoraWebhookSignature({
      signatureHeader: dualHeader,
      rawBody,
      secrets: [previous],
      nowSecs: now + 10,
    }).valid,
    true
  );

  // Tampered payload fails
  assert.equal(
    verifyFerqoraWebhookSignature({
      signatureHeader: dualHeader,
      rawBody: Buffer.from('{"order_id":"ord-tampered"}'),
      secrets: [primary],
      nowSecs: now + 10,
    }).valid,
    false
  );

  // Expired timestamp outside 300s tolerance fails
  const expired = verifyFerqoraWebhookSignature({
    signatureHeader: dualHeader,
    rawBody,
    secrets: [primary],
    nowSecs: now + 600,
  });
  assert.equal(expired.valid, false);
  assert.equal(expired.reason, 'TIMESTAMP_OUTSIDE_TOLERANCE');
});

test('HTTP webhook server enforces signature & idempotent event deduplication', async () => {
  const secret = 'whsec_http_server_test_secret_999';
  const handled = [];
  const server = createStarterAppServer({
    webhookSecrets: [secret],
    onEvent: async (evt) => handled.push(evt),
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const body = JSON.stringify({ order_id: 'ord-555' });
    const ts = Math.floor(Date.now() / 1000);
    const sig = `t=${ts},v1=${computeWebhookSignatureHex(secret, ts, body)},kv=1`;

    // Unsigned request rejected with 401
    const bad = await fetch(`${base}/ferqora/events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Ferqora-Event-Id': 'evt-1' },
      body,
    });
    assert.equal(bad.status, 401);

    // First valid signed delivery processed
    const ok1 = await fetch(`${base}/ferqora/events`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Ferqora-Event-Id': 'evt-1',
        'X-Ferqora-Event-Type': 'order.placed.v1',
        'X-Ferqora-Signature': sig,
      },
      body,
    });
    assert.equal(ok1.status, 200);
    const j1 = await ok1.json();
    assert.equal(j1.deduplicated, false);

    // Replay with same event ID deduplicated idempotently
    const ok2 = await fetch(`${base}/ferqora/events`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Ferqora-Event-Id': 'evt-1',
        'X-Ferqora-Event-Type': 'order.placed.v1',
        'X-Ferqora-Signature': sig,
      },
      body,
    });
    assert.equal(ok2.status, 200);
    const j2 = await ok2.json();
    assert.equal(j2.deduplicated, true);
    assert.equal(handled.length, 1);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
