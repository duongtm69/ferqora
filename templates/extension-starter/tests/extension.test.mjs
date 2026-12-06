import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  signWebhookHeader,
  validateExtensionManifest,
} from '@ferqora/extension-sdk';
import { createExtensionServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, '..');

test('ferqora.extension.json passes @ferqora/extension-sdk validation with least privilege', () => {
  const manifest = JSON.parse(
    fs.readFileSync(path.join(extDir, 'ferqora.extension.json'), 'utf8')
  );
  const res = validateExtensionManifest(manifest);
  assert.equal(res.valid, true, JSON.stringify(res.errors));
  assert.equal(res.errors.length, 0);
});

test('extension server serves /healthz, verifies signed webhooks, deduplicates retries, and rejects tampering & replay', async () => {
  const secret = 'whsec_starter_template_test_secret_0123456789';
  const now = 1_763_650_000;
  const processed = [];

  const server = createExtensionServer({
    webhookSecrets: [secret],
    nowSecsProvider: () => now,
    onEvent: async (delivery) => {
      processed.push(delivery.eventId);
    },
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. Health check
    const health = await fetch(`${base}/healthz`);
    assert.equal(health.status, 200);

    // 2. Valid signed delivery
    const rawBody = JSON.stringify({
      event_id: '01955555-5555-7000-8000-000000000099',
      event_type: 'order.placed.v1',
      api_version: '2026-01',
      created_at: '2026-11-20T12:00:00Z',
      store_id: '01955555-5555-7000-8000-000000000001',
      resource_type: 'order',
      resource_id: '01955555-5555-7000-8000-000000000002',
      data: { order_number: 'FQ-2026-01' },
    });
    const sig = signWebhookHeader({ primarySecret: secret, timestampSecs: now, rawBody });

    const r1 = await fetch(`${base}/ferqora/webhooks`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Ferqora-Signature': sig,
        'X-Ferqora-Event-Id': '01955555-5555-7000-8000-000000000099',
        'X-Ferqora-Event-Type': 'order.placed.v1',
        'X-Ferqora-Delivery-Attempt': '1',
      },
      body: rawBody,
    });
    assert.equal(r1.status, 200);
    assert.equal((await r1.json()).deduplicated, false);

    // 3. Idempotent redelivery
    const r2 = await fetch(`${base}/ferqora/webhooks`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Ferqora-Signature': sig,
        'X-Ferqora-Event-Id': '01955555-5555-7000-8000-000000000099',
        'X-Ferqora-Event-Type': 'order.placed.v1',
        'X-Ferqora-Delivery-Attempt': '2',
      },
      body: rawBody,
    });
    assert.equal(r2.status, 200);
    assert.equal((await r2.json()).deduplicated, true);
    assert.equal(processed.length, 1);

    // 4. Tampered body rejected with 401
    const r3 = await fetch(`${base}/ferqora/webhooks`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Ferqora-Signature': sig,
        'X-Ferqora-Event-Id': '01955555-5555-7000-8000-000000000099',
        'X-Ferqora-Event-Type': 'order.placed.v1',
      },
      body: rawBody.replace('FQ-2026-01', 'FQ-TAMPERED'),
    });
    assert.equal(r3.status, 401);

    // 5. Replayed old timestamp rejected with 401
    const oldSig = signWebhookHeader({ primarySecret: secret, timestampSecs: now - 900, rawBody });
    const r4 = await fetch(`${base}/ferqora/webhooks`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Ferqora-Signature': oldSig,
        'X-Ferqora-Event-Id': '01955555-5555-7000-8000-000000000099',
        'X-Ferqora-Event-Type': 'order.placed.v1',
      },
      body: rawBody,
    });
    assert.equal(r4.status, 401);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
