/**
 * FERQORA Starter External Integration App (HTTP Webhook Receiver)
 *
 * Architecture Note:
 * FERQORA extensions run out-of-process as declarative external apps communicating via
 * scoped Integration API keys (`Authorization: Bearer <integration_key>`) and cryptographically
 * signed outbound webhooks (`X-Ferqora-Signature`). Arbitrary in-process code execution is NOT used.
 */
import http from 'node:http';
import { IdempotentEventConsumer, verifyFerqoraWebhookSignature } from './webhook.mjs';

const MAX_BODY_BYTES = 262_144;

export function createStarterAppServer({
  webhookSecrets,
  onEvent,
  maxBodyBytes = MAX_BODY_BYTES,
}) {
  const consumer = new IdempotentEventConsumer(onEvent);

  return http.createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok' }));
      return;
    }

    if (req.method !== 'POST' || req.url !== '/ferqora/events') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'NOT_FOUND' }));
      return;
    }

    const chunks = [];
    let total = 0;
    let aborted = false;

    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBodyBytes) {
        aborted = true;
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'PAYLOAD_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', async () => {
      if (aborted) return;
      const rawBody = Buffer.concat(chunks);
      const sigHeader = req.headers['x-ferqora-signature'];
      const verification = verifyFerqoraWebhookSignature({
        signatureHeader: Array.isArray(sigHeader) ? sigHeader[0] : sigHeader,
        rawBody,
        secrets: webhookSecrets,
      });

      if (!verification.valid) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: verification.reason }));
        return;
      }

      let payload;
      try {
        payload = JSON.parse(rawBody.toString('utf8'));
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'INVALID_JSON' }));
        return;
      }

      const eventId = String(req.headers['x-ferqora-event-id'] ?? '');
      const eventType = String(req.headers['x-ferqora-event-type'] ?? '');
      try {
        const outcome = await consumer.consume({ eventId, eventType, payload });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ received: true, ...outcome }));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : 'INTERNAL_ERROR' }));
      }
    });
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number.parseInt(process.env.PORT ?? '8787', 10);
  const secrets = [
    process.env.FERQORA_WEBHOOK_SECRET ?? '',
    process.env.FERQORA_WEBHOOK_PREVIOUS_SECRET ?? '',
  ].filter(Boolean);

  if (secrets.length === 0) {
    console.error('FERQORA_WEBHOOK_SECRET environment variable is required.');
    process.exit(1);
  }

  const server = createStarterAppServer({
    webhookSecrets: secrets,
    onEvent: async ({ eventId, eventType, payload }) => {
      console.log(
        JSON.stringify({
          msg: 'processed_ferqora_webhook',
          eventId,
          eventType,
          orderId: payload?.order_id ?? null,
        })
      );
    },
  });

  server.listen(port, '127.0.0.1', () => {
    console.log(`FERQORA Starter Extension App listening on http://127.0.0.1:${port}/ferqora/events`);
  });
}
