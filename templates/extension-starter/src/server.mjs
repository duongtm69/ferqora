/**
 * FERQORA Out-of-Process Starter Extension Service
 *
 * Security boundaries:
 * - Runs as an isolated HTTP service (never inside ferqora-api or ferqora-worker).
 * - Verifies `X-Ferqora-Signature` over exact raw body bytes before JSON parsing.
 * - Redacts secrets from structured logs and supports graceful SIGTERM/SIGINT shutdown.
 */
import http from 'node:http';
import {
  FerqoraExtensionClient,
  WebhookVerificationError,
} from '@ferqora/extension-sdk';
import { createWebhookDispatcher } from './webhooks.mjs';

const MAX_BODY_BYTES = 262_144;

export function createExtensionServer({
  webhookSecrets,
  client = null,
  onEvent = null,
  webhookPath = '/ferqora/webhooks',
  healthPath = '/healthz',
  maxBodyBytes = MAX_BODY_BYTES,
  log = console.log,
  nowSecsProvider,
}) {
  const dispatch = createWebhookDispatcher({
    webhookSecrets,
    client,
    onEvent,
    log,
    nowSecsProvider,
  });

  return http.createServer((req, res) => {
    const reqUrl = (req.url ?? '/').split('?')[0];

    if (req.method === 'GET' && reqUrl === healthPath) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', service: 'ferqora-extension-starter' }));
      return;
    }

    if (req.method !== 'POST' || reqUrl !== webhookPath) {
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
      try {
        const result = await dispatch({ headers: req.headers, rawBody });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            received: true,
            event_id: result.eventId,
            deduplicated: result.deduplicated,
          })
        );
      } catch (err) {
        if (err instanceof WebhookVerificationError) {
          res.writeHead(err.httpStatus, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: err.reason }));
          return;
        }
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'INTERNAL_EXTENSION_ERROR' }));
      }
    });
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number.parseInt(process.env.PORT ?? '8787', 10);
  const host = process.env.HOST ?? '127.0.0.1';
  const secrets = [
    process.env.FERQORA_WEBHOOK_SECRET ?? '',
    process.env.FERQORA_WEBHOOK_PREVIOUS_SECRET ?? '',
  ].filter(Boolean);

  if (secrets.length === 0) {
    console.error('FERQORA_WEBHOOK_SECRET is required (never commit real secrets).');
    process.exit(1);
  }

  let client = null;
  if (process.env.FERQORA_API_BASE_URL && process.env.FERQORA_API_KEY) {
    client = new FerqoraExtensionClient({
      baseUrl: process.env.FERQORA_API_BASE_URL,
      apiKey: process.env.FERQORA_API_KEY,
    });
  }

  const server = createExtensionServer({ webhookSecrets: secrets, client });
  server.listen(port, host, () => {
    console.log(`FERQORA Extension Starter listening on http://${host}:${port}`);
  });

  const shutdown = (sig) => {
    console.log(`Received ${sig}; shutting down extension server gracefully...`);
    server.close(() => process.exit(0));
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}
