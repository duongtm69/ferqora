import {
  IdempotentWebhookProcessor,
  InMemoryWebhookIdempotencyStore,
  parseWebhookRequest,
} from '@ferqora/extension-sdk';
import { handleCommerceEvent } from './handlers/orderPlaced.mjs';

/**
 * Creates a verified, idempotent webhook handler using `@ferqora/extension-sdk`.
 * In production, replace `InMemoryWebhookIdempotencyStore` with a PostgreSQL or Redis store.
 */
export function createWebhookDispatcher({
  webhookSecrets,
  client = null,
  idempotencyStore = new InMemoryWebhookIdempotencyStore(),
  onEvent = null,
  log = console.log,
  nowSecsProvider = () => Math.floor(Date.now() / 1000),
}) {
  const processor = new IdempotentWebhookProcessor(async (delivery) => {
    if (onEvent) {
      await onEvent(delivery);
    } else {
      await handleCommerceEvent({ delivery, client, log });
    }
  }, idempotencyStore);

  return async function dispatch({ headers, rawBody }) {
    const delivery = parseWebhookRequest({
      headers,
      rawBody,
      secrets: webhookSecrets,
      nowSecs: nowSecsProvider(),
      strictEventAllowlist: true,
    });
    const outcome = await processor.process(delivery);
    return { delivery, ...outcome };
  };
}
