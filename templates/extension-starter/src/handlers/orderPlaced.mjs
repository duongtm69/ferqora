import { redactSensitiveFields } from '@ferqora/extension-sdk';

/**
 * Handles `order.placed.v1` and `payment.captured.v1` deliveries idempotently.
 * Optionally queries FERQORA via `client.listOrders()` when configured with a scoped API key.
 */
export async function handleCommerceEvent({ delivery, client, log }) {
  const safeLog = redactSensitiveFields({
    msg: 'ferqora_extension_event_processed',
    event_id: delivery.eventId,
    event_type: delivery.eventType,
    attempt: delivery.deliveryAttempt,
    resource_id: delivery.envelope.resource_id,
    store_id: delivery.envelope.store_id,
  });
  log(JSON.stringify(safeLog));

  if (client && delivery.eventType === 'order.placed.v1') {
    const recent = await client.listOrders({ limit: 5, requestId: delivery.eventId });
    log(
      JSON.stringify({
        msg: 'ferqora_extension_orders_synced',
        event_id: delivery.eventId,
        visible_orders: recent.items.length,
      })
    );
  }
}
