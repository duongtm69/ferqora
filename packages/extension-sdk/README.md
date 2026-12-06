# `@ferqora/extension-sdk`

Official out-of-process Extension SDK for FERQORA v1 (`EXTENSION_SDK_CONTRACT_MAJOR = 1`, `WEBHOOK_API_VERSION = "2026-01"`).

- **Zero runtime dependencies** (Node.js 20+ native `fetch` + `node:crypto`).
- **Strict least privilege** — validates manifests against the exact 9 extension-allowed scopes and 5 allowlisted webhook event types enforced by `crates/ferqora-extension`.
- **Byte-for-byte webhook signature compatibility** — constant-time `HMAC-SHA256` verification over raw request body bytes, timestamp replay tolerance, dual-secret rotation, and idempotent delivery processing.
- **Scoped Integration API Client** — covers exclusively the 5 extension-callable `/api/v1/integrations/*` endpoints with secret redaction, request timeouts, `X-Request-Id` propagation, and safe retries only on GET or idempotent writes.

## Quick Example

```ts
import {
  FerqoraExtensionClient,
  parseWebhookRequest,
  IdempotentWebhookProcessor,
  validateExtensionManifest,
} from '@ferqora/extension-sdk';

const client = new FerqoraExtensionClient({
  baseUrl: process.env.FERQORA_API_BASE_URL!,
  apiKey: process.env.FERQORA_API_KEY!,
});

for await (const order of client.iterateOrders({ limit: 25 })) {
  console.log(order.order_number, order.order_status);
}
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).
