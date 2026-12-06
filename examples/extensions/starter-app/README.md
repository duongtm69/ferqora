# FERQORA Extension App Starter (`examples/extensions/starter-app`)

Reference **out-of-process** integration application for FERQORA Community Edition.

## Architecture Note
FERQORA extensions are declarative external apps registered via `POST /api/v1/admin/apps` and integrated via scoped API keys (`Authorization: Bearer <integration_key>`) and signed outbound webhooks (`X-Ferqora-Signature`). FERQORA does **not** execute arbitrary untrusted third-party code inside `ferqora-api` or `ferqora-worker`.

## Security Properties Demonstrated
- **Least privilege:** Requests only `orders.read` in `manifest.json`.
- **Raw-byte HMAC-SHA256 verification:** Validates `X-Ferqora-Signature` (`t=<ts>,v1=<hex>,kv=<kv>`) using `crypto.timingSafeEqual` with a `300s` replay window and dual-secret rotation support (`FERQORA_WEBHOOK_SECRET` + `FERQORA_WEBHOOK_PREVIOUS_SECRET`).
- **Idempotency:** Deduplicates retries by `X-Ferqora-Event-Id`.

## Test & Run
```bash
cd examples/extensions/starter-app
npm test
FERQORA_WEBHOOK_SECRET=whsec_... npm start
```
