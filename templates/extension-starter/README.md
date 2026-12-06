# FERQORA Extension Starter

Out-of-process reference extension built on `@ferqora/extension-sdk`.

## Security Architecture

- Runs as an independent HTTP service — never inside `ferqora-api` or `ferqora-worker`.
- Declares least-privilege permissions (`orders.read`, `webhooks.read`) in `ferqora.extension.json`.
- Verifies `X-Ferqora-Signature` (`HMAC-SHA256` over raw body bytes + timestamp window + dual-secret rotation) before JSON parsing.
- Deduplicates at-least-once webhook redeliveries by `X-Ferqora-Event-Id`.

## Quick Start

```bash
# 1. Static manifest validation (offline)
ferqora extension validate .

# 2. Run automated unit & webhook verification tests
npm test

# 3. Install the extension in your local FERQORA Community Edition store
#    (requires Staff session with apps.manage + Step-Up MFA)
curl -X POST http://127.0.0.1:8080/api/v1/admin/apps \
  -H "Authorization: Bearer $FERQORA_ADMIN_TOKEN" \
  -H "X-Step-Up-Verified: true" \
  -H "Idempotency-Key: install-order-sync-001" \
  -H "Content-Type: application/json" \
  -d @ferqora.extension.json

# 4. Copy .env.example to .env, paste the one-time api_key and webhook_signing_secret, and start:
cp .env.example .env
npm start
```
