# 04 — Extension SDK Contracts, Theme Schemas, UX & AI Guardrails (Milestone 0D/0E)

**Document ID:** `FERQORA-P0-04`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `VALIDATED (Schemas & Contracts Verified)`

---

## 1. Out-of-Process Extension SDK Contract (`ferqora-extension`)

In V1 (`ADR-006`), third-party extensions execute **out-of-process** over HTTPS. They never run arbitrary native code inside the `ferqora-api` process and cannot execute raw SQL against core tables.

### 1.1 Extension Manifest Schema (`packages/theme-sdk/extension-manifest.schema.json`)

Every extension declares a `manifest.yaml` / `manifest.json` validated at installation time:
```yaml
id: com.example.shipping-labels
name: Express Carrier Label Connector
version: 1.0.0
sdk: ">=1.0.0 <2.0.0"
homepage_url: https://labels.example.com
webhook_target_url: https://labels.example.com/webhooks/ferqora
permissions:
  - orders.read
  - fulfillments.write
subscriptions:
  - order.placed.v1
  - fulfillment.created.v1
admin_navigation:
  - title: Carrier Labels
    path: /apps/com.example.shipping-labels
```

### 1.2 Webhook Delivery & Cryptographic Signature Specification

When a domain transaction commits an event into `outbox_events`, `ferqora-worker` dispatches an HTTPS `POST` request to each subscribed app's `target_url` with a 5-second connect timeout and 10-second read timeout:

- **HTTP Headers Sent by `ferqora-worker`:**
  - `Content-Type: application/json; charset=utf-8`
  - `User-Agent: Ferqora-Webhook-Dispatcher/1.0`
  - `X-Ferqora-Event: order.placed.v1`
  - `X-Ferqora-Delivery-Id: <uuid-of-outbox-event>`
  - `X-Ferqora-Store-Id: <uuid-of-store>`
  - `X-Ferqora-Timestamp: <unix-epoch-seconds>`
  - `X-Ferqora-Signature-256: v1=<hex(HMAC_SHA256(webhook_secret, "{timestamp}.{raw_body_bytes}"))>`

- **Verification Contract for Extension Consumers:**
  1. Parse `X-Ferqora-Timestamp` and reject if $| \text{now} - \text{timestamp} | > 300\text{ seconds}$ (replay defense).
  2. Compute `HMAC-SHA256(app_webhook_secret, f"{timestamp}.{raw_body}")` and compare with `X-Ferqora-Signature-256` using constant-time byte comparison.
  3. Deduplicate on `X-Ferqora-Delivery-Id`.

- **Retry & Dead-Letter Queue (DLQ) Policy:**
  - Up to `max_attempts = 10` with exponential backoff + full jitter:
    $$t_{\text{delay}}(k) = \min\left(3600,\; 5 \times 2^{k-1}\right) + \text{jitter}(0..5)\text{ seconds}$$
  - After 10 consecutive failures (or `410 Gone`), `outbox_events.dead_lettered_at` is set, an alert metric `ferqora_webhook_dlq_total` increments, and merchants can inspect/replay failed events from `/admin/apps`.

- **Outbound SSRF Protection in `ferqora-worker`:**
  - Webhook URLs must use `https://`.
  - Custom DNS resolver rejects loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), and multicast addresses **after** DNS resolution and before TCP socket connection (preventing DNS rebinding attacks).

---

## 2. Theme Architecture & Schema Contract (`themes/default`)

FERQORA's starter Next.js storefront (`apps/storefront`) consumes declarative theme packages located in `themes/default/`:

```text
themes/default/
  theme.json                              # Theme manifest, token defaults, template slots
  schemas/
    hero.schema.json                      # JSON Schema Draft 2020-12 for Hero Banner section
    featured-products.schema.json         # JSON Schema Draft 2020-12 for Featured Collection section
  locales/
    en-US.json                            # English translation bundle
    vi-VN.json                            # Vietnamese translation bundle
```

### Theme Security Rules
1. **Public Token Only:** Storefront theme rendering uses `X-Ferqora-Publishable-Key` (`storefront_public` scope). It never receives admin session tokens, database credentials, or payment webhook secrets.
2. **Server-Side HTML Sanitization:** All rich-text fields (`products.description_html`, `pages.body_sanitized_html`, theme rich text) are sanitized server-side via allowlist HTML parser (stripping `<script>`, `<iframe>`, `<object>`, `on*` event attributes, and `javascript:`/`data:` URIs) before storage and rendering.
3. **Immutable Revisioning:** Every save in `/admin/themes/{id}/settings` increments `theme_settings.revision`, enabling instant 1-click rollback to any prior revision.

---

## 3. AI-Native Capability Guardrails (`V1`–`V2`)

1. **Read-Only Default (`V1`):** Any MCP or LLM assistant integration authenticates via a dedicated `integration_scoped` API key restricted to `*.read` scopes (`catalog.read`, `orders.read`, `inventory.read`).
2. **Human-in-the-Loop for Mutations (`V1.1+`):** AI agents can draft product descriptions or stage promotions (`status = 'draft'`), but **cannot** publish products, alter prices on active variants, capture/refund payments, or export raw customer PII without interactive staff step-up MFA confirmation.
3. **Prompt Injection Isolation:** Untrusted user inputs (customer order notes, product reviews, return reasons, webhook payloads) are tagged as untrusted data fields and never concatenated into system instructions.
