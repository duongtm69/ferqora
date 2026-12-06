# 17 — FERQORA API, TypeScript SDK & PostgreSQL 16 Schema Reference (Phase 4-04 Updated)

**Document ID:** `FERQORA-P5-17`  
**Version:** `1.5.0-phase5`  
**Date:** `2026-11-20`  
**Schema Version:** `v10` (`LATEST_SCHEMA_VERSION = 10`, `91` base tables)  
**OpenAPI Contract:** `specs/openapi-v1.yaml` (`3.1.0` — 89 paths, 111 operations, 100% Axum parity, 0 remaining `501` stubs)  
**TypeScript SDKs:** `packages/sdk-ts` (`@ferqora/sdk` — 109/109 client-callable implemented methods + ETag theme caching) and `packages/theme-sdk` (`@ferqora/theme-sdk` — zero-dependency theme manifest validator, token/XSS guard & `PUT /api/v1/admin/themes` payload builder)  
**Operational CLI:** `apps/cli` (`ferqora-cli` — 21st Cargo workspace member; `version`, `config validate`, `doctor`, `migrate`, `bootstrap-admin`, `storefront-key create`, `backup`, `restore`)  
**Runtime Public Storefront Config:** Atomic `/storefront-config.json` generated at container boot by `deploy/compose/scripts/generate-storefront-config.sh` strictly from `FERQORA_PUBLIC_*` allowlisted variables (zero backend secrets).

---

## 1. API Namespaces & Authentication Contracts

All endpoints under `/api/v1/*` enforce store-scoped isolation via `StoreScopeGuard` and never accept client-authoritative `store_id` values or client-authoritative monetary totals.

| Namespace | Auth Mechanism | Required Headers | Scope Isolation |
|---|---|---|---|
| **Health Probes** (`/healthz`, `/readyz`) | Public | None | Non-tenant liveness & PG16 + schema v8 readiness |
| **Storefront API** (`/api/v1/storefront/*`) | Channel-scoped publishable key | `X-Ferqora-Publishable-Key` (+ `X-Ferqora-Cart-Token` for guest carts; `X-Ferqora-Guest-Order-Token` for guest order lookup; `If-None-Match` for theme ETag; `Idempotency-Key` on confirm) | Resolved from `api_keys` (`key_type = 'storefront_public'`) |
| **Admin API** (`/api/v1/admin/*`) | Staff session bearer token | `Authorization: Bearer <staff_token>` (+ `Idempotency-Key` on mutations; `X-Step-Up-Verified` on sensitive actions) | Resolved from active, non-revoked `sessions` row + RBAC `role_permissions` |
| **Integrations API** (`/api/v1/integrations/*`) | Scoped app API key bearer token | `Authorization: Bearer <integration_key>` (+ `Idempotency-Key` on mutations) | Resolved from `api_keys` (`key_type = 'integration_scoped'`) + explicit app scope allowlist |
| **Payment Webhooks** (`/api/v1/integrations/payments/stripe/webhook`, `/api/v1/storefront/webhooks/payments/{provider}`) | Provider cryptographic signature | `Stripe-Signature` (HMAC-SHA256 over raw body + timestamp window) | Verified against raw bytes before JSON parsing; deduplicated via `webhook_inbox_events` |

---

## 2. RBAC Permission Matrix & Step-Up MFA Policy

### 2.1 System Roles (`crates/ferqora-identity`)

| Permission Scope | Step-Up MFA (`X-Step-Up-Verified`) | Extension App Allowed | `Owner` | `StoreAdmin` | `CatalogManager` | `OrderFulfillmentStaff` | `FinanceAuditor` | `SupportAgent` |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| `store.read` | No | No | Yes | Yes | Yes | Yes | Yes | Yes |
| `store.manage` | **Yes** | No | Yes | No | No | No | No | No |
| `staff.manage` | **Yes** | No | Yes | Yes | No | No | No | No |
| `catalog.read` | No | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| `catalog.write` | No | Yes | Yes | Yes | Yes | No | No | No |
| `pricing.write` | No | No | Yes | Yes | Yes | No | No | No |
| `promotions.write` | No | No | Yes | Yes | Yes | No | No | No |
| `inventory.read` | No | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| `inventory.write` | No | Yes | Yes | Yes | Yes | Yes | No | No |
| `orders.read` | No | Yes | Yes | Yes | No | Yes | Yes | Yes |
| `orders.write` | No | No | Yes | Yes | No | Yes | No | Yes |
| `fulfillments.write` | No | Yes | Yes | Yes | No | Yes | No | No |
| `returns.write` | No | No | Yes | Yes | No | Yes | No | Yes |
| `refunds.approve` | **Yes** | No | Yes | Yes | No | No | Yes | No |
| `customers.read` | No | Yes | Yes | Yes | No | No | No | Yes |
| `customers.manage` | **Yes** | No | Yes | Yes | No | No | No | No |
| `payments.manage` | **Yes** | No | Yes | Yes | No | No | Yes | No |
| `audit.read` | No | No | Yes | Yes | No | No | Yes | No |
| `themes.write` | No | No | Yes | Yes | No | No | No | No |
| `apps.manage` | **Yes** | No | Yes | Yes | No | No | No | No |
| `webhooks.read` | No | Yes | Yes | Yes | No | No | No | No |
| `webhooks.write` | No | Yes | Yes | Yes | No | No | No | No |

### 2.2 Complete API Implementation Status (`111/111` Operations Live — `0` Remaining `501` Stubs)

As of **P4-04**, all **111** `/api/v1/*` OpenAPI operations (plus `/healthz` and `/readyz`) are fully implemented against PostgreSQL 16 (`0` remaining `planned_phase_4` `501` stubs):
- **P4-03** added 17 Merchant Admin Dashboard operations (`apps/api/src/admin_dashboard_handlers.rs`): session context & logout, aggregated SQL analytics, categories, minimal-PII customers, theme lifecycle, app status, and admin webhook management/redrive.
- **P4-04** enhanced Storefront discovery & SEO contracts without rewriting core commerce engines:
  - `GET /api/v1/storefront/products`: server-side `category` / `category_handle` filter, LIKE-escaped `q` search across title/handle/active SKU, deterministic `sort` (`newest`, `title_asc`, `price_asc`, `price_desc`), bounded cursor pagination, merchandising projection (`media`, `options`, `seo_*`), digital `track_inventory = false` sellability, and authoritative `PricingEngine` display-price overlay.
  - `GET /api/v1/storefront/orders/lookup`: prefers `X-Ferqora-Guest-Order-Token` header (keeping raw guest tokens out of URLs and access logs, with backward-compatible `?token=` fallback) + per-order rate limiting.
  - `GET /api/v1/storefront/sitemap.xml`: store-scoped XML sitemap of active published products and active categories (strictly excluding drafts).
  - Additive projections: `CartLineView` (`requires_shipping`, `product_handle`) and `CheckoutSessionView` (`tax_inclusive`).

### 2.3 Reconciliation of 111 Implemented OpenAPI Operations vs. 109 `@ferqora/sdk` Client Methods

Of the **111** implemented `/api/v1/*` operations in `specs/openapi-v1.yaml`:
- **109** operations are client-callable Storefront, Admin, or Integration endpoints and have a 1:1 strongly typed method on `FerqoraClient` in `packages/sdk-ts` (consumed directly by `apps/admin` and `apps/storefront`), plus `storefrontGetActiveThemeWithCache` for conditional `If-None-Match` / `304 Not Modified` ETag caching.
- **2** operations are **inbound payment-provider webhook receivers** invoked directly by external payment gateways (using raw-byte `Stripe-Signature` HMAC-SHA256 headers) and are intentionally excluded from client SDK calls:
  1. `POST /api/v1/integrations/payments/stripe/webhook` (`integrationStripeWebhook`)
  2. `POST /api/v1/storefront/webhooks/payments/{provider}` (`storefrontPaymentWebhook`)

---

## 3. Error Envelope, Idempotency & Pagination Standards

### 3.1 Structured Error Envelope (`ApiErrorEnvelope`)

Every non-2xx error — including unknown routes via Axum `.fallback(handle_not_found_fallback)` (`404 ROUTE_NOT_FOUND`) — returns a uniform JSON envelope and echoes `X-Request-Id` and `X-Correlation-Id`:

```json
{
  "code": "ROUTE_NOT_FOUND",
  "message": "Route 'GET /api/v1/does-not-exist' does not exist",
  "request_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

Status mapping:
- `400 Bad Request`: Validation errors (`INVALID_*`, `MISSING_IDEMPOTENCY_KEY`, `INVALID_PAGINATION_LIMIT`)
- `401 Unauthorized`: Missing, malformed, expired, or revoked credentials
- `403 Forbidden`: Missing permission scope, missing `X-Step-Up-Verified`, cross-store access violation, or disallowed CORS origin
- `404 Not Found`: Missing resource in authenticated store scope or unknown route (`ROUTE_NOT_FOUND`)
- `409 Conflict`: Optimistic version mismatch, invalid state transition, duplicate handle/SKU, idempotency payload mismatch, or over-refund / over-fulfillment
- `422 Unprocessable Entity`: Domain invariant violations (`NEGATIVE_INVENTORY_FORBIDDEN`, insufficient stock, expired coupon, unconfigured shipping/tax destination)
- `501 Not Implemented`: Explicitly deferred Phase-4 operations (`OPERATION_SCHEDULED_PHASE_4`)
- `504 Gateway Timeout`: Request exceeded `FERQORA_REQUEST_TIMEOUT_MS`

### 3.2 Idempotency Contract (`Idempotency-Key`)

- Required on all financial, inventory, order, fulfillment, return, refund, product creation, pricing, promotion, shipping, tax, and GDPR erasure mutations.
- Key length: `8..=255` characters.
- Stored in `idempotency_keys` inside the same ACID PostgreSQL transaction as the mutation with a SHA-256 request payload digest.
- **Exact replay** (same store, actor scope, route, key, and payload digest) returns the stored HTTP status and JSON response without re-executing side effects.
- **Key reuse with a different payload** returns `409 IDEMPOTENCY_PAYLOAD_MISMATCH`.

### 3.3 Bounded Pagination

- All list endpoints accept `?limit=<1..=100>` (default `20`, validated via `PaginationLimit::new`).
- Values `< 1` or `> 100` fail fast with `400 INVALID_PAGINATION_LIMIT`.
- All SQL queries enforce deterministic tie-breaking (`ORDER BY <primary_sort>, id ASC/DESC LIMIT $n`).

### 3.4 Integer Minor-Unit Monetary Representation (`Money`)

- All monetary amounts use exact 64-bit signed integers (`amount_minor: int64`) paired with an ISO-4217 3-letter `currency` code (`USD`, `EUR`, `GBP`, `VND`, `JPY`, `SGD`, `KWD`).
- Zero floating-point arithmetic is used anywhere in pricing, promotions, shipping, tax, checkout, orders, payments, or refunds.

---

## 4. Unified 10-Stage Commerce Lifecycle

1. **Catalog & Variants (`ferqora-catalog`):** Store-scoped products, variants, media allowlist (`jpeg/png/webp/avif`, max 20 MiB), typed attributes, and categories.
2. **Advanced Pricing (`ferqora-pricing`):** Deterministic price list resolution by channel, customer group, currency, quantity tier, schedule window, and priority.
3. **Promotions & Coupons (`ferqora-promotion`):** Stacking policies, percentage/fixed/free-shipping rules, deterministic largest-remainder allocation, concurrency-safe coupon reservation & redemption.
4. **Shipping Engine (`ferqora-shipping`):** Zone/method/rate resolution (flat, weight-tiered, price-tiered, free-shipping threshold) with zero silent fallback to zero shipping.
5. **Tax Engine (`ferqora-tax`):** Explicit jurisdiction matching (`country`/`region`/`postal`), multi-component & compound taxes, exclusive vs tax-inclusive extraction, tax-exempt certificates, and shipping tax rules.
6. **Checkout Quote & Confirm (`ferqora-checkout`):** Server-authoritative canonical quote fingerprint (`SHA-256`), multi-location stock allocation & 15-minute reservation holds, atomic order snapshot creation, and single-order 256-bit `guest_lookup_token` issuance (only SHA-256 stored in `orders.guest_lookup_token_sha256`).
7. **Payment Settlement (`ferqora-payment`):** Stripe HMAC webhook ingestion with out-of-order guards and step-up MFA manual confirmation; commits reservations (`reserved -> allocated`) and coupon redemptions; creates `inventory_reconciliation_exceptions` on late-payment stock shortage.
8. **Fulfillment & Shipments (`ferqora-inventory`, `ferqora-orders`):** Partial/full fulfillment orders and shipments (Admin & 3PL Integration API) with idempotent `fulfill_deduct` stock deduction (`on_hand` & `allocated`).
9. **Returns & Restocking (`ferqora-inventory`):** Mandatory receipt + line-level inspection (`unopened`/`resellable` vs `damaged`) before idempotent `return_restock` inventory credit; pro-rata snapshot refund cap.
10. **Bounded Refunds & Audit (`ferqora-payment`, `ferqora-observability`):** Durable multi-stage refund lifecycle (`requested -> processing -> succeeded/failed`), cumulative refund cap against captured amount, transactional `outbox_events` + immutable `audit_events`.

---

## 5. PostgreSQL 16 Migration Chain (`v1` -> `v10`) & 91-Table Schema Inventory

| Version | Migration File | SHA-256 (`.up.sql`) | Purpose & Additive Tables |
|:---:|---|---|---|
| `1` | `0001_initial_schema.up.sql` | `b65d8a44...ee4d5f` | **79 core tables**, composite `(store_id, id)` foreign keys, financial & audit immutability triggers |
| `2` | `0002_phase1_operational_indexes.up.sql` | `f8ea714e...cb54f` | Outbox/DLQ, reservations, API keys, active sessions indexes, `fn_current_store_id()` |
| `3` | `0003_phase2_commerce_vertical_slice.up.sql` | `ee393739...3e6c774` | Guest cart token hash, manual payment evidence fields, checkout vertical slice support |
| `4` | `0004_phase3_advanced_pricing.up.sql` | `e4832b5c...293b` | Adds **`customer_groups`**, **`customer_group_memberships`** (+2 tables = 81); price list priority, promotion stacking, coupon reservations & redemptions |
| `5` | `0005_phase3_advanced_shipping.up.sql` | `9fa50e2d...829c` | Shipping zone postal/region matching, weight/price tiers, order shipping rate breakdown snapshots |
| `6` | `0006_phase3_advanced_tax.up.sql` | `9cec37c6...86e472` | Adds **`tax_registrations`**, **`tax_exemptions`** (+2 tables = 83); hierarchical tax zones, compound tax rules, order tax line snapshots |
| `7` | `0007_phase3_advanced_inventory.up.sql` | `4e3a8d52...02508` | Adds **`shipment_lines`**, **`cycle_counts`**, **`cycle_count_lines`**, **`inventory_reconciliation_exceptions`** (+4 tables = 87); multi-location capabilities, return inspections |
| `8` | `0008_phase3_unified_commerce_calculation.up.sql` | `e34c6d90...3875f38` | `checkout_sessions.tax_inclusive` column & tax-inclusive/exclusive grand-total `CHECK` alignment with `orders` |
| `9` | `0009_phase4_admin_auth_mfa_bootstrap.up.sql` | `1d1f9607...8ed5454` | Adds **`mfa_recovery_codes`**, **`admin_auth_challenges`**, **`platform_bootstrap_state`** (+3 tables = 90); password hash version & lockout fields on `users`; TOTP replay & key-version fields on `mfa_factors`; session rotation & activity fields on `sessions` |
| `10` | `0010_phase4_themes_apps_webhooks.up.sql` | `9c98bb6a...4356cde` | Adds **`webhook_deliveries`** (+1 table = **91 total base tables**); `FQMF2` encryption format tracking on `mfa_factors`; `installed_app_id` binding on `api_keys`; versioned theme metadata & single-published partial unique index on `theme_instances`; extension manifest & lifecycle columns on `installed_apps`; dual-secret rotation columns on `webhook_subscriptions`; delivery attempt diagnostics on `webhook_delivery_attempts` |

### 5.1 Authoritative Domain Ownership of All 91 PostgreSQL Base Tables

| Layer & Owning Crate | Owned PostgreSQL Tables (`91` Total) | Store Scope & Immutability Policy |
|---|---|---|
| **L0 `ferqora-foundation`** (4) | `schema_version`, `currencies`, `locales`, `idempotency_keys` | Global reference tables (`schema_version`, `currencies`, `locales`); store-scoped `(store_id, actor_scope, route_key, idempotency_key)` on `idempotency_keys` |
| **L0 `ferqora-observability`** (2) | `audit_events`, `jobs` | `audit_events` is append-only (`trg_audit_events_immutable` blocks `UPDATE`/`DELETE`) |
| **L1 `ferqora-store`** (5) | `stores`, `store_settings`, `sales_channels`, `storefront_domains`, `exchange_rate_snapshots` | Tenant root (`stores.id`); all child tables carry `store_id` FK |
| **L1 `ferqora-identity`** (10) | `users`, `sessions`, `roles`, `role_permissions`, `staff_memberships`, `mfa_factors`, `mfa_recovery_codes`, `admin_auth_challenges`, `platform_bootstrap_state`, `api_keys` | Digest-only credential storage (`token_hash`, `challenge_hash`, `code_hash`, `key_sha256`, `password_hash` PBKDF2 `v=3` 600k); `FQMF2` RFC 8439 ChaCha20-Poly1305 AEAD for `mfa_factors.secret_ciphertext` |
| **L2 `ferqora-customer`** (5) | `customers`, `customer_addresses`, `customer_consents`, `customer_groups`, `customer_group_memberships` | Store-scoped `(store_id, id)`; GDPR anonymization scrubs PII in `customers` and deletes `customer_addresses` |
| **L2 `ferqora-catalog`** (9) | `products`, `product_variants`, `product_options`, `variant_option_values`, `categories`, `product_categories`, `product_media`, `attribute_definitions`, `attribute_values` | Composite `(store_id, id)` FKs; optimistic concurrency `version` on `products` |
| **L2 `ferqora-pricing`** (3) | `price_lists`, `prices`, `price_rules` | Store-scoped `(store_id, id)` FKs; `amount_minor >= 0` `CHECK` constraints |
| **L2 `ferqora-promotion`** (4) | `promotions`, `promotion_rules`, `coupon_codes`, `coupon_redemptions` | Store-scoped `(store_id, id)` FKs; atomic redemption counters & reservation status |
| **L2 `ferqora-shipping`** (3) | `shipping_zones`, `shipping_methods`, `shipping_rates` | Store-scoped `(store_id, id)` FKs; optimistic concurrency `version` |
| **L2 `ferqora-tax`** (4) | `tax_zones`, `tax_rules`, `tax_registrations`, `tax_exemptions` | Store-scoped `(store_id, id)` FKs; `tax_identifier_sha256` hashed PII |
| **L2 `ferqora-inventory`** (8) | `inventory_locations`, `inventory_items`, `inventory_balances`, `inventory_reservations`, `inventory_movements`, `inventory_reconciliation_exceptions`, `cycle_counts`, `cycle_count_lines` | `inventory_movements` is append-only (`trg_inventory_movements_immutable`); `inventory_balances` enforces `allow_backorder OR (on_hand - reserved - allocated >= 0)` |
| **L2 `ferqora-content`** (5) | `pages`, `menus`, `redirects`, `theme_instances`, `theme_settings` | Store-scoped `(store_id, id)`; XSS-validated theme configurations & partial unique published theme per store |
| **L2 `ferqora-extension`** (6) | `installed_apps`, `app_grants`, `webhook_subscriptions`, `outbox_events`, `webhook_deliveries`, `webhook_delivery_attempts` | Transactional outbox (`FOR UPDATE SKIP LOCKED`), `FQMF2`-encrypted signing secrets, durable SSRF-safe DNS-pinned webhook delivery, exponential backoff & DLQ |
| **L3 `ferqora-cart`** (3) | `carts`, `cart_lines`, `cart_adjustments` | Store-scoped `(store_id, id)`; guest access guarded by `access_token_sha256` |
| **L3 `ferqora-payment`** (5) | `payment_intents`, `payment_attempts`, `payment_transactions`, `payment_refunds`, `provider_webhook_events` | `payment_transactions` is append-only (`trg_payment_transactions_immutable`); `trg_payment_refunds_ceiling` enforces cumulative refund cap |
| **L3 `ferqora-orders`** (14) | `orders`, `order_lines`, `order_tax_lines`, `order_shipping_lines`, `order_discounts`, `order_addresses`, `order_status_events`, `order_adjustments`, `fulfillments`, `fulfillment_lines`, `shipments`, `shipment_lines`, `returns`, `return_lines` | `order_lines` is append-only (`trg_order_lines_immutable`); `orders` enforces `CHECK` on exclusive/inclusive financial conservation; `fn_enforce_return_quantity_cap` blocks over-returns |
| **L4 `ferqora-checkout`** (1) | `checkout_sessions` | Store-scoped `(store_id, id)`; enforces `quote_fingerprint` and inclusive/exclusive total `CHECK` |

### Key Database Guarantees
- **Checksum Protection:** `MigrationRunner::run_pending_migrations` verifies SHA-256 digests of every applied version in `schema_version` and aborts with `MIGRATION_CHECKSUM_MISMATCH` if any historical migration was modified.
- **Composite Tenant Isolation:** Store-owned child tables reference parent tables via composite `(store_id, <parent_id>)` foreign keys, making cross-store foreign references impossible at the database layer.
- **Append-Only Immutability Triggers:** `order_lines`, `inventory_movements`, `audit_events`, and `payment_transactions` reject `UPDATE` and `DELETE` via PostgreSQL triggers.

### Safe Upgrade Procedure (`v7` -> `v8` or Fresh `v1` -> `v8`)

```bash
# Always back up before upgrading a persistent database
pg_dump "$DATABASE_URL" --format=custom --file="ferqora_backup_$(date +%Y%m%d_%H%M%S).dump"

# Forward-only startup migration (applied automatically when FERQORA_RUN_MIGRATIONS_ON_STARTUP=true)
DATABASE_URL="postgres://ferqora:REPLACE_ME@localhost:5432/ferqora" \
FERQORA_ENV=staging \
FERQORA_MASTER_KEY="REPLACE_WITH_32_PLUS_CHAR_SECRET" \
FERQORA_SESSION_SECRET="REPLACE_WITH_32_PLUS_CHAR_SECRET" \
cargo run --bin ferqora-api
```

---

## 6. TypeScript SDK (`@ferqora/sdk`) Usage Examples

```ts
import { FerqoraClient, FerqoraApiError } from '@ferqora/sdk';

// 1. Storefront client (publishable key + guest cart capability token)
const storefront = new FerqoraClient({
  baseUrl: 'https://api.example.com/api/v1',
  publishableKey: process.env.FERQORA_PUBLISHABLE_KEY,
});

const { items: categories } = await storefront.listCategories({ limit: 20 });
const cart = await storefront.createCart('USD', 'en-US');
await storefront.addCartLine(cart.id, variantId, 2, cart.cart_token ?? undefined);

const quote = await storefront.quoteCheckout(
  { cart_id: cart.id, customer_email: 'buyer@example.com', shipping_address: address },
  cart.cart_token ?? undefined
);
const confirmed = await storefront.confirmCheckout(
  quote.id,
  crypto.randomUUID(),
  { quote_fingerprint: quote.quote_fingerprint, payment_provider: 'stripe_v1' },
  cart.cart_token ?? undefined
);

// Guest single-order lookup using the one-time token returned at confirmation
if (confirmed.guest_lookup_token) {
  const order = await storefront.lookupGuestOrder(
    confirmed.order_number,
    confirmed.guest_lookup_token
  );
  console.log(order.order_status, order.total);
}

// 2. Scoped ERP/WMS Integration client
const erp = new FerqoraClient({
  baseUrl: 'https://api.example.com/api/v1',
  bearerToken: process.env.FERQORA_INTEGRATION_KEY,
});

try {
  const synced = await erp.integrationSyncInventoryBalance(crypto.randomUUID(), {
    sku: 'TEE-BLK-M',
    location_code: 'default-wh',
    on_hand: 120,
    reason: 'Nightly ERP warehouse count sync',
  });
  console.log('Available to sell:', synced.available_to_sell);
} catch (err) {
  if (err instanceof FerqoraApiError) {
    console.error(err.status, err.error.code, err.error.request_id);
  }
}
```

---

## 7. Local Verification Commands

```bash
export DATABASE_URL="postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test"

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo +1.89.0 check --workspace --all-targets
cargo test --workspace -- --test-threads=1

python3 tests/contract/validate_openapi.py
node --check packages/sdk-ts/dist/index.js
node --test packages/sdk-ts/test/contract.test.mjs
```
