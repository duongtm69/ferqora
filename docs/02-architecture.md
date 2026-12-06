# 02 — System Architecture & Domain Module Boundaries (Milestone 0C)

**Document ID:** `FERQORA-P0-02`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `APPROVED FOR PHASE 1 IMPLEMENTATION (Milestone 0C PASS)`

---

## 1. Core Architectural Pattern: Rust Modular Monolith

FERQORA is built as a **strictly modular monolith in Rust** (`Axum` HTTP server + `Tokio` async runtime + `SQLx` compile-time/type-checked PostgreSQL queries), paired with an independent **Rust Worker binary** (`apps/worker`) that processes the transactional outbox, reservation expirations, and webhook deliveries.

```mermaid
flowchart TB
  subgraph Clients["Client Layer"]
    CB["Customer Browser"]
    MB["Merchant Staff Browser"]
    EXT["External Apps / ERP / Webhooks"]
  end

  subgraph Edge["Frontend & Edge"]
    SF["Next.js Reference Storefront (apps/storefront)"]
    AD["React + Vite Merchant Admin (apps/admin)"]
  end

  subgraph Core["FERQORA Rust Commerce Core"]
    API["Axum HTTP API Server (apps/api)<br/>/api/v1/storefront | /api/v1/admin | /api/v1/integrations"]
    WORK["Rust Background Worker (apps/worker)<br/>Outbox Relay | Reservation Expiry | Reconciliation"]
  end

  subgraph Domains["17 Domain Crates (Compile-Time Enforced DAG)"]
    FND["ferqora-foundation & ferqora-observability"]
    ID["ferqora-identity & ferqora-store"]
    CAT["ferqora-catalog | ferqora-pricing | ferqora-inventory"]
    TX["ferqora-cart | ferqora-checkout | ferqora-payment | ferqora-orders"]
    OPS["ferqora-shipping | ferqora-tax | ferqora-promotion | ferqora-customer | ferqora-content | ferqora-extension"]
  end

  subgraph Storage["Persistence & Optional Adapters"]
    PG[("PostgreSQL 16+ (System of Record)<br/>ACID Transactions + Outbox + Row Locks")]
    OBJ[("S3-Compatible Object Storage<br/>Media & Backups")]
    CACHE[("Valkey / Redis (Optional)<br/>Rate Limits & Read Cache")]
    PROV["External Payment / Tax / Shipping Providers<br/>(Stripe, Manual, Regional Gateways)"]
  end

  CB --> SF
  MB --> AD
  SF --> API
  AD --> API
  EXT <-->|"Scoped OAuth/Bearer + HMAC Webhooks"| API
  WORK -->|"Signed Webhook Delivery"| EXT
  API --> Domains
  WORK --> Domains
  Domains --> PG
  Domains --> OBJ
  Domains -.optional.-> CACHE
  Domains -->|"Idempotent Provider Calls"| PROV
  PROV -->|"Signed Webhooks"| API
```

---

## 2. Strict Domain Module Boundaries & Ownership Matrix (17 Crates)

To prevent the "big ball of mud" common in legacy monoliths, FERQORA enforces **compile-time crate boundaries** via Cargo workspace dependency rules and **table ownership contracts**:
1. **Single-Owner Table Rule:** Every PostgreSQL table is owned by exactly one domain crate. No other crate may execute `INSERT`, `UPDATE`, or `DELETE` against that table directly.
2. **Acyclic Dependency Graph (DAG):** Crates are stratified into 5 strict layers (`L0` through `L4`). Higher layers may depend on lower layers; cyclic dependencies are impossible in Cargo and lateral dependencies within the same layer must go through higher-level orchestrators (`ferqora-checkout` or `apps/api`).
3. **Cross-Domain Coordination via Orchestrators & Outbox:** Multi-domain atomic workflows (such as Checkout Confirm or Order Fulfillment) pass a shared `&mut sqlx::Transaction<'_, sqlx::Postgres>` through domain repository ports inside an explicit orchestrator crate (`ferqora-checkout`, `ferqora-orders`), emitting durable `outbox_events` in the same ACID commit.

### 2.1 Complete 17-Crate Boundary Matrix

| Crate Name | Layer | Owned PostgreSQL Tables | Public Trait Ports / Services | Allowed Crate Dependencies | Emitted Domain Events |
|---|---|---|---|---|---|
| `ferqora-foundation` | **L0** | `currencies`, `schema_migrations`, `idempotency_keys` | `Money`, `CurrencyCode`, `StoreId`, `EntityId<T>`, `Clock`, `AppError`, `IdempotencyStorePort`, `CursorPage` | *(None — zero internal dependencies)* | *(None)* |
| `ferqora-observability` | **L0** | `audit_events`, `jobs` | `AuditLoggerPort`, `TelemetrySpan`, `RedactedLog`, `HealthCheckPort` | `ferqora-foundation` | `audit.recorded.v1` |
| `ferqora-store` | **L1** | `stores`, `sales_channels`, `storefront_domains`, `store_settings`, `locales` | `StoreScopeGuard`, `StoreRepositoryPort`, `ChannelResolverPort` | `L0` | `store.updated.v1`, `channel.updated.v1` |
| `ferqora-identity` | **L1** | `users`, `sessions`, `roles`, `role_permissions`, `staff_memberships`, `mfa_factors`, `api_keys` | `AuthServicePort`, `RbacPolicyEnforcer`, `StepUpVerifierPort`, `MfaTotpVerifier` | `L0`, `ferqora-store` | `auth.login.v1`, `auth.mfa_enrolled.v1`, `rbac.role_changed.v1` |
| `ferqora-customer` | **L2** | `customers`, `customer_addresses`, `customer_consents` | `CustomerServicePort`, `PrivacyErasurePort` | `L0`, `ferqora-store`, `ferqora-identity` | `customer.created.v1`, `customer.anonymized.v1` |
| `ferqora-catalog` | **L2** | `products`, `product_variants`, `product_options`, `variant_option_values`, `categories`, `product_categories`, `product_media`, `attribute_definitions`, `attribute_values` | `CatalogReadPort`, `CatalogWritePort`, `MediaStoragePort` | `L0`, `ferqora-store` | `product.published.v1`, `product.archived.v1`, `variant.updated.v1` |
| `ferqora-pricing` | **L2** | `price_lists`, `prices`, `price_rules`, `exchange_rate_snapshots` | `PricingEnginePort`, `PriceQuoteResolver` | `L0`, `ferqora-store`, `ferqora-catalog` | `price.updated.v1` |
| `ferqora-inventory` | **L2** | `inventory_locations`, `inventory_items`, `inventory_balances`, `inventory_reservations`, `inventory_movements` | `InventoryReservationPort`, `StockAllocationPort`, `InventoryLedgerPort` | `L0`, `ferqora-store`, `ferqora-catalog` | `inventory.reserved.v1`, `inventory.committed.v1`, `inventory.released.v1`, `inventory.low_stock.v1` |
| `ferqora-shipping` | **L2** | `shipping_zones`, `shipping_methods`, `shipping_rates` | `ShippingRateCalculatorPort`, `CarrierLabelAdapterPort` | `L0`, `ferqora-store`, `ferqora-catalog` | `shipping.rates_quoted.v1` |
| `ferqora-tax` | **L2** | `tax_zones`, `tax_rules` | `TaxCalculationPort`, `TaxProviderAdapterPort` | `L0`, `ferqora-store`, `ferqora-catalog`, `ferqora-shipping` | `tax.calculated.v1` |
| `ferqora-promotion` | **L2** | `promotions`, `promotion_rules`, `coupon_codes`, `coupon_redemptions` | `PromotionEvaluatorPort`, `CouponRedemptionPort` | `L0`, `ferqora-store`, `ferqora-catalog`, `ferqora-customer` | `coupon.redeemed.v1`, `coupon.released.v1` |
| `ferqora-content` | **L2** | `pages`, `menus`, `redirects`, `theme_instances`, `theme_settings` | `ThemeConfigPort`, `ContentRenderPort`, `HtmlSanitizerPort` | `L0`, `ferqora-store` | `theme.published.v1`, `page.published.v1` |
| `ferqora-extension` | **L2** | `installed_apps`, `app_grants`, `webhook_subscriptions`, `outbox_events`, `webhook_delivery_attempts` | `OutboxPublisherPort`, `WebhookDispatcherPort`, `AppCapabilityVerifier` | `L0`, `ferqora-store`, `ferqora-identity` | `app.installed.v1`, `app.revoked.v1` |
| `ferqora-cart` | **L3** | `carts`, `cart_lines`, `cart_adjustments` | `CartServicePort`, `CartQuoteBuilder` | `L0`, `L1`, `ferqora-catalog`, `ferqora-pricing`, `ferqora-promotion`, `ferqora-customer` | `cart.updated.v1`, `cart.converted.v1` |
| `ferqora-payment` | **L3** | `payment_intents`, `payment_attempts`, `payment_transactions`, `payment_refunds`, `provider_webhook_events` | `PaymentOrchestratorPort`, `PaymentProviderPort` (Stripe, Manual), `WebhookVerifierPort`, `RefundLedgerPort` | `L0`, `L1`, `ferqora-inventory`, `ferqora-extension` | `payment.authorized.v1`, `payment.captured.v1`, `payment.failed.v1`, `refund.succeeded.v1`, `refund.failed.v1` |
| `ferqora-orders` | **L3** | `orders`, `order_lines`, `order_tax_lines`, `order_shipping_lines`, `order_discounts`, `order_addresses`, `order_status_events`, `order_adjustments`, `fulfillments`, `fulfillment_lines`, `shipments`, `returns`, `return_lines` | `OrderPlacementPort`, `OrderLifecyclePort`, `FulfillmentServicePort`, `ReturnServicePort` | `L0`, `L1`, `ferqora-inventory`, `ferqora-payment`, `ferqora-shipping`, `ferqora-tax`, `ferqora-promotion`, `ferqora-customer`, `ferqora-extension` | `order.placed.v1`, `order.confirmed.v1`, `order.cancelled.v1`, `fulfillment.created.v1`, `fulfillment.shipped.v1`, `return.requested.v1`, `return.received.v1` |
| `ferqora-checkout` | **L4** | `checkout_sessions` | `CheckoutWorkflowOrchestrator` | `L0`, `L1`, `ferqora-cart`, `ferqora-inventory`, `ferqora-pricing`, `ferqora-shipping`, `ferqora-tax`, `ferqora-promotion`, `ferqora-payment`, `ferqora-orders`, `ferqora-extension` | `checkout.quoted.v1`, `checkout.completed.v1`, `checkout.expired.v1` |

---

## 3. End-to-End Checkout Commit & Payment Sequence

```mermaid
sequenceDiagram
  autonumber
  actor Cust as Customer Browser
  participant SF as Storefront / API (/v1/storefront)
  participant CO as ferqora-checkout
  participant INV as ferqora-inventory
  participant ORD as ferqora-orders
  participant PAY as ferqora-payment
  participant PG as PostgreSQL 16 (ACID)
  participant STR as Payment Provider (Stripe)
  participant WRK as ferqora-worker

  Cust->>SF: POST /checkouts/{id}/confirm (Idempotency-Key, quote_fingerprint)
  SF->>CO: confirm_checkout(store_id, checkout_id, idem_key, fingerprint)
  CO->>PG: BEGIN TRANSACTION (READ COMMITTED + Explicit Row Locks)
  CO->>PG: INSERT/SELECT idempotency_keys(store_id, principal, route, key) FOR UPDATE
  alt Idempotency-Key already completed with same request_sha256
    PG-->>CO: Stored response JSON
    CO-->>Cust: 200/202 Replay Response (Zero side effects)
  else Idempotency-Key exists with different request_sha256
    CO-->>Cust: 409 Conflict (IDEMPOTENCY_PAYLOAD_MISMATCH)
  else Fresh request
    CO->>PG: Lock checkout_sessions & carts FOR UPDATE; verify version & quote_fingerprint
    CO->>INV: reserve_inventory_deterministic(tx, sorted_lines, ttl=15m)
    INV->>PG: SELECT ... FROM inventory_balances WHERE (variant_id, location_id) IN (...) ORDER BY variant_id, location_id FOR UPDATE
    INV->>PG: Verify (on_hand - reserved - allocated >= qty) OR allow_backorder; UPDATE reserved += qty; INSERT inventory_reservations(HELD)
    CO->>ORD: create_order_snapshot(tx, immutable_lines, tax_lines, shipping_lines, discounts)
    ORD->>PG: INSERT orders(placed, payment=pending, fulfillment=unfulfilled), order_lines, order_tax_lines
    CO->>PAY: create_payment_intent_draft(tx, order_id, total_minor, currency)
    PAY->>PG: INSERT payment_intents(created), outbox_events(checkout.confirm_requested.v1)
    CO->>PG: UPDATE idempotency_keys SET result_status=202, result_json=...; COMMIT
    CO->>STR: Create/Confirm Provider PaymentIntent (Provider-Idempotency-Key = payment_attempt_id)
    STR-->>Cust: 3DS2 / Hosted Confirmation
    STR->>SF: POST /webhooks/payments/stripe (Stripe-Signature)
    SF->>PAY: process_webhook(raw_body, signature_header)
    PAY->>PG: Verify HMAC + timestamp; INSERT provider_webhook_events ON CONFLICT DO NOTHING
    PAY->>PG: Lock payment_intents & orders FOR UPDATE; INSERT payment_transactions(capture)
    PAY->>INV: commit_reservations(tx, checkout_session_id) -> reserved -= qty, allocated += qty, status = COMMITTED
    PAY->>ORD: transition_order_paid(tx, order_id) -> payment_status = captured, order_status = confirmed
    PAY->>PG: INSERT outbox_events(order.placed.v1, payment.captured.v1); COMMIT
    WRK->>PG: Poll outbox_events FOR UPDATE SKIP LOCKED
    WRK->>Cust: Dispatch order confirmation email & signed app webhooks
  end
```

---

## 4. Transactional & Concurrency Invariants

1. **Deterministic Lock Ordering (Deadlock Freedom):** Whenever a checkout, order, fulfillment, or inventory adjustment touches multiple SKUs or locations, rows in `inventory_balances` and `coupon_codes` MUST be locked in strict ascending lexicographical order of `(variant_id, location_id)` and `coupon_code_id`.
2. **Idempotency Envelope:** Every mutating checkout, payment, refund, and fulfillment endpoint requires `Idempotency-Key`. The tuple `(store_id, principal_scope, route, key)` is uniquely constrained in PostgreSQL. Concurrent duplicate requests block on the `idempotency_keys` row lock until the first transaction commits, then return the exact recorded HTTP status and response payload.
3. **Never Assume Network Timeout = Payment Failure:** If an outbound call to Stripe or another payment gateway times out after the local DB transaction has created a `payment_attempt`, the attempt stays in `PROCESSING` (never auto-cancelled without querying the provider). The background reconciliation worker queries the provider by `payment_attempt_id` before releasing any inventory reservation.
4. **Database-Enforced Financial Ceilings:** Application checks are backed by PostgreSQL triggers so that even a bug in a future service method cannot:
   - Mutate placed `order_lines` financial columns (`unit_amount_minor`, `tax_amount_minor`, `discount_amount_minor`, `total_amount_minor`).
   - Insert or approve a `payment_refunds` record whose cumulative sum for a `payment_intent_id` exceeds `captured_amount_minor`.
   - Modify or delete an `audit_events`, `payment_transactions`, or `inventory_movements` ledger entry.
