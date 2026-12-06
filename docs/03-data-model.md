# 03 — Domain Data Model, Database Constraints & Concurrency Safety (Milestone 0D)

**Document ID:** `FERQORA-P0-03`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `VALIDATED ON POSTGRESQL 16.14 (79 Tables, 130 Foreign Keys, 16 Triggers)`

---

## 1. Schema Engineering Principles

1. **PostgreSQL 16+ System of Record:** Uses UUID primary keys (`gen_random_uuid()`), `timestamptz` (UTC), strict `CHECK` constraints, and zero EAV tables for core commerce fields.
2. **Composite Foreign Keys for Structural Store Isolation (`(store_id, id)`):**
   - Every store-owned parent table (`sales_channels`, `customers`, `categories`, `products`, `product_variants`, `price_lists`, `inventory_locations`, `inventory_items`, `inventory_balances`, `carts`, `checkout_sessions`, `orders`, `order_lines`, `payment_intents`, `fulfillments`, `returns`, `installed_apps`, `outbox_events`) declares `UNIQUE (store_id, id)`.
   - Every child table references `FOREIGN KEY (store_id, <parent>_id) REFERENCES <parent>(store_id, id)`.
   - **Security Result:** It is mathematically impossible at the database constraint layer to link a `product_variant` or `cart` belonging to `Store B` into an `order`, `cart_line`, or `payment_intent` of `Store A`.
3. **Integer Minor-Unit Money (`bigint`) + Currency Metadata (`currencies`):**
   - Every monetary column is stored as `bigint` (`*_minor`) paired with a 3-letter ISO 4217 `currency` referencing `currencies(code)` (`minor_unit IN (0, 2, 3)`).
   - Exchange rates are stored as scaled integers (`rate_scaled_1e8 bigint`) in `exchange_rate_snapshots`.
   - Tax rates and percentage discounts are stored as integer basis points (`rate_bps integer`, where `10000 bps = 100.00%`).

---

## 2. Complete 79-Table Domain Inventory

| Domain (`Crate`) | Production Tables (`db/migrations/0001_initial_schema.up.sql`) | Key Constraints & Triggers |
|---|---|---|
| **0. Foundation** (`ferqora-foundation`) | `currencies`, `schema_version`, `idempotency_keys` | `minor_unit IN (0,2,3)`; `UNIQUE (store_id, principal_scope, route, key)` |
| **1. Store & Channels** (`ferqora-store`) | `stores`, `locales`, `sales_channels`, `storefront_domains`, `store_settings` | `UNIQUE (store_id, code)`, composite `(store_id, channel_id)` FKs |
| **2. Identity & RBAC** (`ferqora-identity`) | `users`, `mfa_factors`, `roles`, `role_permissions`, `staff_memberships`, `sessions`, `api_keys` | Lowercase email check, hashed session/API tokens (`token_sha256`), step-up auth timestamp |
| **3. Customers** (`ferqora-customer`) | `customers`, `customer_addresses`, `customer_consents` | `UNIQUE (store_id, email)`, GDPR anonymization fields (`status = 'anonymized'`, `anonymized_at`) |
| **4. Catalog & PIM** (`ferqora-catalog`) | `categories`, `products`, `product_categories`, `product_options`, `product_variants`, `variant_option_values`, `product_media`, `attribute_definitions`, `attribute_values` | `UNIQUE (store_id, handle)`, `UNIQUE (store_id, sku)`, trigram GIN search index on `products.title`, MIME & 20 MB cap on `product_media` |
| **5. Pricing** (`ferqora-pricing`) | `price_lists`, `prices`, `price_rules`, `exchange_rate_snapshots` | `amount_minor >= 0`, `compare_at_amount_minor >= amount_minor`, tiered `min_quantity` uniqueness |
| **6. Inventory** (`ferqora-inventory`) | `inventory_locations`, `inventory_items`, `inventory_balances`, `inventory_reservations`, `inventory_movements` | `CHECK (allow_backorder OR (on_hand - reserved - allocated >= 0))`; append-only trigger on `inventory_movements` |
| **7. Shipping & Tax** (`ferqora-shipping`, `ferqora-tax`) | `shipping_zones`, `shipping_methods`, `shipping_rates`, `tax_zones`, `tax_rules` | `rate_bps BETWEEN 0 AND 10000`, weight/subtotal range checks |
| **8. Promotions** (`ferqora-promotion`) | `promotions`, `promotion_rules`, `coupon_codes`, `coupon_redemptions` | `CHECK (max_uses IS NULL OR current_uses <= max_uses)`, `UNIQUE (order_id)` on `coupon_redemptions` |
| **9. Cart & Checkout** (`ferqora-cart`, `ferqora-checkout`) | `carts`, `cart_lines`, `cart_adjustments`, `checkout_sessions` | `CHECK (total_minor = subtotal_minor + tax_minor + shipping_minor - discount_minor)`, `quote_fingerprint` |
| **10. Orders** (`ferqora-orders`) | `orders`, `order_lines`, `order_tax_lines`, `order_shipping_lines`, `order_discounts`, `order_addresses`, `order_status_events`, `order_adjustments` | Tax-inclusive/exclusive total invariant; `trg_order_lines_immutable` blocks UPDATE/DELETE on placed lines |
| **11. Payments & Refunds** (`ferqora-payment`) | `payment_intents`, `payment_attempts`, `payment_transactions`, `payment_refunds`, `provider_webhook_events` | `trg_payment_refunds_ceiling` locks parent `payment_intents` row & blocks over-refunds; unique `(provider, provider_account_ref, provider_event_id)` |
| **12. Fulfillment & Returns** (`ferqora-orders`) | `fulfillments`, `fulfillment_lines`, `shipments`, `returns`, `return_lines` | `trg_fulfillment_lines_cap` & `trg_return_lines_cap` prevent over-shipping or over-returning |
| **13. Content & Themes** (`ferqora-content`) | `pages`, `menus`, `redirects`, `theme_instances`, `theme_settings` | Loop-free redirect check (`source_path <> target_path`), revisioned theme settings |
| **14. Extensions & Ops** (`ferqora-extension`, `ferqora-observability`) | `installed_apps`, `app_grants`, `webhook_subscriptions`, `outbox_events`, `webhook_delivery_attempts`, `jobs`, `audit_events` | HTTPS-only webhook targets, `trg_audit_events_immutable` prevents tampering with audit trail |

---

## 3. Entity-Relationship Diagram (Core Transactional Spine)

```mermaid
erDiagram
  STORES ||--o{ SALES_CHANNELS : "owns (store_id, id)"
  STORES ||--o{ PRODUCTS : "owns (store_id, id)"
  PRODUCTS ||--o{ PRODUCT_VARIANTS : "has variants"
  PRODUCT_VARIANTS ||--o{ PRICES : "priced in"
  PRODUCT_VARIANTS ||--|| INVENTORY_ITEMS : "tracked by"
  INVENTORY_ITEMS ||--o{ INVENTORY_BALANCES : "stocked at"
  INVENTORY_LOCATIONS ||--o{ INVENTORY_BALANCES : "holds"
  INVENTORY_BALANCES ||--o{ INVENTORY_RESERVATIONS : "reserves"
  INVENTORY_BALANCES ||--o{ INVENTORY_MOVEMENTS : "ledger"
  CARTS ||--o{ CART_LINES : "contains"
  CARTS ||--o| CHECKOUT_SESSIONS : "initiates"
  CHECKOUT_SESSIONS ||--o| ORDERS : "commits to"
  ORDERS ||--o{ ORDER_LINES : "freezes snapshot"
  ORDERS ||--o{ ORDER_TAX_LINES : "freezes taxes"
  ORDERS ||--o{ PAYMENT_INTENTS : "paid via"
  PAYMENT_INTENTS ||--o{ PAYMENT_ATTEMPTS : "attempts"
  PAYMENT_INTENTS ||--o{ PAYMENT_TRANSACTIONS : "immutable ledger"
  PAYMENT_INTENTS ||--o{ PAYMENT_REFUNDS : "bounded refunds"
  ORDERS ||--o{ FULFILLMENTS : "fulfilled by"
  FULFILLMENTS ||--o{ FULFILLMENT_LINES : "ships lines"
  ORDERS ||--o{ RETURNS : "returned via"
  RETURNS ||--o{ RETURN_LINES : "returns lines"
```

---

## 4. Database-Level Triggers & Concurrency Locks

| Trigger Name | Target Table(s) | Concurrency & Integrity Guarantee |
|---|---|---|
| `trg_audit_events_immutable` | `audit_events` | Rejects `UPDATE` and `DELETE` (`IMMUTABLE_LEDGER_VIOLATION`). |
| `trg_payment_transactions_immutable` | `payment_transactions` | Rejects `UPDATE` and `DELETE` (`IMMUTABLE_LEDGER_VIOLATION`). |
| `trg_inventory_movements_immutable` | `inventory_movements` | Rejects `UPDATE` and `DELETE` (`IMMUTABLE_LEDGER_VIOLATION`). |
| `trg_order_status_events_immutable` | `order_status_events` | Rejects `UPDATE` and `DELETE` (`IMMUTABLE_LEDGER_VIOLATION`). |
| `trg_order_lines_immutable` | `order_lines` | Rejects `UPDATE` and `DELETE` on placed order lines (`ORDER_SNAPSHOT_IMMUTABLE`). |
| `trg_payment_refunds_ceiling` | `payment_refunds` | Executes `SELECT ... FROM payment_intents WHERE id = NEW.payment_intent_id FOR UPDATE`, serializing concurrent refund requests, verifying currency parity, and enforcing `SUM(active_and_succeeded_refunds) <= captured_amount_minor`. |
| `trg_fulfillment_lines_cap` | `fulfillment_lines` | Locks `order_lines` row `FOR UPDATE` and enforces `SUM(non_cancelled_fulfillment_lines.quantity) <= order_lines.quantity`. |
| `trg_return_lines_cap` | `return_lines` | Locks `order_lines` row `FOR UPDATE` and enforces `SUM(non_rejected_return_lines.quantity) <= SUM(shipped_fulfillment_lines.quantity)`. |

---

## 5. Zero-Downtime Migration & Expand/Contract Strategy

1. **Paired Up/Down Migrations:** Every migration in `db/migrations/` ships with a verified `.up.sql` and `.down.sql`, tested in CI via `up -> down -> up` smoke verification on disposable PostgreSQL 16+.
2. **Expand-Then-Contract Rule for Rolling Upgrades:**
   - **Phase A (Expand):** Add nullable columns, new tables, or `CREATE INDEX CONCURRENTLY` (for post-initial large tables). Never rename or drop a column read by the currently running `ferqora-api` version in the same release.
   - **Phase B (Backfill & Dual-Write):** Backfill data in batched idempotent transactions (`LIMIT 5000`); update application code to read/write the new column.
   - **Phase C (Contract):** Validate constraints with `ALTER TABLE ... ADD CONSTRAINT ... NOT VALID` followed by `VALIDATE CONSTRAINT` (which acquires only a `SHARE UPDATE EXCLUSIVE` lock, avoiding full table read/write stalls), then remove deprecated columns in the subsequent minor release.
3. **Pre-Migration Backup Gate:** `ferqora-api migrate` verifies that a recent logical/physical backup exists (or creates a snapshot marker) before applying schema changes in production mode.
