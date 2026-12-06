# 01 — Product Requirements Document (PRD) — Finalized Phase 0B

**Document ID:** `FERQORA-P0-01`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `APPROVED FOR PHASE 1 IMPLEMENTATION (Milestone 0B PASS)`

---

## 1. Vision and Positioning

**FERQORA:** *Simple like Shopify. Powerful like Magento. Built with Rust. Open by default.*

FERQORA is an independently implemented, self-hostable, multi-channel e-commerce platform built on a memory-safe, financially rigorous Rust commerce core (`Axum`, `Tokio`, `SQLx`, `PostgreSQL 16+`). It ships out of the box with an operational React Merchant Admin, a production-ready Next.js Starter Storefront, an idempotent Checkout & Inventory Reservation Engine, scoped Webhook/App Extensions, and automated Backup/Restore tooling.

**Core Strategic Rules:**
1. **Self-Hosted Open-Source First:** Complete, production-ready self-hosted Community edition (`V1`) with zero mandatory cloud dependency, zero feature-flag phone-home, and zero artificial transaction limits before building Ferqora Cloud (`Phase 7`).
2. **Modular Monolith First:** Single deployable Rust API binary + single Rust background worker binary backed by PostgreSQL 16+.
3. **Financial Correctness Over Raw Benchmarks:** Every monetary calculation uses integer minor units (`i64`), immutable placement snapshots, deterministic row locking, and database-enforced invariants.
4. **Zero Magento Code Porting:** Clean-room Rust implementation.

---

## 2. Locked V1 Launch Scope, Jurisdictions, and Providers

To satisfy Milestone 0B exit criteria (*"BLOCK if V1 features or jurisdiction unspecified at implementation commitment"*), the following boundaries are locked for V1 (`1.0`):

### 2.1 Target Launch Jurisdictions & Localization (V1)
- **Primary Tier-1 Launch Jurisdictions:**
  1. **United States (`US`):** `USD` (2 decimals), state/local sales tax rules (tax-exclusive pricing default), USPS/UPS/FedEx/flat-rate shipping zones.
  2. **European Union & United Kingdom (`EU`/`UK`):** `EUR` and `GBP` (2 decimals), VAT-inclusive and VAT-exclusive pricing modes, statutory 14-day return window support, GDPR consent & erasure workflows.
  3. **Vietnam (`VN`):** `VND` (0-decimal currency validation target!), VAT-inclusive/exclusive modes, province/ward address structure, English (`en-US`) and Vietnamese (`vi-VN`) first-party admin & storefront localization bundles.
- **Currency Support in Engine:** All ISO 4217 currencies with `0` decimals (e.g., `VND`, `JPY`, `KRW`), `2` decimals (e.g., `USD`, `EUR`, `GBP`, `SGD`), and `3` decimals (e.g., `BHD`, `KWD`, `OMR`, `JOD`) enforced via frozen currency metadata table (`currencies`).

### 2.2 Locked V1 Payment Providers
1. **Stripe Hosted Checkout & PaymentIntents (`stripe_v1`):** First-party compiled Rust adapter supporting 3DS2/SCA redirects (`requires_action`), manual and automatic capture, partial/full refunds, and HMAC-SHA256 webhook verification (`Stripe-Signature`). Zero raw PAN/CVV ever touches FERQORA servers (PCI DSS SAQ-A / SAQ-A-EP posture depending on merchant integration).
2. **Manual / Offline Payment Adapter (`manual_v1`):** First-party compiled Rust adapter for Cash on Delivery (COD), Bank Transfer, and Invoice/Check workflows with explicit admin authorization/mark-as-paid/refund state transitions and audit trail.
3. **Regional Hosted Redirect Specification (`vnpay_momo_spec_v1`):** Standard redirect + signed webhook contract validated in Phase 0 so Vietnam/SEA hosted gateways plug directly into the `PaymentProviderPort` trait without core schema changes.

### 2.3 Locked V1 Tax & Shipping Scope
- **Tax Engine (`ferqora-tax`):**
  - Built-in rule-based tax engine supporting tax zones (country, state/province, postal prefix), product tax classes (`standard`, `reduced`, `zero`, `exempt`), tax-inclusive vs. tax-exclusive catalog prices, and configurable shipping taxation.
  - Pluggable `TaxProviderPort` trait for external tax calculation adapters (e.g., Stripe Tax / TaxJar in V1.1) with deterministic fallback to local tax table rules.
  - All tax line calculations are frozen into `order_tax_lines` at order placement.
- **Shipping Engine (`ferqora-shipping`):**
  - Zone-based shipping methods supporting flat rate, weight-tiered rate, order-subtotal-tiered rate, and free-shipping threshold rules.
  - Fulfillment tracking number + carrier URL recording with customer notification triggers.

### 2.4 Locked V1 Product Types Scope
- **Physical Goods (Full V1 Support):** Multi-option variants (e.g., Size, Color), SKU, barcode/GTIN, weight/dimensions, per-location inventory balances (`on_hand`, `reserved`, `allocated`), backorder toggle, and physical fulfillment workflows.
- **Digital Goods (Basic V1 Support):** `requires_shipping = false` flag on `product_variants` bypasses physical shipping rate selection during checkout and auto-transitions fulfillment upon payment capture; advanced license-key pools and DRM streaming are deferred to V2.

---

## 3. Personas & Jobs-To-Be-Done (JTBD)

| Persona | Primary Job-To-Be-Done | V1 Measurable Acceptance Criterion |
|---|---|---|
| **P1: Independent Merchant** | Launch a branded online store, list products, accept payments, and fulfill orders without writing code. | Completes onboarding wizard + publishes first product + completes test checkout in **<= 25 minutes**. |
| **P2: Commerce Agency / Integrator** | Deploy repeatable client stores, customize themes, and integrate ERP/WMS/local payment gateways via stable APIs. | Deploys full Docker Compose stack in **<= 10 minutes**; generates typed SDK from OpenAPI spec with zero manual patches. |
| **P3: Extension / Theme Developer** | Build out-of-process apps using webhooks & scoped REST tokens, or customize Next.js storefront sections safely. | Registers app via manifest, receives HMAC-signed `order.placed.v1` event within **<= 2 seconds** of checkout commit. |
| **P4: Operations / Finance Manager** | Reconcile payments, process partial refunds/returns, audit staff actions, and verify daily backups. | 100% of captures, refunds, and stock adjustments trace to an immutable `audit_events` and ledger record; zero over-refund possible. |
| **P5: Self-Hosted SysAdmin / Future Cloud SRE** | Operate, upgrade, monitor, back up, and restore FERQORA with predictable resource usage and zero data loss. | Point-in-time / logical restore drill completes in **<= 15 minutes** with verified financial checksum parity. |

---

## 4. End-to-End Critical User Journeys & Acceptance Gates

### Journey A: Installation & Guided Onboarding (`[P0 - V1]`)
1. Operator runs `docker compose up -d` (PostgreSQL 16, `ferqora-api`, `ferqora-worker`, `ferqora-admin`, `ferqora-storefront`, Caddy/Nginx TLS proxy).
2. Startup preflight checks validate database connectivity, migration status, mandatory secret entropy (`FERQORA_MASTER_KEY`, `FERQORA_SESSION_SECRET`), and environment mode (`production` rejects sandbox/mock flags).
3. First-time setup creates the initial `Owner` account with mandatory password policy + TOTP MFA enrollment.
4. **6-Step Onboarding Wizard** configures:
   - Step 1: Store identity, legal name, default locale (`en-US` / `vi-VN`), timezone, and default currency (`USD`, `EUR`, `VND`, etc.).
   - Step 2: Primary warehouse/inventory location (`inventory_locations`).
   - Step 3: Tax regime (inclusive vs. exclusive, base tax zone & rate).
   - Step 4: Shipping zone and baseline shipping methods.
   - Step 5: Payment provider credentials (Stripe live/sandbox keys + webhook secret, or Manual payment mode) with live connectivity check.
   - Step 6: Readiness verification & Storefront activation.
- **Acceptance Gate:** Fresh install, restart, idempotent migration check, and backup/restore pass in clean environment; zero default/demo admin passwords permitted in production.

### Journey B: Catalog, Pricing & Inventory Management (`[P0 - V1]`)
1. Merchant creates product (`draft` -> `active` -> `archived`), defines up to 3 option axes (e.g., Size, Color, Material), generates sellable variants with unique `(store_id, sku)` and `(store_id, handle)`.
2. Merchant uploads media (validated MIME type, magic bytes, max size, stripped EXIF GPS metadata, stored via S3-compatible object storage port).
3. Merchant sets variant prices in minor units per currency/price list and initializes stock `on_hand` at the default location.
- **Acceptance Gate:** Uniqueness constraints enforced at DB level; draft products never appear in Storefront API; inventory adjustments write immutable `inventory_movements` ledger rows with actor & reason code.

### Journey C: Cart & Concurrency-Safe Checkout (`[P0 - V1]`)
1. Customer (guest or authenticated) adds variants to cart, applies optional promo/coupon code, enters shipping/billing address, and selects a shipping method.
2. Server computes authoritative quote (`subtotal_minor`, `discount_minor`, `shipping_minor`, `tax_minor`, `total_minor`) and issues a cryptographic `quote_fingerprint` (SHA-256 over canonicalized line items, quantities, prices, tax, shipping, and currency).
3. Customer submits `POST /api/v1/storefront/checkouts/{id}/confirm` with `Idempotency-Key` and `quote_fingerprint`:
   - If catalog price, stock, or tax changed since quote generation, server returns `409 Conflict` (`QUOTE_STALE`) with updated totals requiring customer acknowledgement.
   - Server locks `inventory_balances` rows in deterministic `ORDER BY variant_id ASC, location_id ASC` (`SELECT ... FOR UPDATE`), verifies `available_to_sell >= quantity`, increments `reserved`, and inserts `inventory_reservations` (`HELD`, TTL 15 minutes).
   - Server atomically persists `orders` snapshot, `order_lines`, `payment_intents`, `idempotency_keys`, and `outbox_events` in a single PostgreSQL ACID transaction.
4. Payment provider completes authorization/capture via client token or redirect + verified webhook (`provider_webhook_events`), transitioning `payment_status` to `authorized`/`captured`, `inventory_reservations` to `COMMITTED`, and `order_status` to `confirmed`.
- **Acceptance Gate:** 100 concurrent checkouts for the last 5 units of stock produce exactly 5 confirmed reservations and 0 oversells; replaying `confirm` with the same `Idempotency-Key` returns the exact same checkout/order response without double-charging or double-reserving.

### Journey D: Order Fulfillment, Returns & Refunds (`[P0 - V1]`)
1. Merchant views Order Detail showing orthogonal status axes: `order_status`, `payment_status`, `fulfillment_status`, and `return_status`.
2. Merchant creates partial or full fulfillment (`fulfillments` + `fulfillment_lines`), decrementing `allocated` and `on_hand` in `inventory_balances` and emitting `fulfillment.created.v1`.
3. If customer requests a refund or return, merchant initiates partial or full refund with `Idempotency-Key` and step-up authentication.
4. Database trigger and service layer lock the parent `payment_intents` row and verify `SUM(existing_active_refunds) + new_refund_minor <= captured_amount_minor`.
- **Acceptance Gate:** Cumulative refunds can never exceed captured amount even under concurrent refund API requests; placed `order_lines` remain immutable (`UPDATE`/`DELETE` blocked by DB trigger).

---

## 5. Complete Functional Priority Catalog (P0 / P1 / P2 / Cloud)

| Priority | Target Release | Included Modules & Capabilities |
|---|---|---|
| **P0 (Mandatory)** | **V1.0 (Community GA)** | Installer/Onboarding; Staff Auth + TOTP MFA + RBAC; Stores & Channels (single storefront default, multi-store schema ready); Catalog (Products, Variants, Options, Categories, Custom Attributes, Media); Pricing (Minor-unit Prices, Price Lists, Tax-inclusive/exclusive); Inventory (Multi-location schema, Balances, Reservations, Movements Ledger); Cart; Server-Authoritative Checkout; Payment Abstraction + Stripe Adapter + Manual Adapter; Orders (Immutable Snapshots, Orthogonal States); Shipping (Zones, Weight/Subtotal/Flat Rates); Tax (Zone/Class Rules + Frozen Snapshots); Customers (Auth, Addresses, Consent/Erasure); Promotions (Coupons & Atomic Redemption Limits); Fulfillment (Partial/Full, Tracking); Refunds & Basic Returns; React Admin UI; Next.js Starter Storefront; REST OpenAPI 3.1 + TypeScript SDK; Out-of-process Webhooks & Scoped Apps; Audit Log; Backup/Restore CLI & Runbook. |
| **P1 (Next)** | **V1.1** | Drag-and-drop Visual Theme Section Editor with draft preview; Multi-location intelligent inventory routing & split shipments; CSV/JSON Bulk Import/Export with async job progress; Advanced Cohort/Funnel Analytics; Gift Cards & Store Credit ledger; Additional Payment & Tax Adapters (Adyen, PayPal, VNPay, Stripe Tax). |
| **P2 (Advanced)** | **V2.0** | Configurable/Bundle/Grouped composite products; Tiered & Customer-Group Contract Pricing; B2B Organizations, Approval Workflows & Quotes; POS Channel Connector; High-fidelity Magento 2 & Shopify Migration ETL with financial reconciliation; Audited WASM Sync Policy Hooks; Optional GraphQL Storefront Read API. |
| **Cloud** | **Phase 7 (Post-1.0)** | Per-tenant isolated deployment & DB provisioning control plane; Automated custom domain TLS; Fleet backup/upgrade orchestration; Ferqora Cloud subscription billing (strictly isolated from merchant checkout funds); Delegated time-bound support access with merchant approval. |

---

## 6. Quality, Security, and Performance KPIs (Release Gates)

| Metric Category | Metric Definition | V1 Target / Gate | Verification Method |
|---|---|---|---|
| **Financial Integrity** | Duplicate payment captures or duplicate orders per `Idempotency-Key` | **0 (Zero tolerance)** | Automated concurrency & replay test suite (`crates/ferqora-poc`). |
| **Financial Integrity** | Over-refund beyond captured amount | **0 (Zero tolerance)** | PostgreSQL trigger + concurrent refund race integration test. |
| **Inventory Integrity** | Negative available-to-sell (`on_hand - reserved - allocated < 0`) on non-backorder SKU | **0 (Zero tolerance)** | 50-way concurrent checkout contention test on live PostgreSQL 16. |
| **API Latency (Read)** | Storefront product/collection read `p95` latency (reference 2 vCPU / 4 GB RAM, 10k SKU dataset) | **<= 150 ms** (uncached PG) / **<= 40 ms** (cached) | `k6` / benchmark harness in Phase 2–5. |
| **API Latency (Write)** | Checkout confirm commit `p95` latency (excluding external payment provider network call) | **<= 350 ms** | `k6` checkout benchmark harness. |
| **Onboarding Speed** | Clean Docker Compose install to first published product & test order | **<= 25 minutes** | End-to-end onboarding verification test. |
| **Recovery (RPO / RTO)** | Reference production PostgreSQL + WAL backup restore | **RPO <= 15 min, RTO <= 2 hours** | Automated restore drill script against disposable PG instance. |
| **Accessibility** | Storefront & Admin keyboard navigation and color contrast | **WCAG 2.2 Level AA (0 critical axe violations)** | Automated Playwright + `axe-core` audit + manual keyboard traversal. |
| **Security Posture** | OWASP ASVS 5.0 Level 2 applicable controls & dependency vulnerabilities | **0 Critical / High unresolved findings** | `cargo audit`, `cargo deny`, SAST, IDOR negative test suite. |
