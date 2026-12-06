# 07 — Test Specifications, CI/CD Pipeline & Release Acceptance Criteria (Objective 8)

**Document ID:** `FERQORA-P0-07`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `VALIDATED (Phase 0 Test Suite Executed & Passing)`

---

## 1. Seven-Layer Testing Pyramid

| Layer | Scope | Tooling | Mandatory Release Gate |
|---|---|---|---|
| **L1: Unit & Property Tests** | `Money` minor-unit math (`0`, `2`, `3` decimals), largest-remainder tax/discount allocation, quote fingerprinting, HMAC verification, and all 7 commerce state machines. | `cargo test --workspace` | 100% pass; 0 floating-point monetary operations allowed. |
| **L2: Database Migration & Trigger Tests** | Up/down/up migration idempotency, composite `(store_id, id)` FK enforcement, append-only audit/ledger triggers, order snapshot immutability, fulfillment/return quantity bounds. | PostgreSQL 16 + `sqlx` integration tests | 100% pass against real PostgreSQL 16+. |
| **L3: Concurrency & Race-Condition Spikes** | 50-way concurrent checkout contention for last 5 units of stock; concurrent duplicate `Idempotency-Key` replay/conflict; concurrent partial refund race against captured ceiling. | Tokio multi-task async harness + PostgreSQL 16 row locks | Zero oversells (`ATS >= 0`); zero double-orders; zero over-refunds. |
| **L4: API & Schema Contract Tests** | OpenAPI 3.1.0 validation, `$ref` resolution, mandatory `Idempotency-Key` coverage, extension/theme JSON Schema validation, WCAG 2.2 AA token contrast ratios, `@ferqora/sdk` compilation. | `validate_openapi.py`, `validate_schemas.py`, `tsc`, `node --test` | Zero broken `$ref`s, zero TS errors, all WCAG AA contrast ratios >= 4.5:1. |
| **L5: End-to-End (E2E) Journey Tests (Phase 2–5)** | Onboarding -> Product Create -> Cart -> Checkout Confirm -> Stripe/Manual Webhook -> Partial Fulfillment -> Partial Refund -> Audit Verification. | Playwright + Disposable Compose stack | Full merchant + shopper journey green. |
| **L6: Resilience & Chaos Drills (Phase 4–5)** | Out-of-order/duplicate webhooks, provider timeout reconciliation, worker restart recovery, PITR backup restore drill. | Fault-injection harness | Zero orphaned captures or stuck reservations. |
| **L7: Security & Supply Chain Gate** | Dependency advisories, license compliance (`Apache-2.0` compatibility), SAST, secret scanning, IDOR negative tests. | `cargo clippy -D warnings`, `cargo audit`, `cargo deny`, Gitleaks | Zero Critical/High findings; zero forbidden copyleft crates. |

---

## 2. Executed Phase 0 Proof-of-Concept Test Specifications

All tests below are implemented and executed in this repository (never reported as PASS without execution):

1. **`money_arithmetic_and_allocation` (`crates/ferqora-poc`):**
   - Verifies `USD` (2 decimals), `VND` (0 decimals), and `KWD` (3 decimals) currency enforcement.
   - Verifies currency mismatch rejection (`USD + EUR` returns `CurrencyMismatch`).
   - Verifies largest-remainder pro-rata allocation (e.g., splitting a `100` minor-unit discount across 3 equal lines produces `[34, 33, 33]`, summing to exactly `100` with zero penny drift).
2. **`state_machines_exhaustive_transitions` (`crates/ferqora-poc`):**
   - Verifies valid and forbidden transitions across `CheckoutStatus`, `InventoryReservationStatus`, `PaymentIntentStatus`, `OrderStatus`, `FulfillmentStatus`, `RefundStatus`, and `ReturnStatus`.
   - Verifies orthogonal order cancellation guard (cannot cancel a `confirmed` order once `fulfillment_status != unfulfilled`).
3. **`pg16_concurrent_inventory_reservation_no_oversell` (`crates/ferqora-poc`):**
   - Seeds 1 SKU with `on_hand = 5, reserved = 0, allocated = 0, allow_backorder = false` in live PostgreSQL 16.
   - Spawns **50 concurrent Tokio tasks** racing to reserve 1 unit each using deterministic `SELECT ... FOR UPDATE`.
   - Asserts **exactly 5 reservations succeed (`held`)**, **45 fail cleanly with `InsufficientStock`**, and final `inventory_balances` has `on_hand = 5, reserved = 5, allocated = 0, ATS = 0`, with 5 immutable `inventory_movements` ledger rows.
4. **`pg16_checkout_idempotency_replay_and_conflict` (`crates/ferqora-poc`):**
   - Executes checkout confirmation with `Idempotency-Key: idem-checkout-001`.
   - Replays the identical request with `idem-checkout-001` -> returns the exact cached `order_id` without creating a second order or second reservation.
   - Replays `idem-checkout-001` with a mutated request hash -> rejected with `IdempotencyConflict` (`409`).
5. **`pg16_webhook_hmac_and_deduplication` (`crates/ferqora-poc`):**
   - Verifies constant-time `HMAC-SHA256` signature and 300-second replay window.
   - Submits the same `provider_event_id` (`evt_stripe_001`) across 10 concurrent tasks -> processed **exactly once**, 9 deduplicated safely via `provider_webhook_events` unique constraint.
6. **`pg16_concurrent_refund_ceiling_enforced` (`crates/ferqora-poc`):**
   - Creates a captured `payment_intents` record with `captured_amount_minor = 10000` (\$100.00).
   - Spawns **10 concurrent refund tasks** each attempting to refund `6000` (\$60.00) against that payment intent.
   - PostgreSQL trigger `trg_payment_refunds_ceiling` (`SELECT ... FOR UPDATE` on `payment_intents`) allows **exactly 1 refund of `6000`** and rejects the other 9 with `REFUND_EXCEEDS_CAPTURED_AMOUNT`!
7. **`pg16_immutable_snapshots_and_cross_store_isolation` (`crates/ferqora-poc`):**
   - Verifies that `UPDATE order_lines` and `DELETE FROM audit_events` are blocked by PostgreSQL triggers (`ORDER_SNAPSHOT_IMMUTABLE` and `IMMUTABLE_LEDGER_VIOLATION`).
   - Verifies that inserting an `order_lines` or `cart_lines` record referencing a `product_variant` from another store is blocked by composite foreign key constraints.

---

## 3. Continuous Integration & Release Gate Policy (`.github/workflows/ci.yml`)

Every pull request targeting `main` must pass all 4 automated jobs:
1. **`schema-and-contracts`:** Validates OpenAPI 3.1.0 (`validate_openapi.py`), extension/theme JSON schemas & WCAG 2.2 AA contrast ratios (`validate_schemas.py`), and compiles/tests `@ferqora/sdk`.
2. **`postgres-migration-smoke`:** Boots `postgres:16-alpine`, runs `0001_initial_schema.up.sql` -> `down.sql` -> `up.sql` with `ON_ERROR_STOP=1`, and asserts 79 tables, 130 FKs, and 16 triggers.
3. **`rust-core-and-poc-suite`:** Runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --workspace` (including all live PostgreSQL 16 concurrency & financial invariant tests).
4. **`governance-and-security`:** Verifies presence of `LICENSE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`, and `CODEOWNERS`.
