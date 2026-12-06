# 09 — Formal Commerce State Machines & Invariants (Objective 5 / Milestone 0C)

**Document ID:** `FERQORA-P0-09`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `VALIDATED (Implemented & Verified in Rust Core + PostgreSQL 16)`

---

## 1. Architectural Principle: Orthogonal Lifecycle Axes

A common defect in naive e-commerce platforms is packing order lifecycle, payment status, fulfillment progress, and return status into a single `status` column (e.g., `status = 'partially_shipped_and_partially_refunded'`). This leads to combinatorial explosion and invalid transitions.

**FERQORA separates order state into four orthogonal, independently guarded state machines** stored on `orders` and backed by child ledger tables:
1. **`OrderState` (`orders.order_status`):** Overall commercial contract lifecycle (`draft` -> `placed` -> `confirmed` -> `completed` | `cancelled`).
2. **`OrderPaymentStatus` (`orders.payment_status`):** Derived from immutable `payment_intents`, `payment_transactions`, and `payment_refunds` (`pending`, `authorized`, `partially_paid`, `paid`, `partially_refunded`, `refunded`, `voided`, `failed`).
3. **`OrderFulfillmentStatus` (`orders.fulfillment_status`):** Derived from `fulfillments` and `fulfillment_lines` (`unfulfilled`, `partially_fulfilled`, `fulfilled`, `cancelled`).
4. **`OrderReturnStatus` (`orders.return_status`):** Derived from `returns` and `return_lines` (`none`, `return_requested`, `partially_returned`, `returned`).

---

## 2. State Machine 1: Checkout Session (`checkout_sessions.status`)

```mermaid
stateDiagram-v2
  [*] --> open : create_checkout(cart_id)
  open --> quoted : compute_authoritative_quote()
  quoted --> open : cart_or_address_modified()
  quoted --> payment_pending : confirm_checkout(Idempotency-Key, quote_fingerprint)
  payment_pending --> requires_action : provider_requires_3ds_or_redirect()
  requires_action --> payment_pending : customer_completes_action()
  payment_pending --> completed : payment_authorized_or_captured()
  requires_action --> completed : webhook_payment_confirmed()
  payment_pending --> quoted : payment_attempt_failed_recoverable()
  requires_action --> quoted : customer_aborts_3ds_retryable()
  open --> expired : ttl_elapsed()
  quoted --> expired : ttl_elapsed()
  payment_pending --> expired : reservation_ttl_elapsed_after_provider_reconcile()
  requires_action --> expired : reservation_ttl_elapsed_after_provider_reconcile()
  open --> cancelled : customer_or_merchant_cancel()
  quoted --> cancelled : customer_or_merchant_cancel()
  completed --> [*]
  expired --> [*]
  cancelled --> [*]
```

### Transition Contract & Guards (`Checkout`)

| From State | Event / Trigger | To State | Guard Conditions | Atomic Side Effects (Same PG Tx) |
|---|---|---|---|---|
| `open` | `CalculateQuote` | `quoted` | Cart has >= 1 active line; shipping address & method valid (if physical); all variants active & priced. | Compute `subtotal_minor`, `tax_minor`, `shipping_minor`, `discount_minor`, `total_minor`; store `quote_fingerprint` (SHA-256) and `quote_expires_at`. |
| `quoted` | `MutateCartOrContext` | `open` | Cart version incremented or address/coupon changed. | Invalidate `quote_fingerprint`; increment `version`. |
| `quoted` | `ConfirmCheckout` | `payment_pending` | `Idempotency-Key` fresh; `quote_fingerprint` matches current server recalculation; stock available (`available_to_sell >= qty`). | Lock `inventory_balances` in `(variant_id, location_id)` order; create `inventory_reservations(held)`; create `orders(placed)` snapshot + `payment_intents(created)`; emit `checkout.confirm_requested.v1`. |
| `payment_pending` | `ProviderRequiresAction` | `requires_action` | Provider returns 3DS2 challenge or redirect URL. | Store `redirect_url` / `client_secret` on `payment_attempts`; extend reservation TTL if needed. |
| `payment_pending` / `requires_action` | `PaymentConfirmed` | `completed` | Verified provider webhook or signed confirmation (`authorized` or `captured`). | Transition `inventory_reservations` -> `committed`; transition `carts` -> `converted`; transition `orders` -> `confirmed`; emit `checkout.completed.v1` + `order.placed.v1`. |
| `payment_pending` / `requires_action` | `PaymentFailedRecoverable` | `quoted` | Provider returns terminal attempt failure (`card_declined`), reservation TTL still valid. | Mark `payment_attempts` -> `failed`; keep `checkout_sessions` retryable with a fresh `payment_attempt`. |
| `open` / `quoted` / `payment_pending` / `requires_action` | `ExpireCheckout` | `expired` | `now() >= expires_at` AND (if `payment_pending`/`requires_action`) provider reconciliation confirms no in-flight capture. | Release `held` inventory reservations (`reserved -= qty`); cancel draft payment intent; emit `checkout.expired.v1`. |

---

## 3. State Machine 2: Inventory Reservation (`inventory_reservations.status`)

```mermaid
stateDiagram-v2
  [*] --> held : reserve_stock(checkout_session_id, ttl)
  held --> committed : payment_authorized_or_captured()
  held --> released : checkout_cancelled_or_order_voided()
  held --> expired : reservation_ttl_worker_sweep()
  committed --> fulfilled : shipment_dispatched()
  committed --> released : order_cancelled_before_shipment()
  released --> [*]
  expired --> [*]
  fulfilled --> [*]
```

### Invariants & Balance Accounting Formulas
For every row in `inventory_balances(variant_id, location_id)`:
- **Available to Sell (ATS):**
  $$\text{ATS} = \text{on\_hand} - \text{reserved} - \text{allocated}$$
- **Guard on `reserve_stock` (`[*] -> held`):**
  - Acquire row lock: `SELECT ... FROM inventory_balances WHERE (variant_id, location_id) IN (...) ORDER BY variant_id ASC, location_id ASC FOR UPDATE`
  - If `allow_backorder = false`, enforce $\text{on\_hand} - \text{reserved} - \text{allocated} \ge \text{quantity}$.
  - Update `reserved = reserved + quantity`, `version = version + 1`.
  - Append immutable row to `inventory_movements(movement_type = 'reserve', quantity_delta = quantity)`.
- **Guard on `commit_reservation` (`held -> committed`):**
  - Update `reserved = reserved - quantity`, `allocated = allocated + quantity`, `version = version + 1`.
  - Append `inventory_movements(movement_type = 'allocate', quantity_delta = quantity)`.
- **Guard on `release_reservation` (`held -> released` or `held -> expired`):**
  - Update `reserved = reserved - quantity`, `version = version + 1`.
  - Append `inventory_movements(movement_type = 'release_reserve', quantity_delta = -quantity)`.
- **Guard on `fulfill_allocation` (`committed -> fulfilled`):**
  - Update `allocated = allocated - quantity`, `on_hand = on_hand - quantity`, `version = version + 1`.
  - Append `inventory_movements(movement_type = 'fulfill_deduct', quantity_delta = -quantity)`.

---

## 4. State Machine 3: Payment Intent & Payment Attempt (`payment_intents.status` / `payment_attempts.status`)

```mermaid
stateDiagram-v2
  [*] --> created : create_payment_intent(order_id, amount_minor)
  created --> requires_action : customer_action_needed(3DS2 / Redirect)
  created --> processing : submit_to_provider()
  requires_action --> processing : customer_completed_redirect()
  processing --> authorized : provider_auth_succeeded()
  processing --> captured : provider_auto_capture_succeeded()
  authorized --> partially_captured : partial_capture(amount < authorized)
  authorized --> captured : full_capture(amount == authorized)
  partially_captured --> captured : capture_remaining()
  authorized --> cancelled : void_authorization()
  created --> cancelled : cancel_intent()
  requires_action --> failed : auth_timeout_or_declined()
  processing --> failed : provider_declined()
  failed --> processing : new_payment_attempt()
  captured --> [*]
  cancelled --> [*]
```

### Financial Invariants (`PaymentIntent`)
1. **Capture Ceiling:**
   $$\sum \text{payment\_transactions}(\text{kind}=\text{'capture'}, \text{status}=\text{'succeeded'}) \le \text{authorized\_amount\_minor} \le \text{order.total\_minor}$$
2. **Webhook Idempotency:** Every incoming webhook (`POST /api/v1/storefront/webhooks/payments/{provider}`) must pass:
   - Cryptographic HMAC verification (`Stripe-Signature` or provider equivalent) with timestamp tolerance $\le 300\text{ seconds}$.
   - Atomic insert into `provider_webhook_events(provider, provider_account_ref, provider_event_id)` with `ON CONFLICT DO NOTHING`. If conflict occurs and `processed_at IS NOT NULL`, return `200 OK` immediately with zero side effects.

---

## 5. State Machine 4: Order & Orthogonal Statuses (`orders`)

```mermaid
stateDiagram-v2
  [*] --> draft : create_draft_order()
  draft --> placed : checkout_confirmed()
  placed --> confirmed : payment_authorized_or_captured_or_cod_verified()
  confirmed --> completed : fully_fulfilled_and_paid()
  draft --> cancelled : cancel_draft()
  placed --> cancelled : payment_failed_or_merchant_cancel()
  confirmed --> cancelled : merchant_cancel_unshipped_order()
  completed --> [*]
  cancelled --> [*]
```

### Order Cancellation Guard
- An order in `confirmed` state may transition to `cancelled` **ONLY IF** `fulfillment_status == 'unfulfilled'` (zero shipped units).
- Cancelling a `confirmed` order atomically:
  1. Releases all `committed` or `held` inventory reservations (`allocated -= qty` or `reserved -= qty`).
  2. Voids an `authorized` payment intent OR triggers a full refund request if `payment_status == 'paid'`.
  3. Releases any redeemed `coupon_redemptions` (`current_uses -= 1`).
  4. Records `order_status_events` and `audit_events`.

---

## 6. State Machine 5: Refund (`payment_refunds.status`)

```mermaid
stateDiagram-v2
  [*] --> requested : initiate_refund(Idempotency-Key, amount_minor, reason)
  requested --> approved : policy_and_cap_verified(step_up_auth)
  approved --> processing : dispatch_provider_refund()
  processing --> succeeded : provider_webhook_or_sync_confirm()
  processing --> failed : provider_refund_rejected()
  requested --> cancelled : merchant_abort_before_dispatch()
  failed --> approved : merchant_retry_refund()
  succeeded --> [*]
  cancelled --> [*]
```

### Refund Ceiling Invariant (Enforced by Rust Service AND PostgreSQL Trigger)
Before inserting or updating a row in `payment_refunds` for `payment_intent_id`:
1. Acquire exclusive lock on parent `payment_intents` row:
   `SELECT captured_amount_minor, refunded_amount_minor FROM payment_intents WHERE id = $1 FOR UPDATE`
2. Compute active/pending + succeeded refunds:
   $$\text{TotalCommittedRefunds} = \sum_{\text{status} \in \{\text{requested, approved, processing, succeeded}\}} \text{amount\_minor}$$
3. Enforce strict inequality:
   $$\text{TotalCommittedRefunds} \le \text{payment\_intents.captured\_amount\_minor}$$
4. If violated, raise PostgreSQL exception `ERRCODE = 'check_violation'` (`REFUND_EXCEEDS_CAPTURED_AMOUNT`) and abort transaction.

---

## 7. State Machine 6: Fulfillment & Return (`fulfillments.status` & `returns.status`)

### 7.1 Fulfillment State Machine (`fulfillments.status`)
```mermaid
stateDiagram-v2
  [*] --> pending : create_fulfillment(order_id, location_id, lines)
  pending --> allocated : lock_stock_allocation()
  allocated --> packed : mark_packed()
  packed --> shipped : attach_tracking_and_dispatch()
  shipped --> delivered : carrier_delivery_confirmed()
  pending --> cancelled : cancel_before_ship()
  allocated --> cancelled : cancel_and_restore_allocation()
  packed --> cancelled : unpack_and_restore_allocation()
  delivered --> [*]
  cancelled --> [*]
```

- **Quantity Bound Invariant:** For every `order_line_id`, the sum of `fulfillment_lines.quantity` across all non-cancelled fulfillments must never exceed `order_lines.quantity`:
  $$\sum_{\text{fulfillment.status} \neq \text{'cancelled'}} \text{fulfillment\_lines.quantity} \le \text{order\_lines.quantity}$$

### 7.2 Return State Machine (`returns.status`)
```mermaid
stateDiagram-v2
  [*] --> requested : customer_or_staff_requests_return(fulfilled_lines)
  requested --> approved : merchant_approves_rma()
  requested --> rejected : merchant_rejects_rma(reason)
  approved --> in_transit : customer_ships_return()
  in_transit --> received : warehouse_receives_package()
  approved --> received : in_person_or_direct_receipt()
  received --> inspected : warehouse_grades_condition(restock_or_writeoff)
  inspected --> completed : restock_inventory_and_trigger_refund()
  rejected --> [*]
  completed --> [*]
```

- **Return Quantity Bound Invariant:** For every `order_line_id`, cumulative non-rejected `return_lines.quantity` must never exceed cumulative shipped `fulfillment_lines.quantity`:
  $$\sum_{\text{return.status} \neq \text{'rejected'}} \text{return\_lines.quantity} \le \sum_{\text{fulfillment.status} \in \{\text{shipped, delivered}\}} \text{fulfillment\_lines.quantity}$$
