# 35 — Stripe Payment, Webhook & Refund Operations Runbook

**Document ID:** `FERQORA-DOC-35`  
**Milestone:** `P5-05`

---

## 1. Webhook Endpoint Registration & Verification Protocol

Register the following HTTPS endpoint in the merchant's Stripe Dashboard:

- **URL:** `https://<your-store-domain>/api/v1/integrations/payments/stripe/webhook`
- **Subscribed Events:**
  - `payment_intent.succeeded`
  - `payment_intent.payment_failed`
  - `payment_intent.processing`
  - `payment_intent.requires_action`
  - `payment_intent.amount_capturable_updated` *(if using manual capture)*
  - `payment_intent.canceled`
  - `refund.updated`
  - `refund.failed`
  - `charge.refunded`
  - `charge.dispute.created`

### Signature Verification Guarantees (`ferqora-foundation` + `ferqora-payment`)
1. Exact raw request body bytes (`axum::body::Bytes`) are preserved before JSON deserialization.
2. Parses `Stripe-Signature` timestamp `t` and **all** `v1=` signatures (supporting multi-`v1` headers during Stripe secret rotation) and safely ignores unknown fields (`v0=`).
3. Enforces `<= 300s` replay window and constant-time HMAC-SHA256 verification over `"{t}.{raw_body}"`.
4. Rejects cross-mode events (`event.livemode` must match `payment_intents.provider_mode`).
5. Handles merchant-direct webhooks where top-level `"account"` is omitted by Stripe.
6. Deduplicates `(provider, provider_account_ref, provider_event_id)` in `provider_webhook_events` and ignores out-of-order events (`ignored_out_of_order`) so stale events never reverse an already captured payment.

---

## 2. Two-Stage Refund & Unknown-Outcome Reconciliation SOP

When an administrator invokes `POST /api/v1/admin/orders/{order_id}/refunds` (Step-Up MFA + `RefundsApprove` + `Idempotency-Key`):

1. **Stage 1 (Short ACID Tx):** Locks `payment_intents` `FOR UPDATE`, sums all `succeeded`, `processing`, `approved`, and `requested` refunds, rejects over-ceiling requests with `409 REFUND_EXCEEDS_CAPTURED_AMOUNT`, inserts `payment_refunds(status='processing', reconciliation_status='pending_provider')`, and commits.
2. **Stage 2 (Outbound Stripe HTTP — No DB Lock Held):** Submits `POST https://api.stripe.com/v1/refunds` with stable `Idempotency-Key: fq-re-<refund_id>`.
3. **Outcome Handling:**
   - **Stripe `succeeded`:** Updates refund to `succeeded` / `reconciled`, stores `re_*` + `stripe_request_id`, writes `payment_transactions(refund)` + `refund.created.v1` outbox + audit event.
   - **Stripe `pending`:** Keeps `status='processing'`, `reconciliation_status='pending_provider'` until `refund.updated` or `charge.refunded` arrives.
   - **Unknown Outcome (`Timeout` / `NetworkFailure` / `5xx` / `429`):** Keeps `status='processing'` (preserving ceiling lock!), sets `reconciliation_status='needs_reconciliation'`, and emits `payment.refund_reconciliation_required.v1`. **NEVER** create a new refund with a different idempotency key — reconcile against Stripe Dashboard using `fq-re-<refund_id>` or wait for `refund.updated`.
   - **Definitive Pre-Execution `4xx` Rejection:** Marks `status='failed'`, `reconciliation_status='failed'`, releasing the reserved ceiling cleanly.

---

## 3. Manual Capture & Order Cancellation

- **Manual Capture (`capture_method = "manual"`):** After `payment_intent.amount_capturable_updated` moves the intent to `authorized`, staff executes `POST /api/v1/admin/orders/{order_id}/payments/capture` (Step-Up MFA + `Idempotency-Key`). Double-capture (`PAYMENT_ALREADY_CAPTURED`) and capturing cancelled orders (`ORDER_CANCELLED`) are rejected.
- **Cancel Before Capture:** Staff executes `POST /api/v1/admin/orders/{order_id}/payments/cancel` (Step-Up MFA + `Idempotency-Key`). Already-captured intents cannot be cancelled (`CANNOT_CANCEL_CAPTURED_PAYMENT`) and must use refunds.

---

## 4. Handling Disputes (`charge.dispute.created`)

When Stripe delivers `charge.dispute.created`, FERQORA automatically marks `payment_intents.reconciliation_status = 'needs_reconciliation'` and records a `payment.stripe_dispute_created` row in `audit_events`. Finance operations should review the evidence in Stripe Dashboard immediately.
