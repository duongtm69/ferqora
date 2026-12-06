# 33 — Stripe Integration Architecture & ADR (Merchant-Direct Model)

**Document ID:** `FERQORA-DOC-33`  
**Milestone:** `P5-05`  
**Payment Model:** Merchant-Direct (`BYO Stripe Account`) — **NOT Stripe Connect / Marketplace**

---

## 1. Architecture Decision Record (ADR-014): PaymentIntents + Payment Element vs. Stripe Checkout Sessions

### Context
Stripe currently recommends Checkout Sessions for standard SaaS/simple carts. However, FERQORA deliberately owns its entire server-authoritative 10-stage commerce engine (`ferqora-pricing`, `ferqora-promotion`, `ferqora-shipping`, `ferqora-tax`, `ferqora-inventory`, `ferqora-checkout`), including:
- Integer minor-unit pricing and customer-group/channel price lists.
- Atomic `FOR UPDATE` coupon reservation and stacking rules.
- Multi-location deterministic `FOR UPDATE` inventory reservation prior to payment.
- Multi-jurisdiction compound/inclusive/exclusive tax computation frozen into immutable `order_tax_lines` and `quote_fingerprint` (`409 STALE_QUOTE` protection).
- Unified multi-provider checkout (`stripe_v1` and `manual_v1` side-by-side inside the same Storefront checkout flow).

### Options Compared

| Criterion | Option A: Stripe Checkout Sessions | Option B: Stripe PaymentIntents + Payment Element (**Selected**) |
|---|---|---|
| **Server-Authoritative Totals** | Must replicate FERQORA discounts, shipping, tax, and line items into Stripe Session line items (risk of penny-rounding drift vs immutable `order_tax_lines`). | FERQORA calculates authoritative integer `grand_total` once, freezes order snapshot, and passes exact integer `amount` + ISO `currency` to `POST /v1/payment_intents`. |
| **Inventory & Coupon Locking** | Hard to align Checkout Session expiration with FERQORA's two-stage `FOR UPDATE` reservation & `quote_fingerprint`. | Fits FERQORA's existing two-stage checkout confirm (`Stage 1` ACID order/reservation commit → `Stage 2` outbound `POST /v1/payment_intents` outside DB locks). |
| **UX & Theme Integration** | Hosted redirect leaves merchant's themed Storefront (`@ferqora/theme-sdk`). | Embedded official `@stripe/react-stripe-js` `<PaymentElement />` renders inside merchant Storefront while Stripe tokenizes card/wallet data directly in Stripe iframes. |
| **Capabilities FERQORA Owns** | Stripe owns hosted page UI, promo codes, address collection. | FERQORA owns address validation, shipping quotes, coupon UI, quote expiry checks, 3DS redirect return reconciliation (`POST /api/v1/storefront/payments/{id}/reconcile`), and webhook source-of-truth processing. |

### Decision
**Retain Stripe PaymentIntents (`POST /v1/payment_intents`) paired with Stripe Payment Element (`@stripe/stripe-js` + `@stripe/react-stripe-js`) under the Merchant-Direct BYO Stripe Account model.** No Stripe Connect, destination charges, application fees, or platform transfers are introduced.

---

## 2. Authoritative Payment & Order Lifecycle Mapping

| Stage | Trigger | FERQORA `payment_intents.status` | FERQORA `orders.payment_status` | Authoritative Source |
|---|---|---|---|---|
| **1. Quote** | `POST /api/v1/storefront/checkouts` | *(none)* | *(none)* | Server 10-stage engine (`quote_fingerprint`) |
| **2. Confirm & Init** | `POST /api/v1/storefront/checkouts/{id}/confirm` | `created` (or `requires_action`) | `pending` | Stage 1 DB commit + Stage 2 `POST /v1/payment_intents` (`fq-pi-{id}`) |
| **3. Browser Tokenization** | `stripe.confirmPayment()` in `<PaymentElement />` | *(unchanged client-side)* | *(unchanged client-side)* | **Browser NEVER marks order paid!** |
| **4. 3DS / Redirect Return** | `POST /api/v1/storefront/payments/{id}/reconcile` | `processing` / `requires_action` | `pending` | Server-side `GET /v1/payment_intents/{pi}` (validates amount/currency/mode/tenant) |
| **5. Manual Capture Hold** | Webhook `payment_intent.amount_capturable_updated` | `authorized` | `authorized` | Signed Stripe webhook (`Stripe-Signature`) |
| **6. Manual Capture** | Admin `POST /api/v1/admin/orders/{id}/payments/capture` | `captured` | `paid` | Step-Up MFA + `POST /v1/payment_intents/{pi}/capture` |
| **7. Automatic Capture** | Webhook `payment_intent.succeeded` | `captured` | `paid` (`orders.order_status = confirmed`) | Signed Stripe webhook commits reservations & writes `payment_transactions(capture)` |
| **8. Late Capture Shortage** | `payment_intent.succeeded` after reservation expiry | `captured` (`reconciliation_status = needs_reconciliation`) | `paid` | Preserves captured funds & flags operator reconciliation |
| **9. Payment Failed** | Webhook `payment_intent.payment_failed` | `failed` *(ignored if already `captured`)* | `failed` | Releases reservations & coupon redemptions |
| **10. Cancellation** | Webhook `payment_intent.canceled` or Admin `.../payments/cancel` | `cancelled` *(forbidden if `captured`)* | `voided` (`order_status = cancelled`) | Releases reservations & coupon redemptions |
| **11. Full / Partial Refund** | Admin `POST /api/v1/admin/orders/{id}/refunds` | `captured` (`refunded_amount_minor` updated by DB trigger) | `partially_refunded` / `refunded` | Stage 1 ceiling lock → `POST /v1/refunds` (`fq-re-{id}`) → Stage 2 + `refund.updated` webhook |
| **12. Dispute** | Webhook `charge.dispute.created` | `reconciliation_status = needs_reconciliation` | *(preserved)* | Immutable audit event + operator alert |

---

## 3. Core Security & Reliability Boundaries

1. **Zero DB Locks Across External HTTP:** Checkout Stage 1, Refund Stage 1, Capture, and Cancel all commit or avoid open transactions before calling `https://api.stripe.com`.
2. **Production Base URL Pinning:** `StripeHttpClient::new_production` hardcodes `https://api.stripe.com` with `rustls-tls-webpki-roots`, `5s` connect / `15s` request timeouts, zero redirects, and a `512 KiB` response bound.
3. **Zero Fake Stubs in Production:** In `FERQORA_ENV=production`, unconfigured stores fail closed with `STRIPE_NOT_CONFIGURED`.
4. **Zero Browser Trust:** Neither `StripePaymentForm` nor `OrderConfirmationPage` trusts browser URL parameters (`redirect_status=succeeded`) to mark an order paid.
