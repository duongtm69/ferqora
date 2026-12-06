# 36 — Stripe Test Mode Verification Runbook (`STRIPE-TEST-01`)

**Document ID:** `FERQORA-DOC-36-STRIPE-TEST-VERIFICATION`  
**Audience:** Platform Engineers, Release Engineers, Merchant Onboarding Operators  
**Applies To:** Merchant-direct (`BYO Stripe Account`) integration introduced in P5-05 (`schema v11`)  
**Prerequisite Architecture Docs:** [docs/33-stripe-integration-architecture.md](./33-stripe-integration-architecture.md), [docs/34-stripe-merchant-configuration.md](./34-stripe-merchant-configuration.md), [docs/35-stripe-payment-and-refund-operations.md](./35-stripe-payment-and-refund-operations.md)

---

## 1. Purpose, Test Classification & Non-Negotiable Safety Boundaries

This runbook defines the exact procedure to verify FERQORA's merchant-direct Stripe integration against Stripe's official Test Mode API (`https://api.stripe.com` with `pk_test_*` / `rk_test_*` / `whsec_*`) and official Stripe webhook delivery (`stripe listen` or Stripe Dashboard Test Webhook endpoints).

### Strict Separation of Verification Classifications (Introduced in P5-10A)

FERQORA enforces a hard separation between offline/loopback mock testing and real Stripe Test Mode verification. They use separate test files, separate GitHub Actions workflows, and separate report statuses:

| Classification | Test Harness / Workflow | Target Endpoint | Stripe Secrets Required? | Counts as `STRIPE-TEST-01`? |
|---|---|---|---|---|
| **Classification 1 — `LOCAL_MOCK_VERIFICATION`** *(P5-10A)* | `apps/api/tests/phase5_stripe_integration.rs`, `apps/api/tests/phase5_stripe_acceptance_local.rs`, `.github/workflows/stripe-test-mode.yml`, `.github/workflows/ci.yml` | Deterministic `127.0.0.1` loopback HTTP mock + real PostgreSQL 16 | **NO** (`0` secrets) | **NO — NEVER** |
| **Classification 2 — `REAL_STRIPE_TEST_MODE_VERIFICATION`** *(P5-10B)* | `apps/api/tests/phase5_stripe_live_test_mode.rs` (`--ignored`), `.github/workflows/stripe-test-mode-live.yml` | Real `https://api.stripe.com` (`livemode: false`) + real PostgreSQL 16 | **YES** (owner-authorized Test Mode only, via mode-`0600` `*_FILE` paths) | **YES — ONLY when both API (`STRIPE_TEST_MODE_API`) and webhook delivery (`STRIPE_TEST_MODE_WEBHOOK_DELIVERY`) pass with sanitized evidence** |
| **Live Mode (`EXT-STRIPE-LIVE-01`)** | Separate production gate (strictly out of scope for `STRIPE-TEST-01`) | Live Stripe production | Live credentials (forbidden in non-prod) | **NO — separate gate** |

**Mandatory Safety Rules:**
1. **Test Mode Only:** NEVER configure `pk_live_*`, `sk_live_*`, or `rk_live_*` during `STRIPE-TEST-01`. Non-production deployments fail closed with `403 LIVE_STRIPE_FORBIDDEN_IN_NON_PROD`, and `phase5_stripe_live_test_mode.rs` rejects any non-test key prefix or `livemode: true` response before any state transition.
2. **Fail-Closed Authorization Gate (`A2`):** `apps/api/tests/phase5_stripe_live_test_mode.rs` is `#[ignore]`d by default and fails closed unless ALL of the following are explicitly provided:
   - `FERQORA_RUN_REAL_STRIPE_TEST_MODE=1`
   - `FERQORA_STRIPE_LIVE_TEST_MODE_CONFIRM=STRIPE-TEST-MODE-LIVE-AUTHORIZED`
   - `FERQORA_STRIPE_A2_AUTHORIZATION_REF=<non-empty non-secret approval reference>`
   - `FERQORA_STRIPE_API_BASE_URL_TEST_OVERRIDE` is **unset** (pinning requests strictly to `https://api.stripe.com`)
   - `FERQORA_STRIPE_PUBLISHABLE_KEY_FILE` (`pk_test_*`) and `FERQORA_STRIPE_SECRET_KEY_FILE` (`rk_test_*` preferred or `sk_test_*`) point to mode-`0600` files outside the Git repository.
3. **Isolated Test Store & Database:** Execute ONLY against a dedicated non-production PostgreSQL 16 instance and synthetic test store (`FERQORA_ENV=development` or `staging`). Never connect to production databases or real customer data.
4. **Zero Secret Exposure:** Never paste `pk_test_*`, `sk_test_*`, `rk_test_*`, `whsec_*`, `client_secret`, or Stripe CLI auth tokens into chat, Git, logs, reports, or screenshots.
5. **Separate Live Gate:** Passing `STRIPE-TEST-01` does **NOT** authorize or satisfy `EXT-STRIPE-LIVE-01`.

### Executing the Two Workflows (Owner-Authorized Manual Dispatch Only)

- **Local/Mock Preflight (`LOCAL_MOCK_VERIFICATION` — Zero Secrets):**
  - Workflow: `.github/workflows/stripe-test-mode.yml` (`workflow_dispatch` only)
  - Local equivalent:
    ```bash
    cargo test -p ferqora-api --test phase5_stripe_integration --offline -- --test-threads=1
    cargo test -p ferqora-api --test phase5_stripe_acceptance_local --offline -- --test-threads=1
    cargo test -p ferqora-api --test phase5_stripe_live_test_mode --offline -- --test-threads=1
    ```
    *(The third command runs ONLY the offline fail-closed preflight guard; the live `#[ignore]` test is skipped.)*
- **Real Stripe Test Mode Verification (`REAL_STRIPE_TEST_MODE_VERIFICATION` — Owner-Operated Local Procedure Only; Zero GitHub Secrets):**
  - **P5-10C CI Policy:** GitHub Actions CI MUST NOT store Stripe keys in GitHub Secrets, call `https://api.stripe.com`, or run `--ignored` live tests. `.github/workflows/stripe-test-mode-live.yml` executes ONLY the offline fail-closed policy guard (`FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED=false`, zero secrets).
  - **Compromised Key Incident Rule:** If any Test Mode secret key (`sk_test_*` or `rk_test_*`) is ever pasted into chat, logs, or an untrusted channel, treat it as compromised, immediately revoke/expire it in the Stripe Dashboard (Test Mode), provision a replacement least-privilege Restricted Test Key (`rk_test_*` with `PaymentIntents: Write`, `Refunds: Write`) directly into mode-`0600` `$HOME/.config/ferqora-stripe-test/secret_key`, and confirm revocation before running any further authenticated Test Mode requests.
  - **Local operator command** (ONLY after `A2` is granted and uncompromised mode-`0600` `*_FILE` secrets are provisioned outside the repo):
    ```bash
    FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED=true \
    FERQORA_ENV=test \
    FERQORA_STRIPE_PUBLISHABLE_KEY_FILE="$HOME/.config/ferqora-stripe-test/publishable_key" \
    FERQORA_STRIPE_SECRET_KEY_FILE="$HOME/.config/ferqora-stripe-test/secret_key" \
    FERQORA_STRIPE_WEBHOOK_SECRET_FILE="$HOME/.config/ferqora-stripe-test/webhook_secret" \
    cargo test -p ferqora-api --test phase5_stripe_live_test_mode -- --ignored --test-threads=1 --nocapture
    ```

---

## 2. Secure Credential Provisioning (`*_FILE` Convention)

Create a dedicated directory outside the Git repository with strict permissions:

```bash
install -d -m 0700 "$HOME/.config/ferqora-stripe-test"
```

Store each Stripe Test credential in its own mode-`0600` file (populated locally via your editor or password manager — never via shell history or chat):

| Environment Variable | File Contents | Minimum Stripe Permissions |
|---|---|---|
| `FERQORA_STRIPE_PUBLISHABLE_KEY_FILE` | `pk_test_...` | Public Storefront Stripe.js initialization |
| `FERQORA_STRIPE_SECRET_KEY_FILE` | `rk_test_...` *(preferred)* or `sk_test_...` | Restricted key: `PaymentIntents: Write`, `Refunds: Write` (read/write minimum) |
| `FERQORA_STRIPE_WEBHOOK_SECRET_FILE` | `whsec_...` (from `stripe listen` or Dashboard test endpoint) | HMAC-SHA256 verification of inbound `Stripe-Signature` |

Verify file permissions before running verification:

```bash
chmod 0600 "$HOME/.config/ferqora-stripe-test/"*
ls -la "$HOME/.config/ferqora-stripe-test/"
```

---

## 3. Stripe CLI Webhook Forwarding Setup

If using the official Stripe CLI:

1. Authenticate via the browser-based flow (never paste tokens into chat or logs):
   ```bash
   stripe login
   ```
2. Start forwarding Test Mode webhook events to the local isolated FERQORA API endpoint (note: Stripe CLI `v1.55+` requires `--all-snapshot` or `--events`):
   ```bash
   stripe listen --skip-update --all-snapshot --forward-to http://127.0.0.1:18080/api/v1/integrations/payments/stripe/webhook
   ```
3. Capture the session `whsec_*` signing secret directly into `$HOME/.config/ferqora-stripe-test/webhook_secret` (`chmod 0600`) without printing it (`stripe listen --print-secret > "$HOME/.config/ferqora-stripe-test/webhook_secret"`).
4. Register the merchant test store configuration via Step-Up MFA authenticated `PUT /api/v1/admin/settings/payments/stripe` (`mode: "test"`, `enabled: true`). FERQORA encrypts both secrets at rest using `FQMF2` ChaCha20-Poly1305 AEAD bound to `(store_id, config_id, purpose, key_version)`.

---

## 4. Mandatory 16-Scenario Live Verification Matrix

Every scenario below MUST execute against real `https://api.stripe.com` using Stripe's official Test Mode payment methods (never a local HTTP mock server):

| # | Scenario | Verification Target | Expected Sanitized Evidence |
|---:|---|---|---|
| 1 | Create PaymentIntent | `POST /api/v1/storefront/checkouts/{id}/confirm` -> real `POST /v1/payment_intents` | Sanitized `pi_*` ID, `req_*` Stripe request ID, server-computed minor-unit amount & currency |
| 2 | Server-Authoritative Amount & Currency | Verify Stripe PaymentIntent amount/currency matches `orders.total_minor` & `currency` | Exact match with zero client-supplied price trust |
| 3 | Retrieve PaymentIntent | `POST /api/v1/storefront/payments/{id}/reconcile` -> real `GET /v1/payment_intents/{id}` | Live status matches Stripe object state |
| 4 | Successful Payment | Stripe test card (`pm_card_visa`) + `payment_intent.succeeded` webhook | `orders.payment_status = 'paid'`, `order_status = 'confirmed'`, `stripe_charge_id` stored |
| 5 | Declined Payment | Stripe test card (`pm_card_chargeDeclined`) + `payment_intent.payment_failed` | Error surfaced cleanly; inventory & coupon reservations released |
| 6 | 3DS / Customer Action Required | Stripe 3DS2 challenge test card (`pm_card_authenticationRequired`) + redirect return reconciliation | Redirect triggers server-side `/reconcile`; never trusts URL query params alone |
| 7 | Processing / Delayed State | Stripe test method producing `processing` state + delayed webhook | Order remains non-paid until authoritative `payment_intent.succeeded` |
| 8 | Duplicate Submission & Idempotency | Repeat checkout confirm with same `Idempotency-Key` | Identical order & single Stripe `pi_*` (`fq-pi-{id}` key) |
| 9 | Uncertain Network Outcome Reconciliation | Simulate timeout/interruption followed by server `/reconcile` or webhook | State converges cleanly without duplicate charge or double refund |
| 10 | Manual Capture (when enabled) | `capture_method: "manual"` -> `amount_capturable_updated` -> `POST /api/v1/admin/orders/{id}/payments/capture` | Single capture; second capture rejected |
| 11 | Cancel Eligible PaymentIntent | `POST /api/v1/admin/orders/{id}/payments/cancel` | Stripe `canceled` + reservations released |
| 12 | Full Test Refund | `POST /api/v1/admin/orders/{id}/refunds` -> real `POST /v1/refunds` | Sanitized `re_*` ID, `orders.payment_status = 'refunded'` |
| 13 | Partial Test Refunds | Multiple sequential partial refunds | Accurate remaining balance & `partially_refunded` -> `refunded` |
| 14 | Over-Refund Rejection | Refund exceeding remaining captured amount | Rejected with `409 REFUND_EXCEEDS_CAPTURED_AMOUNT` before calling Stripe |
| 15 | Repeated Refund Request | Replay identical refund idempotency key | Single Stripe `re_*` returned; no duplicate refund |
| 16 | Native Webhook Protocol & Rotation | Raw body, multi-`v1` header, `300s` replay guard, secret rotation grace window, duplicate & out-of-order events, tenant isolation | `evt_*` ID, event type, `livemode: false`, processing ID, final DB state |

---

## 5. Evidence Retention & Gate Closure Criteria

Record sanitized evidence in `reports/phase-5/P5-06-stripe-test-mode-execution.md` (or subsequent milestone report) containing ONLY:
- Stripe object/event/request IDs (`pi_*`, `re_*`, `ch_*`, `evt_*`, `req_*`)
- `livemode: false` marker
- FERQORA request/processing ID, UTC timestamp, and final order/payment status
- Zero keys, zero signing secrets, zero `client_secret` values, zero card numbers

`STRIPE-TEST-01` transitions to **`PASS`** strictly after all applicable API and webhook scenarios succeed against real `https://api.stripe.com` and any discovered defects are fixed, regression-tested, and re-verified.
