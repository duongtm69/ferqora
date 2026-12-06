# 34 — Merchant-Direct Stripe Configuration & Credential Security

**Document ID:** `FERQORA-DOC-34`  
**Milestone:** `P5-05`  
**Schema Version:** `v11` (`0011_phase5_stripe_merchant_integration.up.sql`)

---

## 1. Encryption at Rest (`FQMF2`) & Zero-Plaintext Rule

Per-store Stripe credentials are stored in `store_stripe_configs` using FERQORA's existing **`FQMF2` RFC 8439 ChaCha20-Poly1305 AEAD** envelope (`ferqora_identity::encrypt_secret_aead_fqmf2`):

- **AAD Binding:** Every ciphertext is cryptographically bound to `(store_id, config_id, purpose, key_version)`:
  - `purpose = "stripe_secret_key"` for the merchant's server API key (`rk_test_*` / `sk_test_*` / `rk_live_*` / `sk_live_*`).
  - `purpose = "stripe_webhook_secret"` for active and previous rotation-grace webhook signing secrets (`whsec_*`).
- **Redacted Views Only:** Admin `GET /api/v1/admin/settings/payments/stripe` returns ONLY `secret_key_hint` (e.g., `rk_test_...9999`) and `has_webhook_secret: true`. Plaintext secret keys and webhook secrets are **never** returned by any API endpoint, written to logs, or stored in frontend config.
- **Public Storefront Config:** `GET /api/v1/storefront/payments/config` exposes ONLY `stripe_enabled`, `stripe_mode`, `stripe_publishable_key` (`pk_test_*` / `pk_live_*`), `stripe_status`, and `manual_enabled`.

---

## 2. Recommended Least-Privilege Restricted API Key (`rk_*`)

Prefer Stripe **Restricted API Keys (`rk_test_*` / `rk_live_*`)** over full `sk_*` keys, granting ONLY:

| Stripe Resource | Minimum Required Permission | Used By |
|---|---|---|
| **PaymentIntents** | `Write` | `POST /v1/payment_intents`, `GET /v1/payment_intents/{id}`, `/capture`, `/cancel` |
| **Refunds** | `Write` | `POST /v1/refunds` |
| **All other Stripe resources** (Customers, Payouts, Transfers, Account Settings, Balance) | `None` | Not required for merchant-direct checkout |

---

## 3. Mode Separation & Fail-Closed Guardrails

| Guardrail | Enforcement Point | Result |
|---|---|---|
| **Live Key in Non-Production Env** | `validate_stripe_key_pair` + `resolve_active_credentials` + `process_stripe_webhook_native` | `403 LIVE_STRIPE_FORBIDDEN_IN_NON_PROD` |
| **Cross-Mode Key Mixing** (`pk_live_` + `rk_test_` or `mode=test` + `pk_live_`) | `validate_stripe_key_pair` | `400 STRIPE_KEY_MODE_MISMATCH` |
| **Live Mode Enablement Without Verification** | `PgStripeConfigRepository::upsert_config` | `403 LIVE_STRIPE_VERIFICATION_REQUIRED` — Live mode stays disabled until `verification_evidence_ref` is recorded |
| **Cross-Store Tenant Isolation** | `StoreScopeGuard` + `WHERE store_id = $1` + AAD `owner_id = store_id` | Store B cannot read, rotate, revoke, or decrypt Store A's credentials |
| **Step-Up MFA on All Secret Mutations** | `PUT .../stripe`, `POST .../rotate-secrets`, `DELETE .../stripe/{mode}` | `403` without `PaymentsManage` + active `X-Step-Up-Verified` |

---

## 4. Configuration Status Lifecycle

- `not_configured` — No enabled Stripe configuration for the store.
- `test_configured` — Encrypted `test` credentials saved (`pk_test_*` + `rk_test_*`/`sk_test_*` + `whsec_*`).
- `test_verified` — `test` credentials saved with an explicit `verification_evidence_ref` after completing real Stripe Test Mode verification (`STRIPE-TEST-01`).
- `live_configured` — Encrypted `live` credentials stored in `production` (disabled by default).
- `live_verified` — Authorized `live` credentials with recorded `verification_evidence_ref` (`EXT-STRIPE-LIVE-01`).

---

## 5. Zero-Downtime Rotation & Revocation

1. **Rotate:** `POST /api/v1/admin/settings/payments/stripe/rotate-secrets` (Step-Up MFA) accepts `new_secret_key` and/or `new_webhook_secret` plus `webhook_grace_hours` (`1..=24`, default `6`). During the grace window, inbound `Stripe-Signature` verification accepts **both** the new and previous `FQMF2`-decrypted webhook secrets.
2. **Revoke:** `DELETE /api/v1/admin/settings/payments/stripe/{mode}` (Step-Up MFA) removes the mode's encrypted row, records an audit event, and immediately disables Stripe on `GET /api/v1/storefront/payments/config`.
3. **Reverse Proxy CSP:** `deploy/compose/nginx/proxy.conf`, `proxy-tls.conf.example`, and `deploy/pilot/proxy/pilot-proxy.conf` allow ONLY `https://js.stripe.com` (`script-src`, `frame-src`), `https://hooks.stripe.com` (`frame-src`), and `https://api.stripe.com` (`connect-src`) while preserving `frame-ancestors 'none'`.
