# 05 — Threat Model (STRIDE + OWASP ASVS 5.0 L2), Security Controls & Operations

**Document ID:** `FERQORA-P0-05`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `VALIDATED (Milestone 0C / 0E Security Gate PASS)`

---

## 1. System Trust Boundaries Diagram

```mermaid
flowchart TB
  subgraph TB1["Trust Boundary 1: Untrusted Public Internet"]
    CUST["Anonymous / Signed-in Shopper Browser"]
    BOT["Automated Bot / Attacker"]
    PROV_WH["Payment Provider Webhook Caller"]
  end

  subgraph TB2["Trust Boundary 2: Merchant Staff & Third-Party Apps"]
    STAFF["Merchant Staff Browser (Admin SPA)"]
    EXT_APP["Out-of-Process Extension App"]
  end

  subgraph TB3["Trust Boundary 3: FERQORA DMZ / Edge"]
    PROXY["TLS 1.3 Reverse Proxy / Rate Limiter"]
    SF_SSR["Next.js Storefront (Publishable Key Only)"]
  end

  subgraph TB4["Trust Boundary 4: FERQORA Privileged Application Runtime"]
    API["ferqora-api (Axum)<br/>Auth/RBAC + Idempotency + Quote Verifier"]
    WRK["ferqora-worker<br/>SSRF-Guarded Webhook Dispatcher + Reconciler"]
  end

  subgraph TB5["Trust Boundary 5: Transactional Data & Secrets Plane"]
    PG[("PostgreSQL 16+<br/>Composite store_id FKs + Financial Triggers")]
    KMS["Master Secret / Envelope Keys"]
  end

  CUST --> PROXY
  BOT --> PROXY
  PROV_WH --> PROXY
  STAFF --> PROXY
  EXT_APP --> PROXY
  PROXY --> SF_SSR
  PROXY --> API
  SF_SSR --> API
  API --> PG
  API --> KMS
  WRK --> PG
  WRK -->|"Egress-Filtered HTTPS"| EXT_APP
```

---

## 2. STRIDE Threat Model & Verification Matrix

| ID | STRIDE Category | Threat Scenario | Attack Vector | Architectural Mitigation | Automated Verification Test |
|---|---|---|---|---|---|
| **TM-01** | **Tampering / Elevation** | Client-side price or discount manipulation during checkout | Attacker sends modified price or stale cart after price increase | Server recomputes all totals from DB snapshots; `confirm` requires matching SHA-256 `quote_fingerprint`; client never passes prices. | `poc_test_quote_fingerprint_tamper_rejected` |
| **TM-02** | **Tampering / Financial** | Double-order or double-charge via concurrent checkout retry storm | Network retry or malicious parallel POSTs to `/checkouts/{id}/confirm` | Mandatory `Idempotency-Key` locked via `UNIQUE (store_id, principal_scope, route, key)` in PG; payload hash mismatch returns `409 Conflict`. | `poc_test_idempotency_replay_and_conflict` |
| **TM-03** | **Tampering / Race Condition** | Flash-sale inventory oversell (`available_to_sell < 0`) | 50+ concurrent checkouts racing for last 5 units of a SKU | Deterministic `SELECT ... FOR UPDATE` on `inventory_balances` ordered by `(variant_id, location_id)` + DB `CHECK (allow_backorder OR (on_hand - reserved - allocated >= 0))`. | `poc_test_concurrent_inventory_no_oversell` |
| **TM-04** | **Spoofing / Replay** | Forged or replayed payment webhook marking unpaid order as `paid` | Attacker posts fake `payment_intent.succeeded` or replays old webhook | Constant-time `HMAC-SHA256` signature check + $\le 300\text{s}$ timestamp window + `UNIQUE (provider, provider_account_ref, provider_event_id)` in `provider_webhook_events`. | `poc_test_webhook_hmac_and_deduplication` |
| **TM-05** | **Tampering / Financial** | Over-refunding an order beyond captured amount via concurrent API requests | Compromised staff or race condition issuing two 60% refunds simultaneously | `trg_payment_refunds_ceiling` locks parent `payment_intents` row `FOR UPDATE` and rejects any refund where cumulative active/succeeded refunds exceed `captured_amount_minor`. | `poc_test_concurrent_refund_ceiling_enforced` |
| **TM-06** | **Information Disclosure (IDOR)** | Cross-store data leak or cross-store foreign-key injection | Attacker attempts to attach `Store B` variant/cart to `Store A` order | Every store-owned table enforces composite `FOREIGN KEY (store_id, <entity>_id) REFERENCES <parent>(store_id, id)` + repository `StoreScopeGuard`. | `poc_test_cross_store_isolation_enforced` |
| **TM-07** | **Repudiation** | Malicious admin modifies placed order line prices or deletes audit logs | Insider attempts `UPDATE order_lines` or `DELETE FROM audit_events` | PostgreSQL triggers `trg_order_lines_immutable`, `trg_audit_events_immutable`, `trg_payment_transactions_immutable`, and `trg_inventory_movements_immutable` block `UPDATE`/`DELETE`. | `poc_test_immutable_snapshots_and_audit_triggers` |
| **TM-08** | **Spoofing / Account Takeover** | Admin credential stuffing or session hijack | Attacker steals staff password or session token | Argon2id password hashing, mandatory TOTP MFA (`mfa_factors`), SHA-256 hashed session tokens in DB, 15-minute MFA step-up required for `refunds.approve`, `payments.manage`, `apps.manage`. | Unit & integration auth/step-up test suite |
| **TM-09** | **Elevation / SSRF** | Malicious extension registers internal webhook URL (`http://169.254.169.254` or `http://127.0.0.1:5432`) | App manifest or webhook subscription targets internal cloud metadata or DB | DB constraint requires `^https://`; worker DNS resolver blocks loopback, RFC1918, link-local (`169.254.0.0/16`), and IPv6 ULA/link-local after resolution before socket connect. | SSRF negative test cases in `ferqora-extension` |
| **TM-10** | **Tampering / Stored XSS** | Malicious HTML/JS injected into `products.description_html` or `pages` | Staff or compromised app injects `<script>` or `onerror=` payload | Server-side allowlist HTML sanitization + strict Content-Security-Policy (`script-src 'self'`, no `unsafe-inline` scripts). | HTML sanitizer unit tests |

---

## 3. OWASP ASVS 5.0 Level 2 Alignment Matrix

| ASVS Domain | Control Requirement | FERQORA Implementation |
|---|---|---|
| **V1 Architecture** | Explicit trust boundaries, threat model, and financial invariants | Documented in `02-architecture.md`, `05-security-operations.md`, `09-state-machines.md`. |
| **V2 Authentication** | Argon2id (`m=64MiB, t=3, p=4`), account lockout backoff, mandatory TOTP MFA for staff, step-up auth | Enforced in `users`, `mfa_factors`, `sessions.step_up_verified_until`. |
| **V3 Session Management** | High-entropy 256-bit tokens stored only as `token_sha256` in DB; `HttpOnly; Secure; SameSite=Lax` + CSRF token | Enforced in `sessions` and `api_keys` tables. |
| **V4 Access Control** | Deny-by-default RBAC (`role_permissions`), store-scoped queries, composite `(store_id, id)` DB foreign keys | Enforced in `11-permissions-and-isolation.md` and `0001_initial_schema.up.sql`. |
| **V5 Validation & Sanitization** | Strongly typed Rust structs + OpenAPI 3.1 validation + parameterized `sqlx` queries (zero string SQL interpolation) | Compile-time enforced by Rust + `sqlx`. |
| **V6 Cryptography** | `pgcrypto`, `HMAC-SHA256` webhooks, envelope encryption (`AES-256-GCM`) for `mfa_factors.secret_ciphertext` & `webhook_secret_ciphertext` | Zero plaintext secrets stored in PostgreSQL. |
| **V7 Error Handling & Logging** | Structured JSON logs with automatic PII/secret redaction; uniform `ApiError` `{code, message, request_id}` | No stack traces or SQL internals leaked to clients. |
| **V8 Data Protection** | Zero raw PAN/CVV storage; GDPR customer anonymization endpoint (`POST /admin/customers/{id}/anonymize`) | Scrubs PII in `customers` & `customer_addresses` while preserving tax/accounting totals. |

---

## 4. Backup, Restore, and Disaster Recovery Runbook

1. **Continuous Backup Strategy:**
   - Daily physical base backup (`pg_basebackup`) + continuous WAL archiving to encrypted S3-compatible object storage (target **RPO <= 15 minutes**, **RTO <= 2 hours**).
   - For lightweight single-VPS self-hosters: automated hourly encrypted `pg_dump -Fc` snapshot with 30-day retention.
2. **Mandatory Restore Verification Criteria:**
   - A backup is considered valid **only** when restored into a disposable PostgreSQL instance and passing the post-restore integrity query:
     - `SELECT count(*) FROM schema_version;`
     - `SELECT count(*) FROM orders WHERE total_minor < 0;` (must be `0`)
     - `SELECT count(*) FROM payment_intents WHERE refunded_amount_minor > captured_amount_minor;` (must be `0`)
     - `SELECT count(*) FROM inventory_balances WHERE NOT allow_backorder AND (on_hand - reserved - allocated) < 0;` (must be `0`)
