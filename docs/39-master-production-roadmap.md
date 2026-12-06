# 39 — FERQORA Master Production Roadmap (`Community` → `Enterprise` → `Cloud`)

- **Document ID:** `FERQORA-MASTER-PRODUCTION-ROADMAP`
- **Baseline:** `v0.6.0-preview.1` (Apache-2.0 Self-Hosted Community Release Candidate, `PostgreSQL 16` Schema `v19`, `21` Rust Crates, `202` OpenAPI 3.1 Operations)
- **Active Repository Scope:** `duongtm69/ferqora` (Public Apache-2.0 Core covering `Community` and `Enterprise` commerce capabilities); `FERQORA Cloud` Control Plane (`Phase 7`) is isolated to a dedicated private repository (`duongtm69/ferqora-cloud`) after `v1.0.0 GA`.
- **Last Updated:** `2026-12-06`

---

## 1. Non-Negotiable Production Invariants (All Waves)

Every wave, milestone, and Pull Request must preserve these foundational engineering and financial guarantees:

1. **Zero Crippled Open-Source Core (`ADR-009`, `ADR-010`):**
   - `FERQORA Community` and `V1.1`/`V2.0` commerce engine modules live in Apache-2.0 `duongtm69/ferqora` with zero artificial SKU/order/staff/GMV limits and zero mandatory phone-home.
2. **Memory Safety & Acyclic Crate Boundaries (`ADR-002`, `ADR-013`):**
   - `#![forbid(unsafe_code)]` across all workspace crates (`0` `unsafe` blocks), MSRV `1.89.0`, zero copyleft dependencies, and strict `L0 → L1 → L2 → L3 → L4 → Apps` DAG verified by `tests/contract/validate_dag.py`.
3. **Integer Financial Precision & Concurrency Safety (`ADR-003`, `ADR-011`):**
   - Zero `f32`/`f64` for money; all monetary amounts use `ferqora_foundation::Money` (`i64` minor units + `i128` pro-rata remainder distribution).
   - Deterministic `(variant_id, location_id)` `FOR UPDATE` locking, composite `(store_id, id)` foreign keys, immutable order snapshots, and DB ceiling triggers.
4. **Migration, Contract & Security Parity (`ADR-004`):**
   - Forward-only paired `.up.sql` / `.down.sql` migrations (`0001..0028+`) verified via forward/down/forward round-trips.
   - 100% parity across Axum router ↔ `specs/openapi-v1.yaml` ↔ `@ferqora/sdk` (`tests/contract/validate_openapi.py`).
   - All secrets encrypted at rest using `FQMF2` ChaCha20-Poly1305 AEAD (`FERQORA_MASTER_KEY`), RBAC + Step-Up MFA enforced on sensitive admin operations, and SSRF DNS-pinning enforced on outbound network transports.
5. **Contribution & Release Discipline:**
   - Every commit carries a DCO 1.1 `Signed-off-by:` trailer (`git commit -s`), passes full CI (`ci.yml`), and merges via Pull Request into `main`.

---

## 2. End-to-End 5-Wave Architecture & Delivery Flow

```mermaid
flowchart LR
  W1["Wave 1: Community v1.0.0 GA<br/>(Deps, Transactional Email, Onboarding, SEO/KPI, GHCR/Pilot/Pentest)"] --> W2["Wave 2: Community v1.1 (P1)<br/>(Visual Theme Editor, Multi-Warehouse Routing, Gift Cards/Bulk, Analytics & Gateways)"]
  W2 --> W3["Wave 3: Enterprise v2.0 (Phase 6)<br/>(B2B Quotes/Contracts, Bundles, WASM Hooks, POS, Migrator, SSO/E-Invoice)"]
  W1 --> W4["Wave 4: FERQORA Cloud (Phase 7)<br/>(Per-Tenant Cell Control Plane, Auto-TLS, R2 PITR Fleet, 1-Click Exit Export)"]
  W3 --> W5["Wave 5: Ecosystem & Scale<br/>(Extension/Theme Directory, LTS 1.x/2.x, Multi-Region)"]
  W4 --> W5
```

---

## 3. Detailed Wave Breakdown & Production Acceptance Gates

### Wave 1 — `FERQORA Community` → `v1.0.0 Stable GA` (Closing Phase 5)

| Milestone | Scope (Crates / Migrations / Apps / Tooling) | Production Gate (`PASS` Criteria) | Status |
|---|---|---|---|
| **M1.1 — Dependency Hygiene & Roadmap Baseline** *(PR #24)* | Triage initial Dependabot PRs, pin SemVer-major ignore rules in `.github/dependabot.yml` to preserve MSRV `1.89.0`, and establish `docs/39-master-production-roadmap.md`. | `0` broken open PRs; `ci.yml` green on `main`; `0` compiled Cargo/prod npm vulnerabilities. | **DONE** |
| **M1.2 — Production Transactional Email Engine (`Migration 0019`)** *(PR #26)* | `store_email_configs` (AEAD encrypted credentials), `email_deliveries` (`FOR UPDATE SKIP LOCKED` retry/DLQ + tombstone suppression & PII ciphertext wipe), `EmailTransportPort` (`ConsoleSink`, `SmtpEmailTransport` with `tokio-rustls` STARTTLS/Implicit TLS + CRLF sanitization, `ResendHttpsTransport`), bilingual `en-US`/`vi-VN` templates, Worker fan-out, Admin API + OpenAPI + SDK + Admin UI (`/settings/notifications`). | Live PG16 + TCP mock SMTP integration test `PASS`; zero plaintext secrets/PII in DB or logs. | **DONE** |
| **M1.3 — 6-Step Guided Onboarding Wizard, Storefront SEO & V1 KPI Benchmark** *(PR #27)* | `store_onboarding_states` (`Migration 0019`), `GET/PUT /api/v1/admin/onboarding` + OpenAPI + SDK, Admin `/onboarding` 6-step wizard + Overview banner, Storefront JSON-LD (`WebSite`, `CollectionPage`, `BreadcrumbList`, `Product` `@graph`), WCAG 2.2 AA verification, and `scripts/benchmark_v1_kpi.py`. | Measured release PG16 KPIs (`read p50=15.15ms, p95=34.69ms <= 150ms`; `confirm p50=102.68ms, p95=259.91ms <= 350ms`; `5/5` confirmed / `20/20` rejected / `0` oversells). | **DONE** |
| **M1.4 — Automated GA Readiness Rehearsal & CLI Doctor (`v0.6.0-preview.1`)** *(PR #28)* | `ferqora doctor` v19 + `queue.email_deliveries` diagnostics, `scripts/run_wave1_ga_readiness_drill.py` (clean-room `v1..v19`, rollback/re-upgrade, bootstrap, onboarding `6/6`, SMTP outbox dispatch + PII wipe, AEAD `envelope.v2` 16/16 DR check, KPI benchmark). | `WAVE1_GA_READINESS_DRILL_PASSED` on live PG16 release binaries + `v0.6.0-preview.1` pre-release published with green `main` CI. | **DONE** |
| **M1.5 — External Production GA Gates (`v1.0.0 GA`)** | *(External non-code gates)* Public immutable APK mirror + 5 dual-arch GHCR images (`AUTH-02..AUTH-05`), isolated Staging 14-step + R2 WORM PITR drill (`RPO <= 15m`, `RTO <= 60m`), BYO Stripe Live penny test (`AUTH-06`), 3 independent 30-day pilot stores (`US`/`EU`/`VN`), independent 16-domain pentest + retest (`AUTH-08`), and trademark/IP counsel clearance (`AUTH-07`). | All external written clearances & signed artifacts verified prior to tagging `v1.0.0`. | **EXTERNAL_GATE_PENDING** |

---

### Wave 2 — `FERQORA Community v1.1` (Complete `P1` Feature Set)

| Milestone | Scope (Crates / Migrations / Apps) | Production Gate (`PASS` Criteria) | Status |
|---|---|---|---|
| **M2.1 — Visual Drag-and-Drop Theme Section Editor (`Migration 0020`)** | `theme_page_layouts` & `theme_layout_revisions` in `ferqora-content`; `@ferqora/theme-sdk` section contract; Admin drag-and-drop builder with sandboxed draft preview iframe, server-side HTML XSS sanitization, and 1-click revision rollback. | Draft edits isolated from live storefront; publish/rollback invalidates ETag immediately. | **PLANNED** |
| **M2.2 — Multi-Location Intelligent Inventory Routing & Split Shipments (`Migration 0021`)** | `inventory_routing_policies` across `ferqora-inventory`, `ferqora-shipping`, `ferqora-checkout`, and `ferqora-orders`; fewest-splits / nearest-region fulfillment routing with deterministic `(variant_id, location_id)` lock ordering. | 50-way multi-warehouse checkout contention test: `0` deadlocks, `0` oversells, exact `i128` shipping/tax pro-ration. | **PLANNED** |
| **M2.3 — Gift Cards, Store Credit Double-Entry Ledger & Async Bulk Import/Export (`Migration 0022`)** | Append-only `gift_cards`, `gift_card_transactions`, `customer_store_credit_ledgers` (SHA-256 hashed codes, DB balance-non-negative triggers) + `apps/worker` streaming CSV/JSON catalog/inventory/customer import/export jobs. | 20-way concurrent gift-card redemption test never exceeds balance; 50k-SKU async import verified with row-level error report. | **PLANNED** |
| **M2.4 — Cohort/Funnel Analytics & Extended Gateways/Tax/Search (`Migration 0023`)** | Pre-aggregated `analytics_daily_store_metrics`, `analytics_cohort_retention`, `analytics_checkout_funnel` in `ferqora-observability`; production `VNPay` / `PayPal` (`PaymentProviderPort`), `Stripe Tax` (`TaxProviderAdapterPort`), and optional `Valkey` + `Meilisearch`/`Typesense` adapters (`ADR-012`). | Analytics queries `< 100ms` without locking `orders`; signed webhook & parity tests pass across all adapters. | **PLANNED** |

---

### Wave 3 — `FERQORA Enterprise / Advanced Commerce v2.0` (`Phase 6`)

| Milestone | Scope (Crates / Migrations / Apps) | Production Gate (`PASS` Criteria) | Status |
|---|---|---|---|
| **M3.1 — B2B Commerce: Organizations, Contract Price Lists & Quotes (`Migration 0024`)** | `b2b_organizations`, `b2b_company_members` (Buyer / Approver / Admin), Net `15/30/60` credit terms, tiered & contract price lists, B2B VAT/TIN validation (`supports_b2b_reverse_charge`), and `Quotes` workflow (`Draft → Submitted → Approved → Checkout`). | Over-limit B2B orders block until Approver sign-off; reverse-charge tax exemption enforced atomically. | **PLANNED** |
| **M3.2 — Composite Products: Configurable, Bundle & Grouped (`Migration 0025`)** | `product_bundle_components` and `product_grouped_links` across `ferqora-catalog`, `ferqora-inventory`, and `ferqora-checkout` with atomic multi-SKU reservation and `i128` component-level refund allocation. | Out-of-stock child component blocks bundle purchase; partial component refund reconciles to exact minor unit. | **PLANNED** |
| **M3.3 — `wasmtime` Sandboxed Synchronous Policy Hooks (`Migration 0026`)** | SHA-256 verified `.wasm` extension modules inside `ferqora-extension` for synchronous shipping, discount, and checkout policy evaluation with hard limits (`<= 50ms` fuel, `<= 16 MiB` memory, zero WASI network/FS). | Adversarial infinite-loop / OOM / host-escape WASM tests abort deterministically within `50ms`. | **PLANNED** |
| **M3.4 — POS Channel Connector & Storefront GraphQL Read API (`Migration 0027`)** | `pos_registers`, `pos_shifts`, cash-drawer reconciliation, idempotent offline-tolerant POS order sync; optional read-only `/api/v2/storefront/graphql` bounded by query depth `<= 8` and complexity limits. | POS shift close reconciles 100% to `payment_transactions`; over-depth GraphQL rejected before DB execution. | **PLANNED** |
| **M3.5 — Magento 2 & Shopify Financial-Reconciled ETL Migrator (`crates/ferqora-migrator`)** | `ferqora migrate-import --source shopify|magento2` importing catalog, variants, customers, immutable historical order snapshots, and SEO 301 `redirects` with deterministic financial hash reconciliation. | 10k-order Shopify & Magento 2 fixtures migrate with 100% record, currency, tax, and refund parity. | **PLANNED** |
| **M3.6 — Enterprise OIDC/SAML SSO, SCIM, Statutory E-Invoicing & SIEM (`Migration 0028`)** | Enterprise staff OIDC / SAML 2.0 SSO + SCIM deprovisioning in `ferqora-identity`; outbox-driven e-invoicing connectors (VN Decree 70, EU ViDA / Peppol UBL); OpenTelemetry/SIEM `audit_events` sink. | Instant SCIM revocation terminates active staff sessions; generated e-invoice payloads validate against statutory schemas. | **PLANNED** |

---

### Wave 4 — `FERQORA Cloud` (`Phase 7`, Private Control Plane Repo `duongtm69/ferqora-cloud`)

*Executed ONLY after `FERQORA Community v1.0.0 GA` is battle-tested in production:*

| Milestone | Scope | Production Gate (`PASS` Criteria) | Status |
|---|---|---|---|
| **M4.1 — Cell Control Plane (`ADR-008`)** | Rust provisioning operator creating isolated per-tenant PostgreSQL 16 DBs, KMS `FERQORA_MASTER_KEY` envelopes, S3/R2 bucket prefixes, and stateless runtime cells. | Verified **Control Plane Outage Survival**: storefront checkout succeeds 100% while control plane is offline. | **PLANNED** |
| **M4.2 — Custom Domain Auto-TLS & Canary Fleet Upgrades** | Automated DNS verification, ACME TLS issuance, Edge CDN/WAF routing, and progressive canary upgrades with automatic `/readyz` rollback. | Zero-downtime schema + binary upgrade verified across canary cells. | **PLANNED** |
| **M4.3 — Fleet R2 WORM PITR & Time-Bounded Support Grants** | Automated encrypted `envelope.v2` + WAL archiving (`RPO <= 15m`, `RTO <= 60m`) and strict zero-default-impersonation `<= 4h` owner-approved support grants logged in `audit_events`. | Live multi-tenant PITR drill passes SLO; unauthorized operator access attempts fail closed. | **PLANNED** |
| **M4.4 — Isolated SaaS Billing & 1-Click Community Exit Export** | Dedicated platform Stripe subscription billing (strictly separated from merchant sales funds) and 1-click full `pg_dump` + media export compatible with self-hosted Community. | Exported cloud bundle boots cleanly on self-hosted Docker Compose with verified checksums. | **PLANNED** |
| **M4.5 — Commercial Legal/DPA, PCI SAQ A & Country Activation** | Published ToS/Privacy/DPA (GDPR, PDPL, CCPA), QSA-verified PCI DSS v4.0.1 SAQ A (`6.4.3`, `11.6.1`), and audited promotion of `platform_country_readiness` from `0/249` to approved cohorts. | Signed legal, tax, and QSA evidence recorded in `readiness_evidence_records`. | **PLANNED** |

---

### Wave 5 — Ecosystem Directory, LTS Cadence & Global Scale

- Automated verification & signing pipeline for the **FERQORA Theme & Extension Registry**.
- Long-Term Support (**LTS**) release branches (`1.x`, `2.x`) honoring the 12-month API deprecation guarantee in [GOVERNANCE.md](../GOVERNANCE.md).
- Quarterly disaster-recovery PITR drills, dependency supply-chain audits, and external penetration testing cadence.
