# 39 — FERQORA Master Production Roadmap (`Community` → `Enterprise` → `Cloud`)

- **Document ID:** `FERQORA-MASTER-PRODUCTION-ROADMAP`
- **Baseline:** `v2.0.0-preview.1` (Apache-2.0 Self-Hosted Community + Enterprise v2.0 + Cloud Control Plane & Ecosystem Tooling, `PostgreSQL 16` Schema `v28`, `23` Rust Crates, `243` OpenAPI 3.1 Operations, `100%` Axum parity)
- **Active Repository Scope:** `duongtm69/ferqora` (Public Apache-2.0 Core covering `Community`, `Enterprise v2.0`, Cloud Control Plane cell orchestration templates/CLI, and Ecosystem Registry/LTS tooling; live commercial SaaS hosting & external approvals remain `EXTERNAL_GATE_PENDING`).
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
| **M2.1 — Visual Drag-and-Drop Theme Section Editor (`Migration 0020`)** *(PR #29)* | `theme_page_layouts` & `theme_layout_revisions` in `ferqora-content`; `@ferqora/theme-sdk` section contract; Admin drag-and-drop builder with sandboxed draft preview iframe, server-side HTML XSS sanitization, and 1-click revision rollback. | Draft edits isolated from live storefront; publish/rollback invalidates ETag immediately. | **DONE** |
| **M2.2 — Multi-Location Intelligent Inventory Routing & Split Shipments (`Migration 0021`)** *(PR #29)* | `inventory_routing_policies` across `ferqora-inventory`, `ferqora-shipping`, `ferqora-checkout`, and `ferqora-orders`; fewest-splits / nearest-region fulfillment routing with deterministic `(variant_id, location_id)` lock ordering. | 50-way multi-warehouse checkout contention test: `0` deadlocks, `0` oversells, exact `i128` shipping/tax pro-ration. | **DONE** |
| **M2.3 — Gift Cards, Store Credit Double-Entry Ledger & Async Bulk Import/Export (`Migration 0022`)** *(PR #29)* | Append-only `gift_cards`, `gift_card_transactions`, `customer_store_credit_ledgers` (SHA-256 hashed codes, DB balance-non-negative triggers) + `apps/worker` streaming CSV/JSON catalog/inventory/customer import/export jobs. | 20-way concurrent gift-card redemption test never exceeds balance; 50k-SKU async import verified with row-level error report. | **DONE** |
| **M2.4 — Cohort/Funnel Analytics & Extended Gateways/Tax/Search (`Migration 0023`)** *(PR #29)* | Pre-aggregated `analytics_daily_store_metrics`, `analytics_cohort_retention`, `analytics_checkout_funnel` in `ferqora-observability`; production `VNPay` / `PayPal` (`PaymentProviderPort`), `Stripe Tax` (`TaxProviderAdapterPort`), and optional `Valkey` + `Meilisearch`/`Typesense` adapters (`ADR-012`). | Analytics queries `< 100ms` without locking `orders`; signed webhook & parity tests pass across all adapters. | **DONE** |

---

### Wave 3 — `FERQORA Enterprise / Advanced Commerce v2.0` (`Phase 6`)

| Milestone | Scope (Crates / Migrations / Apps) | Production Gate (`PASS` Criteria) | Status |
|---|---|---|---|
| **M3.1 — B2B Organizations, Contract Price Lists & Quotes (`Migration 0024`)** *(PR #30)* | `b2b_organizations`, `b2b_company_members`, Net `15/30/60` credit terms, contract price lists, B2B VAT/TIN reverse charge (`PgB2bOrganizationRepository`), and `Quotes` workflow (`Draft → Approved → Order`, `PgB2bQuoteRepository`). | Over-limit B2B orders block until Approver sign-off; reverse-charge tax exemption & credit enforcement verified on PG16. | **DONE** |
| **M3.2 — Composite Products, Bundles & Grouped Links (`Migration 0025`)** *(PR #30)* | `product_bundle_components` and `product_grouped_links` across `ferqora-catalog` (`PgBundleRepository`) & `ferqora-inventory` (`PgBundleInventoryRepository::reserve_bundle_atomic`). | Deterministic `FOR UPDATE` component lock ordering; out-of-stock child blocks bundle purchase with zero partial deduction. | **DONE** |
| **M3.3 — Sandboxed WebAssembly Synchronous Policy Hooks (`Migration 0026`)** *(PR #30)* | Pure-Rust `#![forbid(unsafe_code)]` WASM MVP interpreter & SHA-256 registry in `ferqora-extension` (`wasm_sandbox.rs`) enforcing strict fuel budget, `<= 16 MiB` memory, and zero host/WASI imports. | Host/WASI imports fail closed; infinite-loop WASM bombs abort deterministically on fuel exhaustion. | **DONE** |
| **M3.4 — POS Channel Connector & Storefront GraphQL Read API (`Migration 0027`)** *(PR #30)* | `pos_registers`, `pos_shifts`, offline idempotent POS sync & shift reconciliation (`PgPosRepository`); read-only `POST /api/v2/storefront/graphql` bounded by depth `<= 8` & complexity `<= 64`. | Offline POS replay idempotent; shift close reconciles 100%; mutations, `__schema`, and over-depth GraphQL blocked pre-DB. | **DONE** |
| **M3.5 — Shopify & Magento 2 Financial-Reconciled Migrator (`crates/ferqora-migrator`)** *(PR #30)* | `ferqora migrate-import --platform shopify|magento2` importing legacy order snapshots with SHA-256 idempotency and exact minor-unit financial reconciliation. | Live PG16 re-import skips duplicates idempotently and verifies exact `source_total_minor == reconciled_db_total_minor`. | **DONE** |
| **M3.6 — Enterprise OIDC/SAML SSO, SCIM, Statutory E-Invoicing & SIEM (`Migration 0028`)** *(PR #30)* | Enterprise SSO + instant SCIM session revocation (`PgEnterpriseIdentityRepository`), statutory e-invoicing (`vn_decree_70`, `eu_peppol_ubl_2_1`, `PgEInvoiceRepository`), and `FQMF2` SIEM NDJSON exporter (`PgSiemRepository`). | SCIM deactivation immediately revokes federated staff session; VN Decree 70 / Peppol XML + SIEM NDJSON export verified on PG16. | **DONE** |

---

### Wave 4 — `FERQORA Cloud` (`Phase 7`, Private Control Plane Repo `duongtm69/ferqora-cloud`)

*Executed ONLY after `FERQORA Community v1.0.0 GA` is battle-tested in production:*

| Milestone | Scope | Production Gate (`PASS` Criteria) | Status |
|---|---|---|---|
| **M4.1 — Cell Control Plane & Outage Survival (`crates/ferqora-cloud-control-plane`, `ferqora cloud cell-plan`)** *(PR #31)* | `crates/ferqora-cloud-control-plane` (`plan_tenant_cell`, `evaluate_outage_survival`), `deploy/cloud/tenant-cell-compose.yml` & `helm-values-cell.yaml` per-tenant PG16/KMS/R2 isolation. | Unit & live PG16 tests confirm `control_plane_required_for_runtime == false` and healthy data plane when control plane is offline. | **DONE** |
| **M4.2 — Custom Domain Auto-TLS & Canary Fleet Rollback (`deploy/cloud/canary-rollout-policy.yaml`)** *(PR #31)* | `verify_dns_and_issue_tls` (FQDN/challenge/CNAME guards) and `evaluate_canary_rollout` (`/readyz` quorum, 5xx `<= 100bps`, `p95 <= 350ms`) auto-rollback evaluator. | Adversarial DNS mismatch & degraded `/readyz` tests deterministically trigger `FailedVerification` & `AutoRollback`. | **DONE** |
| **M4.3 — Fleet R2 WORM PITR & Time-Bounded Support Grants (`ferqora cloud verify-pitr|support-grant`)** *(PR #31)* | `ferqora.backup.envelope.v2` RPO (`<= 15m`) / RTO (`<= 60m`) + WORM verifier and fail-closed `<= 4h` owner-approved support grants logged immutably to `audit_events`. | Rejects missing `owner_approval_ref`, TTL `> 4h`, expired grants, and unencrypted/stale PITR snapshots on PG16. | **DONE** |
| **M4.4 — Isolated SaaS Billing & 1-Click Community Exit Export (`ferqora cloud exit-export`)** *(PR #31)* | `BillingCompartment::PlatformSaasSubscriptions` guard & live PG16 checksummed `ferqora.community_exit.v1` exporter for portable self-hosted Compose boot. | Compartment violations blocked fail-closed; live PG16 `exit-export` produces valid SHA-256 snapshot & sanitized `.env` template. | **DONE** |
| **M4.5 — Commercial Legal/DPA, PCI SAQ A & Country Activation** | *(External non-code gates — see [docs/40-cloud-legal-dpa-and-pci-readiness.md](40-cloud-legal-dpa-and-pci-readiness.md))* Published ToS/Privacy/DPA (GDPR, PDPL, CCPA), QSA-verified PCI DSS v4.0.1 SAQ A (`6.4.3`, `11.6.1`), and audited promotion of `platform_country_readiness` from `0/249` to approved cohorts. | Signed legal, tax, and QSA evidence recorded in `readiness_evidence_records`. | **EXTERNAL_GATE_PENDING** |

---

### Wave 5 — Ecosystem Directory, LTS Cadence & Global Scale (**DONE** *(PR #31)*)

- **Automated Verification & Ed25519 Signing Pipeline:** [scripts/verify_registry_package.py](../scripts/verify_registry_package.py) + [tests/contract/test_ecosystem_registry_pipeline.py](../tests/contract/test_ecosystem_registry_pipeline.py) enforcing SemVer 2.0.0, XSS/script guards, deterministic `CONTENT_DIGEST.sha256`, and detached `SIGNATURE.ed25519` verification via OpenSSL (`4/4` adversarial checks pass).
- **LTS Release Branches & Deprecation Enforcement:** [docs/41-lts-lifecycle-and-ecosystem-registry.md](41-lts-lifecycle-and-ecosystem-registry.md) + [scripts/validate_lts_deprecation_policy.py](../scripts/validate_lts_deprecation_policy.py) enforcing `release/1.x` & `release/2.x` policies and the 12-month `/api/v1/*` deprecation guarantee in [GOVERNANCE.md](../GOVERNANCE.md).
- **Quarterly DR & Supply-Chain Audit Automation:** [scripts/run_quarterly_dr_and_supply_chain_audit.py](../scripts/run_quarterly_dr_and_supply_chain_audit.py) automating 12/12 contract, MSRV/DAG/unsafe, secret-scan, backup envelope DR (`16/16`), LTS deprecation, and ecosystem registry verification checks (`M1.5` & `M4.5` external pentest/QSA/counsel sign-offs remain `EXTERNAL_GATE_PENDING`).
