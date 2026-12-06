# Changelog

All notable changes to FERQORA are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Publication Status Notice:** `v2.0.0-preview.1` (and earlier `v0.6.0-preview.1` / `v0.5.14-preview.1`) are **unsigned, source-only** releases. Pre-built public GHCR container images, cryptographically signed releases, QSA PCI SAQ A AoC, legal DPA clearance, external pentests, and 30-day pilot sign-offs (`M1.5`, `M4.5`) remain `EXTERNAL_GATE_PENDING`.

## [2.0.0-preview.1] — 2026-12-06 (Waves 2–5 Engineering Completion — Source-Only, Unsigned)

### Added
- **Wave 2 (`Community v1.1`, `PostgreSQL 16` Schema `v20..v23`, PR #29):** Visual Theme Layout Editor & ETag invalidation (`M2.1`), Multi-Location Intelligent Inventory Routing & Split Shipments verified under 50-way checkout contention (`M2.2`), Gift Cards & Double-Entry Store Credit Ledgers verified under 20-way race + 50k CSV async bulk jobs (`M2.3`), and Pre-Aggregated Analytics + VNPay/PayPal/Stripe Tax/Valkey/Meilisearch adapters (`M2.4`).
- **Wave 3 (`Enterprise v2.0`, `PostgreSQL 16` Schema `v24..v28`, PR #30):**
  - **B2B Commerce (`M3.1`):** `b2b_organizations`, `b2b_company_members`, Net `15/30/60` credit terms, reverse-charge tax support, and `Quotes → Order` enforcement (`ferqora-customer`, `ferqora-orders`).
  - **Composite Bundles & Atomic Reservation (`M3.2`):** `product_bundle_components` & `product_grouped_links` with ordered `FOR UPDATE` multi-SKU bundle reservation (`ferqora-catalog`, `ferqora-inventory`).
  - **Sandboxed WASM Policy Engine (`M3.3`):** Pure-Rust `#![forbid(unsafe_code)]` WebAssembly MVP interpreter in `ferqora-extension` with fuel metering, `<= 16 MiB` memory limit, and fail-closed host/WASI import rejection.
  - **POS Channel & Bounded GraphQL v2 (`M3.4`):** `pos_registers`, `pos_shifts`, offline idempotent POS sync & shift close reconciliation, plus read-only `POST /api/v2/storefront/graphql` guarded pre-DB (depth `<= 8`, complexity `<= 64`).
  - **Financial-Reconciled ETL Migrator (`M3.5`):** Added workspace crate `crates/ferqora-migrator` and CLI `ferqora migrate-import --platform shopify|magento2`.
  - **Enterprise SSO, SCIM, E-Invoicing & SIEM (`M3.6`):** OIDC/SAML SSO with instant SCIM session revocation, VN Decree 70 & EU Peppol UBL 2.1 e-invoicing (`ferqora-tax`), and `FQMF2` encrypted SIEM NDJSON exporter (`ferqora-observability`).
  - **API, SDK & UI Parity:** Expanded `specs/openapi-v1.yaml` to `200` paths / `243` operations (`100%` Axum parity), `@ferqora/sdk` (`26/26`), and Admin UI `/enterprise/v2-0` (`10/10` files / `24/24` Vitest).
- **Wave 4 (`FERQORA Cloud` Control Plane, `M4.1`–`M4.5`, PR #31):**
  - Added workspace crate `crates/ferqora-cloud-control-plane` (`#![forbid(unsafe_code)]`), `deploy/cloud/` Kubernetes/Compose/Canary templates, `ferqora cloud` CLI subcommands (`cell-plan`, `verify-pitr`, `support-grant`, `exit-export`), and [docs/40-cloud-legal-dpa-and-pci-readiness.md](docs/40-cloud-legal-dpa-and-pci-readiness.md).
  - Verified Control Plane Outage Survival, DNS/ACME canary `/readyz` rollback, `ferqora.backup.envelope.v2` PITR SLO (`RPO <= 15m`, `RTO <= 60m`), `<= 4h` owner-approved support grants logged in `audit_events`, isolated `PlatformSaasSubscriptions` billing compartment, and live PG16 1-Click Community Exit export.
- **Wave 5 (Ecosystem Directory, LTS Cadence & Quarterly Audits, PR #31):**
  - Added `scripts/verify_registry_package.py` + `tests/contract/test_ecosystem_registry_pipeline.py` (SemVer, XSS guard, SHA-256 + Ed25519 signature verification), `docs/41-lts-lifecycle-and-ecosystem-registry.md`, `scripts/validate_lts_deprecation_policy.py`, and `scripts/run_quarterly_dr_and_supply_chain_audit.py`.

### External Pending Gates (`M1.5`, `M4.5`)
- Public signed container releases (`EXT-SIGNING-01`), QSA PCI DSS v4.0.1 SAQ A AoC, legal DPA/ToS sign-off, independent external pentest, 30-day multi-region pilot validation, and commercial country cohort promotion (`0/249` active) remain `EXTERNAL_GATE_PENDING`.

## [0.6.0-preview.1] — 2026-12-06 (Wave 1 Community Release Candidate — Source-Only, Unsigned)

### Added
- **Schema Migration `0019` (`PostgreSQL 16` Schema `v19`) & `ferqora doctor` Email Queue Check (`M1.2`, `M1.4`):** Added `store_email_configs`, `email_deliveries` (`FOR UPDATE SKIP LOCKED` retry/DLQ + tombstone suppression + terminal PII ciphertext wipe), and `store_onboarding_states` with verified forward/down/forward migration roundtrips and `queue.email_deliveries` diagnostics in `ferqora doctor`.
- **Transactional Email Notification Engine (`M1.2`):** Added SSRF-safe, CRLF-guarded `EmailTransportPort` (`ConsoleSink`, `SmtpEmailTransport` via `tokio-rustls`, and `ResendHttpsTransport`), `FQMF2` ChaCha20-Poly1305 encrypted SMTP/API credentials at rest, bilingual `en-US`/`vi-VN` HTML-escaped templates, outbox fan-out in `ferqora-worker`, Admin API endpoints (`/api/v1/admin/settings/notifications/email*`), `@ferqora/sdk` methods, and Admin UI (`/settings/notifications`).
- **6-Step Guided Onboarding Wizard & Storefront JSON-LD SEO (`M1.3`):** Added `/api/v1/admin/onboarding` (`202` OpenAPI 3.1 operations, 100% Axum parity), Admin UI `/onboarding` wizard & Overview prompt, and Storefront JSON-LD (`WebSite`, `CollectionPage`, `BreadcrumbList`, `Product`/`Offer`) plus Twitter/OpenGraph SEO tags.
- **Reproducible Wave 1 Verification Harness (`M1.3`, `M1.4`):** Added `scripts/benchmark_v1_kpi.py` (Storefront Read `p50 = 15.15ms` / `p95 = 34.69ms <= 150ms`, Checkout Confirm `p50 = 102.68ms` / `p95 = 259.91ms <= 350ms`, `5/5` confirmed / `20/20` rejected / `0` oversells in 25-way stock contention) and `scripts/run_wave1_ga_readiness_drill.py`.

### Fixed & Optimized
- **Storefront Read Tail Latency (`M1.3`):** Parallelized catalog variant/merchandising queries with `tokio::try_join!` in `ferqora-catalog`, combined store currency + sales-channel queries, and disabled redundant per-acquire SQLx `test_before_acquire` pings in `DbPoolConfig`.
- **Dependency & CI Hygiene (`M1.1`):** Triaged Dependabot PRs and pinned SemVer-major ignore rules in `.github/dependabot.yml` to preserve MSRV `1.89.0`.

## [0.5.14-preview.1] — 2026-12-06 (Public OSS Community Preview — Source-Only, Unsigned)

### Added
- Public Apache-2.0 source release of FERQORA Self-Hosted Community Edition (`21` Rust crates, `196` OpenAPI 3.1 operations, PostgreSQL 16 schema `v18`, Admin & Storefront React SPAs, and `@ferqora/sdk`, `@ferqora/theme-sdk`, `@ferqora/extension-sdk`).
- Community contribution infrastructure: GitHub Issue Forms, Pull Request template, Dependabot configuration, `.editorconfig`, `CODEOWNERS`, and automated DCO 1.1 (`Signed-off-by`) verification in CI.
- Native dual-architecture (`linux/amd64` + `linux/arm64`) container build and deterministic OCI index merge pipeline (`scripts/merge_oci_layouts.py`) verified with zero QEMU, 10/10 APK manifest parity, and pinned Trivy `0.76.2` scans (`CRITICAL/HIGH = 0`).
- Portable self-hosted immutable Alpine APK mirror bootstrapper (`scripts/bootstrap_local_apk_mirror.py`) enabling external operators to fetch, RSA-verify, SHA-256-verify, and serve the locked 84-artifact Alpine package set locally with zero dependency on private infrastructure.
- Comprehensive self-hosted deployment, backup/restore, upgrade/rollback, and troubleshooting documentation (`docs/38-self-hosted-community-edition-guide.md`), `SUPPORT.md`, and `CHANGELOG.md`.
- Encrypted backup envelope (`ferqora.backup.envelope.v2`) and disaster-recovery verification tests.

### Security & Dependencies
- Remediated `RUSTSEC-2026-0592` (`url 2.5.8 -> 2.5.9`) with a dedicated nested `blob:` URL regression test in `ferqora-extension`, and updated yanked `pin-project-lite` (`0.2.17 -> 0.2.19`).
- Enforced fail-closed Alpine RSA key extraction via platform-specific child digests (`scripts/extract_alpine_keys_from_base_images.sh`).
- Maintained strict release-workflow quarantine (`release.yml`) until signed release governance is separately enabled.

### Known Preview Limitations
- **Unsigned & Source-Only:** No pre-built GHCR images or Cosign/Rekor signatures are published in this preview.
- **Container Architecture Verification:** Exact `v0.5.14-preview.1` 5-image Docker Compose runtime is natively verified on `linux/arm64`; `linux/amd64` source builds and CI run natively on GitHub Actions `ubuntu-latest`, while the 3-file Cargo patch container rebuild on `linux/amd64` awaits an operator-configured immutable APK mirror.
- **Alpine Rolling CDN Note:** Upstream `dl-cdn.alpinelinux.org` is rolling and may rotate `APKINDEX.tar.gz` relative to the `2026-12-03` pinned manifest; fail-closed verification rejects mismatches unless pointed at a matching archived snapshot or refreshed manifest.
- **Commercial / Hosted Scope Excluded:** All `249` ISO markets remain `pending_review` (`0` commercially activated); self-hosters are sole Sellers of Record with BYO Stripe / manual payments.

## [0.5.12] — Global Readiness Engineering Foundation (Internal Engineering Milestone)
- PostgreSQL 16 schema `v18` with 249 ISO markets seeded in fail-closed `pending_review` state (`0` commercially activated) and 155 active currencies.
- 21-crate Rust workspace (`MSRV 1.89.0`), 196 OpenAPI 3.1 operations (100% Axum parity), Admin & Storefront SPAs (WCAG 2.2 AA tokens), and TypeScript SDKs (`@ferqora/sdk`, `@ferqora/theme-sdk`, `@ferqora/extension-sdk`).
