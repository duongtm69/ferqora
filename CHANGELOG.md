# Changelog

All notable changes to FERQORA are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Publication Status Notice:** `v0.6.0-preview.1` (and earlier `v0.5.14-preview.1`) are **unsigned, source-only** Pre-1.0 Community Preview releases. Pre-built public GHCR container images and cryptographically signed releases remain on the roadmap.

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
