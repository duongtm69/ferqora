# Changelog

All notable changes to FERQORA are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Publication Status Notice:** `v0.5.14-preview.1` is an **unsigned, source-only** Pre-1.0 Community Preview release. Pre-built public GHCR container images and cryptographically signed releases remain on the roadmap.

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
