# 38 — FERQORA CI Regression Coverage, Migration v11 Assertions & Workflow Runtime Guide

**Document ID:** `FERQORA-DOC-38-CI-REGRESSION-COVERAGE`  
**Workflows Covered:** `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/workflows/stripe-test-mode.yml`  
**Validators:** `scripts/validate_workflows.py`, `tests/contract/validate_migrations.py`  
**Last Updated:** `2026-11-22`

---

## 1. CI Job Architecture & Full E2E Regression Coverage (`.github/workflows/ci.yml`)

FERQORA's CI pipeline enforces least-privilege top-level `permissions: {}`, explicit job timeouts, immutable 40-character commit SHA action pinning (`node24` / `composite`), and isolated per-suite execution across **9 jobs**:

| # | Exact Job ID | Scope & Executed Verification | Trigger |
|---:|---|---|---|
| 1 | `contracts-security-sdks` | `validate_workflows.py`, `validate_migrations.py`, `validate_secrets.py`, `validate_dag.py`, `validate_openapi.py`, `validate_schemas.py`, `@ferqora/sdk` (`13`), `@ferqora/theme-sdk` (`8`), `@ferqora/extension-sdk` (`6`), `starter-app` (`3`), `test_release_verification.py` (`8`) | PR, push, dispatch, weekly cron |
| 2 | `rust-msrv-check` | Full workspace compilation check on MSRV Rust `1.89.0` (`--locked`) | PR, push, dispatch, weekly cron |
| 3 | `frontend-apps` | `apps/admin` & `apps/storefront` lint, typecheck, Vitest (`7/7` + `12/12`), Vite builds, plus explicit P5-05 `stripe-payment.test.tsx` (`5/5`, local Vitest) | PR, push, dispatch, weekly cron |
| 4 | `rust-and-postgres-invariants` | Live PG16 deterministic sorted `v1..v11` forward -> `v11..v1` down -> `v1..v11` forward, SQL assertions proving `MAX(version)=11` & `store_stripe_configs`/`payment_intents`/`payment_refunds` Stripe columns, `cargo fmt`, `clippy -D warnings`, full `102/102` workspace tests, explicit `phase5_stripe_integration` (`3/3`, local loopback HTTP mock), and compiled `ferqora` CLI starter validation | PR, push, dispatch, weekly cron |
| 5 | `docker-build-and-security-scan` | Community/Dev/Pilot Compose config validation, all 5 multi-stage production Docker builds, and Trivy `CRITICAL` scans (`ferqora-api`, `ferqora-worker`) | PR, push, dispatch, weekly cron |
| 6 | `e2e-p5-01-clean-room-install` | **P5-01** (`tests/e2e/self_hosted_installation_e2e.py` — `15` checks, clean-room 5-image Compose build, headless Chromium Admin & Storefront, `v10->v11` live upgrade, backup/restore) | Push, dispatch, weekly cron (gated on core jobs) |
| 7 | `e2e-p5-02-developer-ecosystem` | **P5-02** (`tests/e2e/developer_ecosystem_e2e.py` — `8` checks, isolated PG16 container, `npm pack` SDK imports, CLI theme/extension init & validate, live Chromium theme render, signed extension webhooks) | Push, dispatch, weekly cron (gated on core jobs) |
| 8 | `e2e-p5-03-pilot-readiness-dr` | **P5-03** (`tests/e2e/pilot_readiness_e2e.py` — `8` checks, hardened `deploy/pilot/` stack, commerce lifecycle, scheduled backup & isolated DR restore, `v10->v11` upgrade & rollback, bounded load) | Push, dispatch, weekly cron (gated on core jobs) |
| 9 | `e2e-p5-04-rpo-rto-drill` | **P5-04** (`tests/e2e/rpo_rto_validation_drill.py` — isolated 7-stage RTO & RPO cutoff drill on hardened pilot Compose stack) | Push, dispatch, weekly cron (gated on core jobs) |

### Why Separate E2E Jobs Instead of Parallel Execution in One Job
Each of P5-01 (`18880`), P5-02 (`55432`/`18180`/`18181`/`18787`), P5-03 (`18890`/`18895`), and P5-04 (`18910`/`18915`) launches its own isolated PostgreSQL 16 + Docker Compose stack or service set. Running each suite in its own dedicated GitHub-hosted `ubuntu-latest` VM eliminates host port collisions, container name interference, and filesystem cross-contamination while enabling parallel CI completion and clean per-suite status reporting.

### Sanitized Diagnostic Artifacts (`retention-days: 7`)
Every E2E job collects ONLY sanitized diagnostics (`p5-0X-output.log`, `docker ps -a` status table, non-sensitive browser screenshots, and synthetic drill telemetry JSON) in `$RUNNER_TEMP` and uploads with `retention-days: 7` (`if: always()`). Workflows NEVER upload `.env` files, Stripe credentials, webhook secrets, database dumps, cookies, or browser storage.

---

## 2. Automated Migration & CI Consistency Guard (`tests/contract/validate_migrations.py`)

`tests/contract/validate_migrations.py` runs inside `contracts-security-sdks` and `release.yml` pre-flight to fail CI immediately if any of the following drift out of sync:
1. Contiguous paired SQL files `db/migrations/0001_*.{up,down}.sql` .. `NNNN_*.{up,down}.sql` (`11` up / `11` down).
2. `LATEST_SCHEMA_VERSION` and embedded `MIGRATION_NNNN_UP_SQL` constants in `crates/ferqora-foundation/src/lib.rs`.
3. Required migration `0011` Stripe schema structures (`store_stripe_configs`, `payment_intents`, `payment_refunds`).
4. `.github/workflows/ci.yml` migration range label (`v1..v11`), `EXPECTED_SCHEMA_VERSION=11` assertion, and execution of all 4 E2E scripts (`P5-01`–`P5-04`) without misleading job names.

---

## 3. Manual-Only Stripe Test Mode Workflow (`.github/workflows/stripe-test-mode.yml`)

- Triggered **strictly** on explicit `workflow_dispatch` (enforced by `scripts/validate_workflows.py`).
- Requires typing confirmation token `STRIPE-TEST-MODE-AUTHORIZED` and fails closed if `STRIPE_TEST_PUBLISHABLE_KEY`, `STRIPE_TEST_SECRET_KEY`, or `STRIPE_TEST_WEBHOOK_SECRET` are missing or contain any non-test / live prefix (`pk_live_`, `sk_live_`, `rk_live_`).
- Stages temporary mode-`0600` `*_FILE` secrets strictly under `$RUNNER_TEMP`, scrubs them in `if: always()`, and never prints secret values.
- **Governance Note:** On a personal free GitHub plan, private repos cannot enforce GitHub Environment reviewers (`HTTP 403`). Do not populate GitHub secrets or dispatch this workflow until explicitly authorized by the project owner.
