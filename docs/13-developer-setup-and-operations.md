# 13 — Developer Setup Guide, Environment Reference, Migration Guide & Worker Runbook

**Document ID:** `FERQORA-P1-13`  
**Version:** `1.5.0-phase5`  
**Date:** `2026-11-20`  
**Status:** `VALIDATED`  
**Companion References:**
- [docs/17-api-sdk-and-database-reference.md](./17-api-sdk-and-database-reference.md) — API (`111/111` live), Merchant Admin Dashboard (`apps/admin`), Responsive Storefront (`apps/storefront`), `@ferqora/sdk` (`109` methods), `@ferqora/theme-sdk`, `ferqora-cli`, and PostgreSQL schema v1–v10 reference.
- [docs/18-self-hosted-operations-and-runbooks.md](./18-self-hosted-operations-and-runbooks.md) — Production Self-Hosted Community Edition 7-service Docker Compose stack, `scripts/install-self-hosted.sh`, `ferqora` CLI operations (`doctor`, `migrate`, `bootstrap-admin`, `storefront-key`, `backup`, `restore`), TLS, backup/restore drills, and upgrade runbooks.

---

## 1. Developer Setup & Local Onboarding Guide (macOS & Linux)

### 1.1 Prerequisites
- **Rust Toolchain:** `rustup` with stable toolchain (`>= 1.89.0`; verified on `1.89.0` and `1.100.0`) + `rustfmt` and `clippy`.
- **Database:** Docker (for disposable `postgres:16-alpine`) or local PostgreSQL 16+.
- **Node.js & Python:** Node.js `>= 20` (for `@ferqora/sdk`) and Python `>= 3.11` with `pyyaml` (for contract & DAG validators).

### 1.2 Quick Start (Local Development)

```bash
# 1. Copy example environment variables
cp .env.example .env

# 2. Start disposable PostgreSQL 16 in Docker
docker run -d --name ferqora-pg16-dev \
  -e POSTGRES_USER=ferqora \
  -e POSTGRES_PASSWORD=ferqora_dev_only \
  -e POSTGRES_DB=ferqora_test \
  -p 55432:5432 postgres:16-alpine

# 3. Export DATABASE_URL and run the full validation & test suite
export DATABASE_URL="postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test"
python3 tests/contract/validate_secrets.py
python3 tests/contract/validate_dag.py
python3 tests/contract/validate_openapi.py
python3 tests/contract/validate_schemas.py
cargo test --workspace -- --test-threads=1

# 4. Bootstrap Initial Store & Owner Account (One-Time Controlled CLI Operation — P4-01)
export FERQORA_ENV=development
export FERQORA_MASTER_KEY="local_dev_master_key_with_at_least_32_characters!"
export FERQORA_SESSION_SECRET="local_dev_session_secret_with_32_chars_minimum!"
export FERQORA_BOOTSTRAP_ADMIN_PASSWORD="StrongInitialOwnerPassword!2026"
cargo run --bin ferqora-api -- bootstrap-admin \
  --store-slug flagship \
  --store-name "Flagship Store" \
  --email owner@ferqora.app \
  --full-name "Store Owner" \
  --currency USD

# 5. Run the API server and Background Worker locally
cargo run --bin ferqora-api
# In a second terminal:
cargo run --bin ferqora-worker
```

### 1.3 Docker Compose Self-Hosted Stack Startup & Shutdown (P5-01 Turnkey Stack)

For complete production self-hosting, TLS configuration, `ferqora` CLI operations, backup/restore drills, and upgrade runbooks, see [docs/18-self-hosted-operations-and-runbooks.md](./18-self-hosted-operations-and-runbooks.md).

```bash
# 1. Generate mode-0600 .env with high-entropy secrets & start the 7-service hardened stack
./scripts/install-self-hosted.sh --domain=shop.example.com --port=8080

# 2. Verify installation health via `ferqora doctor` and reverse proxy probes
docker compose --env-file .env -f deploy/compose/docker-compose.yml exec -T ferqora-api /usr/local/bin/ferqora doctor
curl -i http://localhost:8080/healthz
curl -i http://localhost:8080/readyz

# 3. One-time initial Owner bootstrap + Storefront publishable key issuance
FERQORA_BOOTSTRAP_ADMIN_PASSWORD="StrongInitialOwnerPassword!2026" \
docker compose --env-file .env -f deploy/compose/docker-compose.yml exec -T \
  -e FERQORA_BOOTSTRAP_ADMIN_PASSWORD ferqora-api \
  /usr/local/bin/ferqora bootstrap-admin \
    --store-slug flagship --store-name "Flagship Store" \
    --email owner@ferqora.app --full-name "Store Owner" \
    --currency USD --create-publishable-key

# 4. Graceful Shutdown (preserves pgdata volume)
docker compose --env-file .env -f deploy/compose/docker-compose.yml down
```

> **Developer local port override:** PostgreSQL and `ferqora-api` are isolated on `ferqora_internal` (`internal: true`) by default. To expose them on `127.0.0.1` for local debugging, layer `-f deploy/compose/docker-compose.dev.yml`.

---

## 2. Environment Variable Reference

| Variable | Binary | Required | Default | Validation & Security Rule |
|---|---|:---:|---|---|
| `FERQORA_ENV` | `api`, `worker` | No | `development` | Enum: `development`, `test`, `staging`, `production`. In `production`, rejects any credential containing `dev_only`. |
| `FERQORA_BIND_ADDR` | `api` | No | `0.0.0.0:8080` | `host:port` socket bind address. |
| `DATABASE_URL` | `api`, `worker` | **Yes** | — | Wrapped in `RedactedSecret` (never logged); must start with `postgres://` or `postgresql://`. |
| `FERQORA_MASTER_KEY` | `api`, `worker` | **Yes** | — | Wrapped in `RedactedSecret`; minimum **32 characters** enforced on startup. |
| `FERQORA_SESSION_SECRET` | `api` | **Yes** | — | Wrapped in `RedactedSecret`; minimum **32 characters** enforced on startup. |
| `FERQORA_STRIPE_WEBHOOK_SECRET` | `api` | No | `whsec_dev_stripe_webhook_secret_min_32_bytes` | Wrapped in `RedactedSecret`; minimum **16 characters**. In `production`, must be explicitly set and must not contain `dev_only` or `whsec_dev`. |
| `FERQORA_DB_MAX_CONNECTIONS` | `api` | No | `20` | Must be `1..=90` so pool never exhausts PostgreSQL `max_connections`. |
| `FERQORA_REQUEST_TIMEOUT_MS` | `api` | No | `15000` | Must be `100..=120000` ms. Requests exceeding limit return `504 REQUEST_TIMEOUT`. |
| `FERQORA_MAX_BODY_BYTES` | `api` | No | `1048576` (1 MiB) | Payloads exceeding limit return `413 Payload Too Large`. |
| `FERQORA_CORS_ALLOWED_ORIGINS` | `api` | No | `""` (deny all cross-origin) | Comma-separated origins. Wildcard `*` is strictly rejected (`WILDCARD_CORS_FORBIDDEN`). |
| `FERQORA_TRUST_PROXY_HEADERS` | `api` | No | `false` | When `false`, ignores `X-Forwarded-For` to prevent IP spoofing. |
| `FERQORA_RUN_MIGRATIONS_ON_STARTUP` | `api` | No | `true` | Runs forward-only `MigrationRunner::run_pending_migrations` before accepting traffic. |
| `FERQORA_OTEL_SERVICE_NAME` | `api` | No | `ferqora-api` | OpenTelemetry service name attached to structured request spans. |
| `FERQORA_WORKER_BATCH_SIZE` | `worker` | No | `25` | Must be `1..=500`. Max outbox events / expired reservations claimed per tick. |
| `FERQORA_WORKER_POLL_INTERVAL_MS` | `worker` | No | `1000` | Poll interval between worker ticks in milliseconds. |

---

## 3. Rust Workspace Crate Dependency Map (21 Members)

> Includes `apps/cli` (`ferqora-cli` / binary `ferqora`), added in **P5-01** on top of `ferqora-api`, `ferqora-identity`, `ferqora-foundation`, and `ferqora-observability` with zero new external crates.

```mermaid
flowchart BT
  subgraph L0["Layer 0: Foundation & Observability"]
    FND["ferqora-foundation<br/>(IDs, Money, State Machines, Migrations, Idempotency)"]
    OBS["ferqora-observability<br/>(RedactedSecret, Audit Log, TraceContext)"]
  end

  subgraph L1["Layer 1: Store & Identity"]
    STR["ferqora-store<br/>(Stores, Channels, StoreScopeGuard, Onboarding)"]
    IDN["ferqora-identity<br/>(Users, Sessions, RBAC, Step-Up MFA, API Keys)"]
  end

  subgraph L2["Layer 2: Core Domain Modules"]
    CUS["ferqora-customer"]
    CAT["ferqora-catalog"]
    PRC["ferqora-pricing"]
    INV["ferqora-inventory"]
    SHP["ferqora-shipping"]
    TAX["ferqora-tax"]
    PRM["ferqora-promotion"]
    CNT["ferqora-content"]
    EXT["ferqora-extension"]
  end

  subgraph L3["Layer 3: Transactional Modules"]
    CRT["ferqora-cart"]
    PAY["ferqora-payment"]
    ORD["ferqora-orders"]
  end

  subgraph L4["Layer 4: Orchestrators & Binaries"]
    CHK["ferqora-checkout"]
    API["apps/api (ferqora-api)"]
    WRK["apps/worker (ferqora-worker)"]
  end

  OBS --> FND
  STR --> FND
  IDN --> STR
  CUS --> IDN
  CAT --> STR
  PRC --> CAT
  INV --> CAT
  SHP --> CAT
  TAX --> SHP
  PRM --> CUS
  CNT --> STR
  EXT --> IDN
  CRT --> PRC
  CRT --> PRM
  PAY --> EXT
  ORD --> INV
  ORD --> PAY
  CHK --> CRT
  CHK --> ORD
  API --> CHK
  WRK --> EXT
  WRK --> INV
```

---

## 4. Database Migration Guide (`MigrationRunner`)

1. **Migration Files (`db/migrations/`, `LATEST_SCHEMA_VERSION = 10`, `91` Total Base Tables):**
   - `0001_initial_schema.up.sql` / `.down.sql` — 79 core tables, 130 composite `(store_id, id)` FKs, 16 financial/audit triggers (`version = 1`).
   - `0002_phase1_operational_indexes.up.sql` / `.down.sql` — Operational indexes for outbox, DLQ, reservations, API keys, active sessions, and `fn_current_store_id()` (`version = 2`).
   - `0003_phase2_commerce_vertical_slice.up.sql` / `.down.sql` — Guest cart tokens and manual payment evidence (`version = 3`).
   - `0004_phase3_advanced_pricing.up.sql` / `.down.sql` — Adds `customer_groups`, `customer_group_memberships` (+2 tables); price list priorities, promotion stacking, coupon reservations & redemptions (`version = 4`).
   - `0005_phase3_advanced_shipping.up.sql` / `.down.sql` — Shipping zones/methods/rates & order shipping breakdowns (`version = 5`).
   - `0006_phase3_advanced_tax.up.sql` / `.down.sql` — Adds `tax_registrations`, `tax_exemptions` (+2 tables); tax zones, multi-component/compound tax rules & order tax snapshots (`version = 6`).
   - `0007_phase3_advanced_inventory.up.sql` / `.down.sql` — Adds `shipment_lines`, `cycle_counts`, `cycle_count_lines`, `inventory_reconciliation_exceptions` (+4 tables = 87); multi-location capabilities, fulfillments, shipments, inspected returns (`version = 7`).
   - `0008_phase3_unified_commerce_calculation.up.sql` / `.down.sql` — `checkout_sessions.tax_inclusive` and aligned financial `CHECK` constraint (`version = 8`).
   - `0009_phase4_admin_auth_mfa_bootstrap.up.sql` / `.down.sql` — Adds `mfa_recovery_codes`, `admin_auth_challenges`, `platform_bootstrap_state` (+3 tables = 90); password hash version & lockout fields on `users`; TOTP replay & key-version fields on `mfa_factors`; session rotation & activity fields on `sessions` (`version = 9`).
   - `0010_phase4_themes_apps_webhooks.up.sql` / `.down.sql` — Adds `webhook_deliveries` (+1 table = 91 total base tables); `FQMF2` encryption format column on `mfa_factors`; `installed_app_id` binding on `api_keys`; versioned theme fields on `theme_instances`; extension manifest/lifecycle fields on `installed_apps`; dual-secret rotation fields on `webhook_subscriptions`; delivery attempt diagnostics on `webhook_delivery_attempts` (`version = 10`).
2. **Forward-Only Production Safety:**
   - `MigrationRunner::run_pending_migrations(&pool)` inspects `schema_version`, verifies the SHA-256 checksum of every already-applied migration (`MIGRATION_CHECKSUM_MISMATCH` on drift), and applies only unapplied `.up.sql` versions.
   - `ferqora-api` **never** executes `.down.sql` migrations automatically.
3. **Database Backup, Restore & Upgrade Runbook (PostgreSQL 16):**
   - **Pre-Upgrade Backup (`pg_dump` custom format):**
     ```bash
     pg_dump "$DATABASE_URL" --format=custom --file="ferqora_backup_$(date +%Y%m%d_%H%M%S).dump"
     ```
   - **Clean Restore Verification (`pg_restore`):**
     ```bash
     createdb -h localhost -p 5432 -U ferqora ferqora_restored
     pg_restore -h localhost -p 5432 -U ferqora -d ferqora_restored --no-owner ferqora_backup_YYYYMMDD_HHMMSS.dump
     psql -h localhost -p 5432 -U ferqora -d ferqora_restored -c "SELECT MAX(version) FROM schema_version;"
     ```
   - **Interrupted Startup Recovery:** Because each migration version `1..8` executes inside its own PostgreSQL transaction (`BEGIN ... COMMIT`) together with its `INSERT INTO schema_version`, an interrupted startup rolls back any incomplete migration cleanly and resumes from the last committed version on restart.

---

## 5. Phase 4-03 & 4-04 API, Merchant Admin Dashboard & Responsive Storefront Summary (`111/111` Live)

As of **P4-04**, all **111 of 111** `/api/v1/*` OpenAPI operations (plus `/healthz` and `/readyz`) are fully implemented and backed by PostgreSQL 16 (`0` remaining `501` stubs). Both **Merchant Admin Dashboard** (`apps/admin`, port `5173`) and **Responsive Storefront** (`apps/storefront`, port `5174`) run directly against `ferqora-api` via `@ferqora/sdk`:

```bash
# Run the Merchant Admin Dashboard locally (proxies /api to http://127.0.0.1:8080)
cd apps/admin && npm install && npm run dev

# Build, lint, unit-test, and run the live Admin Playwright E2E suite against PG16
cd apps/admin && npm run lint && npm run typecheck && npm test && npm run build
cd ../.. && python3 tests/e2e/admin_browser_e2e.py

# Run the Responsive Storefront locally (set VITE_FERQORA_PUBLISHABLE_KEY or serve /storefront-config.json)
cd apps/storefront && npm install && VITE_FERQORA_PUBLISHABLE_KEY=pk_live_... npm run dev

# Build, lint, unit-test, and run the 30-journey live Storefront Playwright E2E suite against PG16
cd apps/storefront && npm run lint && npm run typecheck && npm test && npm run build
cd ../.. && python3 tests/e2e/storefront_browser_e2e.py
```

See [docs/17-api-sdk-and-database-reference.md](./17-api-sdk-and-database-reference.md) for the complete endpoint, RBAC, and SDK reference.

---

## 6. Worker Operations & Troubleshooting Runbook (`ferqora-worker`)

1. **Outbox Processing, Webhook Fanout & Concurrency:**
   - Multiple `ferqora-worker` instances can run concurrently against the same PostgreSQL database because `PgOutboxRepository::claim_batch_in_tx` and `WebhookDeliveryEngine::process_due_deliveries` use `FOR UPDATE SKIP LOCKED`.
   - Every processed `outbox_events` row is atomically fanned out into `webhook_deliveries` (`ON CONFLICT (subscription_id, outbox_event_id) DO NOTHING`) and dispatched with SSRF/DNS-rebinding protection, IP-pinned HTTP/1.1 delivery, dual-secret HMAC-SHA256 signatures (`X-Ferqora-Signature`), and stale-`processing` crash recovery (`> 5m`).
2. **Inspecting & Replaying Dead-Lettered Events & Webhook Deliveries (DLQ):**
   - Query dead-lettered outbox events or webhook deliveries:
     ```sql
     SELECT id, store_id, event_type, attempts, last_error, dead_lettered_at
       FROM outbox_events
      WHERE dead_lettered_at IS NOT NULL
      ORDER BY dead_lettered_at DESC;

     SELECT id, store_id, subscription_id, event_type, attempt_count, last_error_code, dead_lettered_at
       FROM webhook_deliveries
      WHERE status = 'dead_lettered'
      ORDER BY dead_lettered_at DESC;
     ```
   - Replay a dead-lettered outbox event via `PgOutboxRepository::replay_dead_letter_event(&pool, store_id, event_id)` or redrive a dead-lettered webhook delivery via `PgWebhookDeliveryRepository::redrive_dead_letter_delivery(&pool, scope, delivery_id, operator, request_id)`.
3. **Expired Inventory Reservation Cleanup:**
   - Every worker tick sweeps `inventory_reservations` where `status = 'held' AND expires_at <= now()`, atomically decrementing `inventory_balances.reserved`, setting `status = 'expired'`, and appending an immutable `inventory_movements` (`release_reserve`) row.
