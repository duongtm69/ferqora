# 08 — Architecture Decision Records (ADRs 001–012) & Resolved Validation Questions

**Document ID:** `FERQORA-P0-08`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `ACCEPTED (All 12 ADRs Ratified & All 10 Open Questions Resolved)`

---

## 1. Summary Index of Ratified ADRs

| ADR ID | Title | Status | Verification Gate |
|---|---|---|---|
| **ADR-001** | Clean-Room Independent Rust Implementation (Zero Magento Code Port) | **ACCEPTED** | Clean-room audit + license scan (`cargo deny`) |
| **ADR-002** | Rust (`Axum` + `Tokio` + `SQLx`) Modular Monolith + Separate Worker | **ACCEPTED** | Cargo workspace DAG check + single-binary build |
| **ADR-003** | PostgreSQL 16+ as Single Transactional System of Record & Outbox | **ACCEPTED** | Migration up/down smoke + ACID concurrency tests |
| **ADR-004** | Contract-First REST OpenAPI 3.1 API (`v1`) with Generated SDKs | **ACCEPTED** | OpenAPI 3.1 validation + `packages/sdk-ts` typecheck |
| **ADR-005** | React + TypeScript + Tailwind Admin & Next.js Reference Storefront | **ACCEPTED** | Design system specification + WCAG 2.2 AA wireframes |
| **ADR-006** | Out-of-Process HTTP Apps with Scoped Tokens & HMAC-SHA256 Webhooks | **ACCEPTED** | Webhook HMAC replay test + manifest schema check |
| **ADR-007** | Hosted / Tokenized Payment Adapters Only (Zero Raw PAN Storage) | **ACCEPTED** | Payment state machine + PCI boundary verification |
| **ADR-008** | Per-Tenant Isolated Database & Deployment (Cell Model) for Future SaaS | **ACCEPTED** | Composite `store_id` FK isolation + SaaS boundary spec |
| **ADR-009** | Complete Offline-Capable Self-Hosted Community Edition First | **ACCEPTED** | Zero cloud-phone-home policy in core crates |
| **ADR-010** | Apache-2.0 Open-Source Licensing + DCO 1.1 Contributor Sign-Off | **ACCEPTED** | `LICENSE`, `NOTICE`, `CONTRIBUTING.md` in repository |
| **ADR-011** | Integer Minor-Unit Money (`i64`) & Immutable Placement Snapshots | **ACCEPTED** | Rust `Money` property tests + PG immutability triggers |
| **ADR-012** | Optional Cache (`Valkey`) & Search Adapters (Zero Mandatory Extra Infra) | **ACCEPTED** | Trait port fallback to PostgreSQL FTS & PG state |
| **ADR-013** | Workspace MSRV Revised & Pinned to Rust `1.89.0` | **ACCEPTED** | `cargo +1.89.0 check --workspace --all-targets` + `validate_dag.py` |

---

## 2. Full Architecture Decision Records

### ADR-001: Clean-Room Independent Rust Implementation (Zero Magento Code Port)
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** Magento Open Source has rich domain concepts (multi-store, price rules, inventory reservations), but its PHP/EAV/XML codebase carries legacy architectural debt and OSL-3.0 / AFL-3.0 licensing constraints.
- **Decision:** Implement FERQORA from scratch in Rust using clean-room domain modeling. No source code, SQL tables, XML schemas, or templates from Magento/Adobe Commerce or proprietary platforms may be ported or copied.
- **Consequences:** Full ownership of clean Apache-2.0 IP; eliminates EAV query bottlenecks; requires building focused migration ETL adapters in V2 rather than claiming drop-in PHP plugin compatibility.
- **Revisit When:** Never for source porting; migration ETL adapters will be built as standalone data importers in Phase 6 (`V2`).

### ADR-002: Rust (`Axum` + `Tokio` + `SQLx`) Modular Monolith + Separate Worker
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** Early microservices introduce distributed transaction bugs (2PC/Saga drift across checkout, inventory, and orders) and heavy DevOps overhead for self-hosting merchants.
- **Decision:** Build the commerce core as a Cargo workspace with 17 domain crates (`L0`–`L4` acyclic dependency graph) compiled into two binaries: `ferqora-api` (stateless `Axum` HTTP server) and `ferqora-worker` (background job/outbox processor). Cross-module mutations occur inside shared PostgreSQL ACID transactions orchestrated by `ferqora-checkout` and `ferqora-orders`.
- **Consequences:** Single ACID commit guarantees across cart, inventory reservation, order creation, and outbox insertion; low memory footprint (<150 MB RSS idle); strict crate visibility prevents spaghetti coupling.
- **Revisit When:** Only if a verified multi-region scale bottleneck proves a specific non-transactional read path requires independent process extraction.

### ADR-003: PostgreSQL 16+ as Single Transactional System of Record & Outbox
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** Financial systems require serializable/locking guarantees, foreign-key integrity, and durable event emission without dual-write race conditions between the database and a message broker.
- **Decision:** Standardize on PostgreSQL 16+ as the sole mandatory data store. Use transactional outbox (`outbox_events` polled with `FOR UPDATE SKIP LOCKED`), deterministic row locking (`SELECT ... FOR UPDATE`), composite `(store_id, id)` foreign keys, and database triggers for financial caps and immutable snapshots.
- **Consequences:** Zero dual-write bugs between DB and webhooks/emails; self-hosters only need PostgreSQL 16+ to run a complete store.
- **Revisit When:** PostgreSQL 17/18 becomes the minimum LTS baseline in CI matrix.

### ADR-004: Contract-First REST OpenAPI 3.1 API (`v1`) with Generated SDKs
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** Developers, agencies, and AI integrations need predictable, HTTP-cacheable, strongly typed APIs with standard status codes and idempotency headers.
- **Decision:** Expose contract-first REST APIs under `/api/v1/storefront`, `/api/v1/admin`, and `/api/v1/integrations` defined in `specs/openapi-v1.yaml` (OpenAPI 3.1.0). Enforce `Idempotency-Key` on all mutating financial/checkout endpoints and generate the TypeScript SDK (`packages/sdk-ts`) directly from the contract.
- **Consequences:** Simple debugging with standard HTTP tools, automatic SDK generation, clear route-level rate limiting and RBAC enforcement.
- **Revisit When:** Evaluate an optional read-only GraphQL storefront adapter in `V2` only if validated by merchant/agency demand.

### ADR-005: React + TypeScript + Tailwind Admin & Next.js Reference Storefront
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** Merchants require a fast, accessible back-office Admin SPA and an SEO-friendly, customizable Storefront with server-side rendering and structured metadata.
- **Decision:** Build `apps/admin` as a statically deployable React + TypeScript + Tailwind CSS application, and `apps/storefront` as a Next.js App Router reference storefront consuming the `themes/default` schema and `@ferqora/sdk`.
- **Consequences:** Zero admin secrets in the browser; clean headless separation (agencies can replace `apps/storefront` with Astro, Remix, or mobile apps using the same `/api/v1/storefront` API).
- **Revisit When:** If a lighter-weight SSR storefront template (e.g., Astro) is requested as a secondary official starter in `V1.1`.

### ADR-006: Out-of-Process HTTP Apps with Scoped Tokens & HMAC-SHA256 Webhooks
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** In-process third-party plugins (like Magento PHP modules or untrusted dynamic libraries) can crash the server, exfiltrate all database tables, and block core upgrades.
- **Decision:** In `V1`, third-party extensions run out-of-process, authenticate via least-privilege scoped tokens (`app_grants`), and receive asynchronous events signed with `HMAC-SHA256` (`X-Ferqora-Signature-256`, `X-Ferqora-Timestamp`, `X-Ferqora-Delivery-Id`) with exponential backoff + Dead-Letter Queue (DLQ). First-party payment/shipping/tax providers compile directly into Rust traits.
- **Consequences:** Untrusted extensions cannot crash `ferqora-api` or bypass store-scoped permissions; core upgrades never break extension binary ABIs.
- **Revisit When:** In `V1.1`/`V2`, introduce bounded synchronous policy hooks (strict 500 ms timeout + deterministic fallback) and evaluate `wasmtime` sandboxed functions with fuel/memory caps.

### ADR-007: Hosted / Tokenized Payment Adapters Only (Zero Raw PAN Storage)
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** Processing or storing raw credit card numbers (PAN/CVV) places self-hosted merchants and the platform under full PCI DSS Level 1 / SAQ-D audit burdens and catastrophic breach liability.
- **Decision:** FERQORA never accepts, logs, processes, or stores raw payment card numbers or CVVs. All card payments use hosted redirects or provider-hosted tokenized iframes (`Stripe PaymentIntents / Checkout`, regional hosted gateways) plus verified provider webhooks.
- **Consequences:** Drastically reduces cardholder data exposure; enforces asynchronous webhook reconciliation and idempotent capture/refund ledgers.
- **Revisit When:** Never for raw card storage; new tokenized/hosted providers are added via `PaymentProviderPort`.

### ADR-008: Per-Tenant Isolated Database & Deployment (Cell Model) for Future SaaS
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** Shared-table multi-tenant SaaS databases risk catastrophic cross-tenant data leaks if a single query omits a `WHERE tenant_id = ?` predicate, and make per-merchant point-in-time restore (PITR) or self-host export difficult.
- **Decision:** While every table includes `store_id` (supporting multi-store within a single merchant organization and composite FK enforcement), future Ferqora Cloud (`Phase 7`) defaults to **per-tenant database & isolated runtime cells**. Furthermore, PostgreSQL Row-Level Security (RLS) policies on `app.current_store_id` are included as defense-in-depth.
- **Consequences:** Trivial 1-click `pg_dump` portability between Ferqora Cloud and self-hosted Community; blast radius of any database issue is strictly isolated to one merchant.
- **Revisit When:** After Phase 7 launch, evaluate pooled micro-cells for free-tier sandbox stores only if backed by formal RLS penetration testing.

### ADR-009: Complete Offline-Capable Self-Hosted Community Edition First
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** Open-core platforms that cripple self-hosted editions with license servers, mandatory cloud relays, or missing admin UIs lose developer trust.
- **Decision:** The self-hosted Community Edition contains 100% of core commerce, admin UI, starter storefront, checkout, RBAC, webhooks, and backup tools, and operates indefinitely with zero network connectivity to `ferqora.app`.
- **Consequences:** High community trust and adoption; Ferqora Cloud monetizes managed infrastructure, automated upgrades, global CDN, and enterprise SLAs rather than artificial feature walls.
- **Revisit When:** Never (foundational project charter).

### ADR-010: Apache-2.0 Open-Source Licensing + DCO 1.1 Contributor Sign-Off
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** Adopters and agencies need clear patent protection and permissive self-hosting/modification rights without viral copyleft uncertainty on their custom storefronts and apps.
- **Decision:** License the FERQORA Community repository under **Apache License 2.0** (`Apache-2.0`) with a standard `NOTICE` file and require **Developer Certificate of Origin (DCO 1.1)** (`git commit -s`) on all contributions.
- **Consequences:** Maximum enterprise & agency adoption, explicit patent grant and retaliation clause from Apache-2.0, zero CLA bureaucracy for contributors.
- **Revisit When:** Final legal counsel sign-off prior to Phase 5 public 1.0 announcement.

### ADR-011: Integer Minor-Unit Money (`i64`) & Immutable Placement Snapshots
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** IEEE 754 floating-point numbers (`f32`/`f64`) cannot represent `0.10` exactly, causing penny drift across tax, discount, and partial refund calculations. Mutable catalog foreign keys on historical orders corrupt financial reporting when merchants edit product prices later.
- **Decision:** Represent all monetary amounts as signed 64-bit integer minor units (`amount_minor: i64`) paired with an ISO 4217 currency code and explicit exponent (`0`, `2`, or `3` decimals). Perform intermediate tax/discount pro-ration using checked `i128` arithmetic with deterministic largest-remainder distribution so line-item sums always equal order totals to the exact minor unit. Freeze all order line prices, taxes, discounts, and SKU/title snapshots at placement; guard them with PostgreSQL immutability triggers.
- **Consequences:** Mathematically exact financial reconciliation across all currencies (`VND`, `USD`, `EUR`, `KWD`); historical orders are immune to future catalog edits.
- **Revisit When:** Never.

### ADR-012: Optional Cache (`Valkey`) & Search Adapters (Zero Mandatory Extra Infra)
- **Status:** `ACCEPTED` (2026-11-18)
- **Context:** Requiring Redis, Elasticsearch, and Kafka for a basic store increases self-hosting RAM/cost by 4–8x and complicates upgrades.
- **Decision:** Make `PostgreSQL 16+` the only required stateful service for V1. Implement cache (`CachePort`) and search (`CatalogSearchPort`) behind Rust traits whose default implementations use in-memory/PostgreSQL (`tsvector` + `GIN` trigram indexes for search; PostgreSQL `idempotency_keys` and rate-limit buckets). External `Valkey`/`Redis` and search engines are optional drop-in adapters for high-scale deployments.
- **Consequences:** A complete FERQORA store runs on a single Docker Compose host with PostgreSQL 16; scale-up stores enable Valkey via environment config without code changes.
- **Revisit When:** Add official `Meilisearch` / `Typesense` search adapter in `V1.1` for catalogs exceeding 250,000 SKUs.

### ADR-013: Workspace MSRV Revised & Pinned to Rust `1.89.0`
- **Status:** `ACCEPTED` (2026-11-18 — Phase 1 Baseline Audit)
- **Context:** Phase 0 Q7 initially proposed a tentative MSRV of `1.85+`. During Phase 1 Task 1 baseline verification, auditing `cargo metadata` across the resolved `Cargo.lock` tree revealed that transitive dependencies (`uuid v1.29.3` requiring `rust-version = 1.89.0`, `icu_* v2.4.0` and `home v0.5.12` requiring `1.88`) require at least Rust `1.89.0`. Additionally, Rust `1.89.0` stabilizes `Option::is_none_or` enforced by modern Clippy.
- **Decision:** Pin `rust-version = "1.89.0"` in the root `[workspace.package]` inherited by all 20 workspace crates, enforce `max_dep_msrv <= 1.89.0` in `tests/contract/validate_dag.py`, and verify compilation against `rustc 1.89.0` (`cargo +1.89.0 check --workspace --all-targets`).
- **Consequences:** Guaranteed MSRV reproducibility with zero discrepancy between `Cargo.toml` claims and `Cargo.lock` reality.
- **Revisit When:** When upgrading major dependencies (`sqlx`, `axum`, `tokio`) in future release cycles.

---

## 3. Resolution of All 10 Blueprint v1.0 Open Validation Questions

| # | Blueprint v1.0 Open Question | Locked Phase 0 Resolution |
|---|---|---|
| **Q1** | Primary launch jurisdiction(s), tax/payment/shipping provider(s), and compliance surface? | **US (`USD`), EU/UK (`EUR`/`GBP`), and Vietnam (`VND`)** for V1 localization & currency rules; rule-based Tax Engine (sales tax + VAT inclusive/exclusive); Zone/Rate Shipping Engine; GDPR consent/erasure support. |
| **Q2** | Is multi-store needed in 1.0 or as a basic channel primitive with advanced UX deferred? | **Multi-store & multi-channel schema is enforced from Day 1** (`stores`, `sales_channels`, composite FKs); V1 Admin UX defaults to a streamlined single-store/default-channel workflow with optional channel switcher, deferring complex cross-store catalog inheritance UX to V2. |
| **Q3** | Are digital products mandatory for 1.0, and what delivery model? | **Basic digital flag (`requires_shipping = false`) is included in V1** (skips shipping step in checkout, auto-fulfills on payment capture, emits webhook for delivery app). Complex license pools/DRM deferred to V2. |
| **Q4** | Which payment adapter first? | **Stripe (`stripe_v1` Hosted/PaymentIntents)** + **Manual/Offline (`manual_v1` COD/Bank Transfer)** compiled in V1; standard redirect/webhook contract validated for regional gateways (`VNPay`/`MoMo`). |
| **Q5** | License selection and contribution model? | **Apache-2.0** with **DCO 1.1 (`Signed-off-by`)** (`ADR-010`). |
| **Q6** | Is theme editor no-code customization a V1 blocker, or is settings editor sufficient? | **Validated JSON-Schema Theme Settings Editor (logo, palette, typography, hero/featured blocks, navigation)** is in V1; full drag-and-drop visual section builder is scheduled for V1.1. |
| **Q7** | Rust MSRV and supported PostgreSQL versions to freeze? | **PostgreSQL 16.x (tested on 16.14, forward-compatible with 17/18)**; **Rust Edition 2021 / MSRV 1.85+ (validated on stable `rustc 1.100.0`)**. |
| **Q8** | Target hosted infrastructure budget for reference small store and benchmark spec? | **2 vCPU, 4 GB RAM, 40 GB NVMe SSD** (Docker Compose with PostgreSQL 16, `ferqora-api`, `ferqora-worker`, `ferqora-admin`, `ferqora-storefront`), targeting <= \$20–\$25/month VPS cost. |
| **Q9** | Payment and tax jurisdiction scope of pilot merchants? | Initial 3 pilot stores targeted across US D2C physical goods (`USD`), EU boutique (`EUR` VAT-inclusive), and VN retail (`VND` 0-decimal + COD/Stripe). |
| **Q10** | Ferqora trademark/domain and GitHub/crates namespace clearance? | Technical namespaces (`ferqora-*`, `@ferqora/*`, `ferqora.app`) documented in IP Clearance Ledger (`docs/00-gap-analysis-and-research.md` §3.3); external legal counsel sign-off tracked as a mandatory pre-GA (Phase 5) business gate. |
