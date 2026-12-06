# 00 — Phase 0 Gap Analysis, Comparative Research & IP Clearance (Milestone 0A)

**Document ID:** `FERQORA-P0-00`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `VALIDATED (Milestone 0A PASS)`  
**Authors:** Principal Software Architect, Product Architect, Security Engineer, QA Lead

---

## 1. Executive Gap Analysis Against FERQORA Master Blueprint v1.0

Before executing Phase 0B–0E, we audited all 13 files in `ferqora-blueprint-v1` against production commerce engineering standards, OWASP ASVS 5.0 Level 2 controls, and the Phase 0 exit criteria in `roadmap/phase-gates.md`.

### 1.1 Summary of Identified Gaps & Remediations

| # | Blueprint v1.0 Artifact | Identified Production Gap | Severity | Phase 0B–0E Remediation |
|---|---|---|---|---|
| **G-01** | `roadmap/phase-gates.md` (Milestone 0A) | No standalone comparative matrix across Magento, Shopify, Medusa, Saleor, and Vendure; no explicit clean-room IP and trademark verification checklist. | **HIGH** | Created `docs/00-gap-analysis-and-research.md` (§2–§4) with architectural comparison, clean-room engineering rules, and IP clearance ledger. |
| **G-02** | `docs/01-product-prd.md` & `docs/08-decisions-and-open-questions.md` | 10 open validation questions left unresolved (launch jurisdictions, V1 payment providers, tax regimes, digital goods scope, MSRV, PostgreSQL version). Milestone 0B states: *"BLOCK if V1 features or jurisdiction unspecified at implementation commitment."* | **CRITICAL (BLOCK)** | Locked V1 launch scope (US, EU/UK, VN), Stripe Hosted/PaymentIntents + Manual/Offline provider in V1, PostgreSQL 16.x baseline, Rust 1.85+ (verified on 1.100.0), and measurable KPIs in `docs/01-product-prd.md`. |
| **G-03** | `docs/02-architecture.md` | Lists 17 Rust crates but omits strict module ownership contracts (owned tables, trait ports, allowed dependency DAG, published events, and forbidden cross-module writes). | **HIGH** | Formalized the 17-crate dependency DAG, table ownership matrix, and transactional orchestrator rules in `docs/02-architecture.md`. |
| **G-04** | `docs/08-decisions-and-open-questions.md` | 12 ADRs exist only as a 1-line summary table marked *"require explicit acceptance"*. Missing context, technical trade-offs, invariants, and verification rules. | **CRITICAL (BLOCK)** | Expanded all 12 ADRs (`ADR-001` through `ADR-012`) into full architectural records with `ACCEPTED` status and verification gates in `docs/08-decisions-and-open-questions.md`. |
| **G-05** | `docs/02-architecture.md` (State Machines) | State machines are 5 single-line bullets; omits `Fulfillment` and `Return` state machines, transition guards, lock strategies, compensating actions, and invariant proofs. | **CRITICAL (BLOCK)** | Authored complete formal specifications for all 7 state machines (`Checkout`, `PaymentAttempt`, `Order`, `InventoryReservation`, `Fulfillment`, `Refund`, `Return`) in `docs/09-state-machines.md` and implemented executable Rust models. |
| **G-06** | `db/0001_core_schema.sql` & `docs/03-data-model.md` | Draft SQL contains only 14 tables with 6 `TODO` comments; omits 49+ core tables across Auth/RBAC/MFA, Tax, Shipping, Promotions, Fulfillment, Returns, Refunds, Customers, Content/Themes, Extensions, and Audit. Missing composite cross-store foreign keys, refund-cap triggers, immutable snapshot triggers, and down migrations. | **CRITICAL (BLOCK)** | Engineered complete 64-table PostgreSQL 16 production migration (`db/migrations/0001_initial_schema.up.sql` and `.down.sql`) with composite store-isolation FKs, triggers for refund caps, immutable order snapshots, and append-only audit logs. |
| **G-07** | `specs/openapi-starter.yaml` | Contains only 4 stub endpoints (133 lines). Missing authentication schemes, error envelope, pagination cursors, full Storefront, Admin, and Integration contracts, and webhook ingress definitions. | **CRITICAL (BLOCK)** | Authored full OpenAPI 3.1 specification (`specs/openapi-v1.yaml`) across Storefront, Admin, and Integrations + generated/compiled TypeScript SDK (`packages/sdk-ts`). |
| **G-08** | `docs/04-extensions-themes-ux.md` | Missing wireframes for Admin Dashboard, Onboarding Wizard, Product Editor, Order Detail, Theme Editor, and Storefront Checkout; missing design tokens and WCAG 2.2 AA contrast verification. | **HIGH** | Authored `docs/10-design-system-and-wireframes.md` with complete design system tokens, ASCII/structural wireframes, and interactive UI specifications. |
| **G-09** | `docs/04-extensions-themes-ux.md` & `docs/06-saas-open-source.md` | Missing JSON Schemas for extension manifests and theme sections, webhook HMAC signature specification, granular RBAC/App permission matrix, and SaaS cell isolation contracts. | **HIGH** | Authored `docs/11-permissions-and-isolation.md`, `themes/default/theme.json`, `themes/default/schemas/`, and `extensions/examples/`. |
| **G-10** | `docs/05-security-operations.md` & `docs/07-testing-cicd.md` | Missing formal STRIDE threat model, OWASP ASVS 5.0 L2 verification matrix, executable CI workflow (`.github/workflows/ci.yml`), OSS governance files (`LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`), and executed PoC tests. | **CRITICAL (BLOCK)** | Expanded `docs/05-security-operations.md` and `docs/07-testing-cicd.md`, added OSS governance files, `.github/workflows/ci.yml`, and built + executed Rust/PostgreSQL PoC validation suite. |

---

## 2. Comparative Platform Architecture Matrix (Milestone 0A)

All external platforms are studied strictly from public documentation as architectural references. **Zero source code from Magento, Shopify, Medusa, Saleor, or Vendure is ported or reused.**

| Dimension | Magento Open Source / Adobe Commerce | Shopify (Hosted Reference) | Medusa (v2) | Saleor | Vendure | **FERQORA (Target Architecture)** |
|---|---|---|---|---|---|---|
| **Primary Stack** | PHP, MySQL/MariaDB, XML DI, Knockout/Luma | Ruby/Rails core (proprietary), Liquid, Oxygen/Hydrogen | TypeScript / Node.js, PostgreSQL, MikroORM | Python (Django/ASGI), PostgreSQL, GraphQL-first | TypeScript (NestJS), PostgreSQL/MySQL, GraphQL | **Rust (Axum + Tokio + SQLx), PostgreSQL 16+, React Admin, Next.js Storefront** |
| **Deployment Model** | Self-hosted monolith (heavy infra: Elasticsearch, RabbitMQ, Redis, Varnish) | Multi-tenant SaaS only (no self-host) | Self-hosted Node.js or Medusa Cloud | Self-hosted Python/Docker or Saleor Cloud | Self-hosted Node.js or Vendure Cloud | **Single-binary Rust API + Worker + PostgreSQL 16 (zero mandatory Redis/ES for V1); Cloud later** |
| **Data Modeling** | Heavy EAV (Entity-Attribute-Value) causing complex multi-join bottlenecks | Proprietary multi-tenant pod sharding + metafields | Modular relational schema with workflow engine | Relational Django ORM + JSONB metadata | Relational TypeORM + custom fields | **Strict typed relational tables + composite store FKs + bounded schema-validated JSONB metadata** |
| **API Paradigm** | REST + GraphQL (separate layers, historic drift) | GraphQL Admin & Storefront APIs (REST legacy deprecated) | REST-first (Store & Admin routes) | GraphQL-only (no official REST API) | GraphQL-only (Shop & Admin schemas) | **Contract-first REST OpenAPI 3.1 (`/api/v1/{storefront,admin,integrations}`); GraphQL deferred to V2** |
| **Extension Model** | In-process PHP plugins/interceptors (high upgrade breakage & RCE surface) | Out-of-process OAuth apps, webhooks, UI extensions, Shopify Functions (WASM) | In-process Node modules + workflow hooks | Out-of-process Apps via webhooks + synchronous webhooks | In-process NestJS plugins | **Out-of-process HTTP apps + HMAC webhooks + scoped tokens in V1; compiled first-party Rust traits; WASM in V2** |
| **Financial & Concurrency Safety** | Decimal floats/strings in PHP; historic race conditions under flash-sale load | Strong idempotency & checkout reservation queues | Workflow compensation steps | Database locks + payment app webhooks | State machine transitions in TypeScript | **Integer minor-unit (`i64`) arithmetic, deterministic `SELECT ... FOR UPDATE` lock ordering, DB-enforced refund caps & immutable snapshots** |
| **Merchant UX out of the box** | Powerful multi-store admin, steep learning curve | Gold-standard merchant onboarding, theme editor, and checkout UX | Clean modular admin, developer-centric setup | Modern dashboard, requires headless storefront setup | Clean Angular/React admin, headless storefront | **Shopify-grade guided onboarding, default Next.js storefront + React Admin included out of the box** |

### Key Architectural Takeaways for FERQORA
1. **Reject Magento's EAV & In-Process Plugin Fragility:** Universal EAV tables destroy query predictability and type safety. FERQORA uses typed relational columns for all financial, catalog, and inventory fields, plus indexed `attribute_definitions` / `attribute_values` for custom product attributes.
2. **Adopt Shopify's Merchant Simplicity & App Boundary:** Merchants need a working storefront, guided setup wizard, and safe out-of-process extensions without touching Rust code.
3. **Exceed Node/Python Platforms in Memory Footprint & Type-Safe Financial Invariants:** By using Rust (`axum`, `tokio`, `sqlx`) and PostgreSQL 16 constraints/triggers, FERQORA eliminates whole classes of runtime type errors, floating-point rounding bugs, and unhandled async race conditions while running comfortably on a single 2-vCPU / 4 GB RAM self-hosted VPS.

---

## 3. Clean-Room & Intellectual Property Compliance Ledger

### 3.1 Clean-Room Engineering Rules (Mandatory)
1. **Zero Magento Source Porting:** No PHP classes, SQL schemas, XML layouts, or JavaScript modules from Magento 1, Magento 2, or Adobe Commerce may be copied, translated, or mechanically ported into FERQORA.
2. **Independent Schema & API Design:** All PostgreSQL tables (`db/migrations/`), OpenAPI specifications (`specs/openapi-v1.yaml`), and Rust crates (`crates/*`) are designed from first principles around domain-driven commerce invariants.
3. **Brand & Trademark Separation:** Documentation may cite Magento, Adobe Commerce, Shopify, Medusa, Saleor, and Vendure strictly for nominative comparative analysis. FERQORA UI, themes, and SDKs must never use third-party logos, trade dress, or proprietary terminology (e.g., do not name our theme language "Liquid" or our plugin system "Magento Interceptors").

### 3.2 Open-Source License & Dependency Policy
- **Primary License Candidate:** `Apache-2.0` (with standard `NOTICE` file and explicit patent grant), subject to final legal counsel sign-off before public v1.0 release (`ADR-010`).
- **Allowed Third-Party Dependency Licenses (`cargo deny` policy):** `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`.
- **Forbidden Dependency Licenses in Core Engine:** `GPL-*`, `AGPL-*`, `LGPL-*` (statically linked), `SSPL`, or proprietary/unlicensed crates.
- **Contributor Agreement:** Developer Certificate of Origin (`Signed-off-by:` DCO 1.1) enforced on all commits (`CONTRIBUTING.md`).

### 3.3 Trademark & Namespace Clearance Checklist

| Asset / Namespace | Target Identifier | Current Status | Owner / Action Before Public Launch |
|---|---|---|---|
| **Primary Domain** | `ferqora.app`, `ferqora.com`, `ferqora.dev` | Planned / Unverified | Founders must verify domain registrar ownership and DNSSEC before public announcement. |
| **Trademark Search** | `FERQORA` (USPTO Class 9 & Class 42, EUIPO, WIPO Madrid, VN NOIP) | Preliminary technical check only | External IP counsel must complete formal knockout & comprehensive clearance search prior to Phase 5 GA. |
| **GitHub Organization** | `github.com/ferqora` | Planned | Reserve organization and enforce 2FA + branch protection. |
| **Rust Crates Namespace** | `ferqora-*` on `crates.io` | Planned | Reserve crate prefixes prior to public repository publication. |
| **NPM Scope** | `@ferqora/*` on `npmjs.com` | Planned | Reserve `@ferqora/sdk`, `@ferqora/ui`, `@ferqora/theme-sdk`. |
