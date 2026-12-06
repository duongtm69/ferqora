# FERQORA — The Open Commerce Platform (Self-Hosted Community Edition)

- **License:** Apache-2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE))
- **Release Track:** Engineering Preview (`v2.0.0-preview.1` — **Source-Only / UNSIGNED**; external legal/QSA/pilot/signing gates `M1.5` & `M4.5` remain `EXTERNAL_GATE_PENDING`)
- **Core Stack:** Rust (`MSRV 1.89.0`, `23` workspace crates, Axum + Tokio + SQLx) · PostgreSQL 16 (Schema `v28`) · React + TypeScript Admin & Storefront SPAs · Typed TypeScript SDKs (`@ferqora/sdk`, `@ferqora/theme-sdk`, `@ferqora/extension-sdk`)

> **Operating Model & Preview Notice:** FERQORA Self-Hosted Community Edition is open-source commerce software operated directly by each merchant/operator on their own infrastructure. Each merchant remains the sole Seller of Record and brings their own payment processor account (BYO Stripe or manual payment methods). This initial Community Preview is **source-only and unsigned** — pre-built public GHCR container images and cryptographically signed releases are not yet published.

---

## Quick Start (Self-Hosted & Local Development)

See the complete, step-by-step **[Self-Hosted Community Edition Guide](docs/38-self-hosted-community-edition-guide.md)** and **[Developer Setup & Operations Guide](docs/13-developer-setup-and-operations.md)**.

### 1. Local Development (Rust + PostgreSQL 16 + Frontend SPAs)

```bash
# Clone the repository
git clone https://github.com/duongtm69/ferqora.git
cd ./ferqora

# Start a local PostgreSQL 16 instance and apply all migrations (v1..v28)
export DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/ferqora"
cargo run --locked --bin ferqora -- migrate

# Run the full Rust workspace test suite
cargo test --workspace -- --test-threads=1

# Build and test TypeScript SDKs and Frontends (Node.js >= 20; Node 24 for native TS runner)
npm --prefix packages/sdk-ts run typecheck
npm --prefix apps/admin test && npm --prefix apps/admin run build
npm --prefix apps/storefront test && npm --prefix apps/storefront run build
```

### 2. Reproducible Self-Hosted Container Build (Portable Immutable APK Mirror)

FERQORA production Dockerfiles intentionally block rolling upstream Alpine CDN fetches (`dl-cdn.alpinelinux.org`) and require an explicit, pinned `APK_REPOSITORY_BASE` verified against official Alpine RSA keys and [deploy/compose/apk-mirror-manifest.json](deploy/compose/apk-mirror-manifest.json).

Operators without an external mirror can bootstrap a verified local immutable mirror in two commands:

```bash
# Step 1: Bootstrap & cryptographically verify all 84 pinned dual-arch Alpine artifacts locally
python3 scripts/bootstrap_local_apk_mirror.py fetch-and-verify \
  --out-dir ./local-apk-mirror \
  --upstream-base https://dl-cdn.alpinelinux.org/alpine

# Step 2: Serve the verified read-only local mirror (fail-closed, manifest-allowlisted)
python3 scripts/bootstrap_local_apk_mirror.py serve \
  --mirror-dir ./local-apk-mirror \
  --host 127.0.0.1 --port 18080
```

Then build with `APK_REPOSITORY_BASE="http://host.docker.internal:18080"` (or supply your own operator-hosted immutable HTTPS mirror URL). Full instructions, TLS reverse proxy setup, encrypted backups (`ferqora.backup.envelope.v2`), restore, upgrade, and rollback runbooks are in [docs/38-self-hosted-community-edition-guide.md](docs/38-self-hosted-community-edition-guide.md).

---

## Feature Support Matrix & Known Limitations

| Area | Status Today (Self-Hosted Community Edition) | Notes / Known Limitations |
|---|---|---|
| Core Commerce Engine (`apps/api`, `apps/worker`) | **Supported (Local/Self-Hosted)** | `23` Rust crates, `200` OpenAPI paths / `243` operations (`100%` route parity), read-only bounded GraphQL v2, `SKIP LOCKED` worker, integer-only `Money` (`i64`), multi-tenant `(store_id, id)` isolation, atomic multi-WH & bundle inventory, refund ceiling triggers |
| Enterprise Commerce (`v2.0`, Migrations `0024..0028`) | **Supported (Local/Self-Hosted)** | B2B organizations/Net terms/quotes, composite bundles, sandboxed WASM policy hooks, POS register/offline sync, Shopify & Magento 2 `migrate-import`, OIDC/SAML SSO + instant SCIM revocation, VN Decree 70 & Peppol UBL e-invoicing, `FQMF2` SIEM NDJSON export |
| Cloud Cell Control Plane & Ecosystem (`v2.0` Waves 4–5) | **Tooling & Verification Supported; SaaS Commercial Gates Pending** | `ferqora-cloud-control-plane`, `deploy/cloud/` templates, `ferqora cloud` CLI (`cell-plan`, `verify-pitr`, `support-grant`, `exit-export`), Ed25519 registry pipeline & LTS audit scripts (`M4.5` legal/QSA/cohort activation `EXTERNAL_GATE_PENDING`) |
| Auth, Staff RBAC & TOTP MFA | **Supported (Local/Self-Hosted)** | Argon2id password hashing, TOTP MFA, session management, step-up MFA, audit logging |
| Admin & Storefront SPAs + SDKs | **Supported (Local/Self-Hosted)** | React + Vite SPAs (`WCAG 2.2 AA` verified tokens), `@ferqora/sdk`, `@ferqora/theme-sdk`, `@ferqora/extension-sdk` |
| Payments (Manual & BYO Stripe) | **Test Mode Verified; Live Requires Operator Setup** | Stripe Test Mode verified; merchants operate their own BYO Stripe accounts & PCI DSS v4.0.1 SAQ A compliance |
| Encrypted Backups & Restore | **Supported (Local CLI / Envelope v2)** | AEAD encrypted backup wrapper (`ferqora.backup.envelope.v2`), schema `v1..v28` up/down migrations |
| Public Pre-Built GHCR Images & Signed Releases | **Not Yet Published (Roadmap)** | Build locally from source; keyless Sigstore/Rekor signing & public GHCR publication await separate release governance |
| Automated Statutory E-Invoicing / VIES / Tax Filing | **Roadmap Only** | Deterministic integer tax engine included; merchants must configure local rates & statutory filing externally |
| Hosted Multi-Tenant SaaS & Commercial Country Activation | **Not Active (Roadmap)** | All 249 ISO markets remain `pending_review` (`0` commercially activated) |

---

## Documentation & Architecture Map

| Path | Description |
|---|---|
| [docs/41-lts-lifecycle-and-ecosystem-registry.md](docs/41-lts-lifecycle-and-ecosystem-registry.md) | Wave 5 Ecosystem Ed25519 registry pipeline, `1.x`/`2.x` LTS lifecycle & 12-month `/api/v1/*` deprecation policy |
| [docs/40-cloud-legal-dpa-and-pci-readiness.md](docs/40-cloud-legal-dpa-and-pci-readiness.md) | Wave 4 FERQORA Cloud billing isolation, DPA/ToS checklist & PCI DSS v4.0.1 SAQ A gate ledger |
| [docs/39-master-production-roadmap.md](docs/39-master-production-roadmap.md) | Master 5-Wave Production Roadmap (`Community GA` → `Community v1.1` → `Enterprise v2.0` → `FERQORA Cloud` → `Ecosystem & LTS`) |
| [docs/38-self-hosted-community-edition-guide.md](docs/38-self-hosted-community-edition-guide.md) | Complete self-hosting, portable APK mirror, Docker Compose, TLS, backup/restore, upgrade/rollback & troubleshooting guide |
| [docs/13-developer-setup-and-operations.md](docs/13-developer-setup-and-operations.md) | Developer setup, environment variables, workspace DAG, migrations & worker runbook |
| [docs/00-gap-analysis-and-research.md](docs/00-gap-analysis-and-research.md) | Architecture gap analysis, comparative matrix & clean-room design ledger |
| [docs/01-product-prd.md](docs/01-product-prd.md) | Product requirements, personas, journeys & KPIs |
| [docs/02-architecture.md](docs/02-architecture.md) | Rust modular monolith topology, crate dependency DAG & checkout commit sequence |
| [docs/03-data-model.md](docs/03-data-model.md) | PostgreSQL 16 data model, composite `(store_id, id)` FKs, financial triggers & migrations |
| [docs/04-extensions-themes-ux.md](docs/04-extensions-themes-ux.md) | Out-of-process extension SDK contract, HMAC-SHA256 webhooks, SSRF guard & theme schemas |
| [docs/05-security-operations.md](docs/05-security-operations.md) | STRIDE threat model, OWASP ASVS controls, PCI boundary & PITR backup/restore runbook |
| [docs/06-saas-open-source.md](docs/06-saas-open-source.md) | Apache-2.0 + DCO 1.1 open-source governance model |
| [docs/07-testing-cicd.md](docs/07-testing-cicd.md) | 7-layer test pyramid & CI/CD security policy |
| [docs/08-decisions-and-open-questions.md](docs/08-decisions-and-open-questions.md) | Architecture Decision Records (`ADR-001`–`ADR-012`) |
| [docs/09-state-machines.md](docs/09-state-machines.md) | Formal state machines (`Checkout`, `InventoryReservation`, `PaymentIntent`, `Order`, `Refund`, `Fulfillment`, `Return`) |
| [docs/10-design-system-and-wireframes.md](docs/10-design-system-and-wireframes.md) | 3-tier design tokens & WCAG 2.2 AA contrast verification |
| [docs/11-permissions-and-isolation.md](docs/11-permissions-and-isolation.md) | Staff RBAC permission matrix, step-up MFA & tenant isolation |
| [specs/openapi-v1.yaml](specs/openapi-v1.yaml) | OpenAPI 3.1.0 contract (200 paths, 243 operations) |
| [db/migrations/](db/migrations/) | Deterministic PostgreSQL 16 up/down migrations (`0001`–`0028`) |

---

## Community, Governance & Policies

- **License & Notices:** [LICENSE](LICENSE) · [NOTICE](NOTICE)
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Governance:** [GOVERNANCE.md](GOVERNANCE.md)
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Support & FAQ:** [SUPPORT.md](SUPPORT.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
