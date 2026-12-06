# 06 — Open-Source Governance, Licensing & Future SaaS Model (Milestone 0E)

**Document ID:** `FERQORA-P0-06`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `APPROVED FOR PHASE 1 IMPLEMENTATION (Milestone 0E PASS)`

---

## 1. The FERQORA Community Promise

The FERQORA Open-Source Community Edition includes the complete commerce engine (`crates/*`), `ferqora-api`, `ferqora-worker`, `apps/admin`, `apps/storefront`, `themes/default`, PostgreSQL migrations (`db/migrations/*`), OpenAPI 3.1 specifications (`specs/*`), TypeScript SDK (`packages/sdk-ts`), and backup/restore tooling.

- **Zero Crippled Core:** No artificial limits on SKU count, order volume, staff seats, or GMV in the self-hosted edition.
- **Zero Mandatory Cloud Phone-Home:** Self-hosted installations operate 100% offline from `ferqora.app`. Telemetry is strictly opt-in (`FERQORA_TELEMETRY_OPT_IN=false` by default).

---

## 2. Licensing & Contribution Governance (`ADR-010`)

- **License:** `Apache-2.0` (see root `LICENSE` and `NOTICE`).
- **Contribution Model:** Developer Certificate of Origin (`DCO 1.1`) via `git commit -s` (`Signed-off-by:`). No asymmetric copyright assignment (CLA) is required for Apache-2.0 contributions.
- **Governance Artifacts Present in Repository Root:**
  - `LICENSE` — Full Apache License 2.0 text
  - `SECURITY.md` — Coordinated vulnerability disclosure policy, severity SLAs, and PGP/contact channel
  - `CONTRIBUTING.md` — Clean-room attestation, DCO 1.1 sign-off rules, Rust/TS coding standards, and PR test gates
  - `CODE_OF_CONDUCT.md` — Contributor Covenant 2.1
  - `GOVERNANCE.md` — Technical Steering Committee (TSC), ADR/RFC process, and release signing rules
  - `CODEOWNERS` — Mandatory review routing for payments, migrations, auth, and security files

---

## 3. Cloud vs. Community Boundary & Portability Contract

| Capability | FERQORA Community (Self-Hosted) | FERQORA Cloud (Managed Phase 7) |
|---|---|---|
| **Commerce Engine, Checkout, Inventory, Orders** | 100% Identical Binary & Schema | 100% Identical Binary & Schema |
| **Merchant Admin & Starter Storefront** | Included (`Apache-2.0`) | Included (Managed CDN & Edge) |
| **Webhooks, Scoped Apps, REST OpenAPI + SDK** | Included (`Apache-2.0`) | Included |
| **Database & Infrastructure Operations** | Merchant-operated Docker Compose / K8s | Automated per-tenant cell provisioning, WAL PITR, zero-downtime upgrades |
| **Data Portability (Exit Guarantee)** | Standard `pg_dump` + S3 media bucket | 1-click full `pg_dump` + media archive export compatible with self-hosted Community of the same schema version |
