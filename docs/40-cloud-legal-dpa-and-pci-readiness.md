# 40 — FERQORA Cloud Legal, DPA, PCI DSS v4.0.1 SAQ A & Cohort Activation (`M4.5`)

- **Document ID:** `FERQORA-DOC-40`
- **Status:** Engineering Runbook & Verification Checklist Complete — External Legal, QSA & Commercial Country Sign-Offs **`EXTERNAL_GATE_PENDING`**
- **Scope:** Wave 4 (`M4.1`–`M4.5`) Commercial Governance for Managed `FERQORA Cloud` Cells (`ADR-008`)

---

## 1. Billing & Liability Boundary Separation (`M4.4` / `ADR-007`)

1. **Merchant-of-Record / BYO PSP Isolation:**
   - Every FERQORA Cloud tenant cell runs an isolated PostgreSQL 16 database, dedicated KMS `FERQORA_MASTER_KEY` envelope, and dedicated `R2` prefix (`cells/<region>/<slug>/`).
   - Merchant storefront sales funds flow strictly into the merchant's connected Stripe account (`MerchantSalesFunds`); FERQORA platform SaaS subscription invoices are enforced separately in `BillingCompartment::PlatformSaasSubscriptions` (`ferqora_cloud_control_plane::validate_isolated_saas_invoice`).
2. **1-Click Community Exit Portability (`M4.4`):**
   - Any Cloud tenant may export a checksummed `ferqora.community_exit.v1` snapshot via `ferqora cloud exit-export` and boot on self-hosted `deploy/compose/docker-compose.yml` with zero lock-in.

---

## 2. Privacy, DPA & Security Operations (`M4.3`)

- **Subprocessor & Data Residency Mapping:** Supported cell regions `us-east`, `eu-central`, `ap-southeast` bind PostgreSQL + R2 WORM backup storage to tenant-selected region boundaries.
- **Zero-Default-Impersonation (`M4.3`):** Operator support access is denied fail-closed unless an explicit merchant `owner_approval_ref` and bounded TTL (`1..=14400s` / max 4 hours) are supplied and immutably recorded in `audit_events` (`cloud.support_grant.issued`).
- **DPA / ToS / Privacy Publication Checklist:**
  - [ ] External privacy & commercial counsel sign-off on Terms of Service, Privacy Notice, and GDPR/PDPL/CCPA Data Processing Addendum (**`EXTERNAL_GATE_PENDING`**).

---

## 3. PCI DSS v4.0.1 SAQ A & Country Cohort Activation (`M4.5`)

- **Technical Controls Verified in Code:** Hosted/tokenized Stripe Elements only (`ADR-007`), zero raw PAN storage, TLS 1.2+, read-only containers (`cap_drop: ALL`, `no-new-privileges`), CSP/SRI script integrity headers.
- **External Formal Gates (`EXTERNAL_GATE_PENDING`):**
  - [ ] QSA-reviewed Attestation of Compliance (AoC) for PCI DSS v4.0.1 SAQ A (`6.4.3`, `11.6.1`).
  - [ ] Independent 16-domain external penetration test & retest clearance (`M1.5`).
  - [ ] Audited `platform_country_readiness` cohort promotion via `readiness_evidence_records` (`0/249` active in public OSS default).
