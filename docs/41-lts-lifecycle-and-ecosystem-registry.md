# 41 — FERQORA Ecosystem Registry & LTS Support Lifecycle Policy

- **Document ID:** `FERQORA-DOC-41`
- **Scope:** Wave 5 — Theme/Extension Registry Signing, `1.x` / `2.x` LTS Release Branches, `/api/v1/*` Deprecation Policy & Quarterly Audit Cadence
- **Governance Anchor:** [GOVERNANCE.md](../GOVERNANCE.md)

---

## 1. FERQORA Theme & Extension Registry Pipeline (`scripts/verify_registry_package.py`)

Every third-party package submitted to the ecosystem directory MUST pass five automated gates before indexing:

1. **Manifest & SemVer 2.0.0 Check:** Valid lowercase slug ID, `kind` (`extension` | `theme`), valid `version`, `min_core_version`, and compatible OSI license (`Apache-2.0`, `MIT`, etc.).
2. **XSS / Unsafe Script Guard:** Rejects inline `<script>`, `javascript:` URIs, inline event handlers (`onload=`, `onclick=`, `onerror=`), and `eval(`.
3. **Deterministic Content Digest:** Computes `CONTENT_DIGEST.sha256` across sorted relative payload paths and raw bytes.
4. **Ed25519 Signature Verification:** Validates detached `SIGNATURE.ed25519` against the publisher's pinned public key (`openssl pkeyutl -verify`).
5. **Reproducible Adversarial Gate:** Continuously verified by `tests/contract/test_ecosystem_registry_pipeline.py`.

---

## 2. Long-Term Support (LTS) Branch & 12-Month API Deprecation Policy

Per [GOVERNANCE.md](../GOVERNANCE.md):

| Track | Branch Pattern | Active Security & Bugfix Window | Backward-Compatibility Guarantee |
|---|---|---|---|
| **LTS `1.x`** | `release/1.x` | 18 months from `v1.0.0 GA` | Zero breaking changes to PostgreSQL data or `/api/v1/*` contracts |
| **LTS `2.x`** | `release/2.x` | 24 months from `v2.0.0` | Additive `/api/v1/*` parity + read-only `/api/v2/storefront/graphql` |

- **12-Month `/api/v1/*` Deprecation Window:** No `/api/v1/*` endpoint or response field may be removed or breakingly altered without:
  1. An accepted Architecture Decision Record (`docs/08-decisions-and-open-questions.md`).
  2. Dual-maintenance + `Deprecation` / `Sunset` headers for at least **12 months** (`365 days`).
  3. Sign-off from both the Commerce Core Lead and Security Lead.

---

## 3. Quarterly DR, Supply-Chain & Security Audit Cadence

Every calendar quarter (automated via `scripts/run_quarterly_dr_and_supply_chain_audit.py`):

1. **Supply-Chain & MSRV Hygiene:** Verify `validate_dag.py` (`MSRV 1.89.0`, `0 unsafe`, `0 copyleft`) and `validate_secrets.py` (`0` leaked credentials).
2. **Contract & Migration Parity:** Verify `validate_workflows.py`, `validate_migrations.py`, `validate_openapi.py` (`100%` Axum parity), and `validate_schemas.py`.
3. **Encrypted Backup & PITR Readiness:** Execute offline `test_backup_encryption_and_dr_readiness.py` (`ferqora.backup.envelope.v2`) and quarterly live RPO (`<= 15m`) / RTO (`<= 60m`) drills.
4. **LTS & Registry Health:** Verify `validate_lts_deprecation_policy.py` and `test_ecosystem_registry_pipeline.py`.
