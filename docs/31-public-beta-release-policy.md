# 31 — Public Beta Release Policy & Go/No-Go Governance

**Document ID:** `FERQORA-DOC-31`  
**Scope:** FERQORA Community Edition & Controlled Public Beta Releases  
**Effective Policy:** Phase 5-04 onward

---

## 1. Non-Negotiable Release Principles

1. **Separated Release Gates:** Local engineering pass verdicts **never** override remote CI, cryptographic signing, payment compliance, tax review, legal clearance, or independent security assessment gates.
2. **Evidence Over Intention:** Every gate requires verifiable, non-secret evidence (run URLs, artifact digests, signed third-party approvals, or measured drill logs). Self-reported completion or intention is insufficient.
3. **Human Release Authorization:** Public Beta requires an explicit recorded human decision (`GO`, `NO-GO`, or `GO WITH RESTRICTED SCOPE`). Absence of a response is always treated as **`NO-GO`**.
4. **Zero Silent Promotion:** Feature branches (`feat/phase-*`) are never silently merged into `main`, tagged, or published without explicit owner authorization and passing remote required status checks.

---

## 2. Mandatory Public Beta Gate Matrix

| Gate ID | Category | Mandatory for Full Public Beta? | Mandatory for Restricted Private Pilot (`manual_v1` only)? |
|---|---|:---:|:---:|
| **Local Engineering** | Rust/TS/SDK/Contract/E2E suites | **Required (`PASS`)** | **Required (`PASS`)** |
| **Pilot Operational Readiness** | Hardened stack, backup/DR, rollback, runbooks | **Required (`PASS`)** | **Required (`PASS`)** |
| **`REMOTE-CI-01`** | Remote GitHub Actions CI + branch/tag protection | **Required (`PASS`)** | Strongly recommended |
| **`EXT-SIGNING-01`** | Keyless Cosign OIDC signatures + SLSA provenance | **Required (`PASS`)** | Optional (`--allow-unsigned-local` for internal builds only) |
| **`EXT-STRIPE-LIVE-01`** | Outbound Stripe adapter + verified live merchant lifecycle | **Required (`PASS`)** *(if card payments enabled)* | `NOT_APPLICABLE` *(when `manual_v1` only)* |
| **`EXT-TAX-COMPLIANCE-01`** | Independent tax advisor written approval | **Required (`PASS`)** | Operator responsibility for test fixtures |
| **`EXT-LEGAL-01`** | Qualified counsel approval (ToS, Privacy, DPA, Trademark) | **Required (`PASS`)** | Written pilot agreement required before external users |
| **`EXT-PENTEST-01`** | Independent pen-test report + Critical/High retest | **Required (`PASS`)** | Required before exposing to untrusted public traffic |
| **RPO/RTO Targets** | Quantified drill + business-owner approved targets | **Required (`PASS`)** | Rehearsal verified (`P5-04`) |

---

## 3. Release Decision Outcomes

- **`GO`:** All mandatory gates for Public Beta are `PASS`, zero unresolved Critical/High vulnerabilities remain, and the authorized release owner signs the Go/No-Go record.
- **`GO WITH RESTRICTED SCOPE`:** Allowed **only** when every mandatory gate for the explicitly narrowed scope passes (for example, a closed invite-only private pilot using non-live/manual payments with written participant acknowledgement) and the narrowed scope is explicitly approved in writing.
- **`NO-GO`:** Default decision whenever any mandatory gate is `BLOCK`, `NOT_RUN`, `AWAITING_USER_AUTHORIZATION`, or `AWAITING_THIRD_PARTY`.

---

## 4. Tagging, Signing & Publication Rules

1. Release candidates use the suffix `-rc.<n>-internal` until `REMOTE-CI-01` and `EXT-SIGNING-01` are verified.
2. Public tags (`vX.Y.Z-beta.N`, `vX.Y.Z`) must only be created from a protected branch after all required remote CI checks are green.
3. Every public release must ship `SHA256SUMS.txt`, CycloneDX 1.5 SBOM, SLSA v1.0 provenance, `release-manifest.json`, and verified Sigstore `.sigstore.json` bundles — verifiable strictly via `scripts/verify-release-artifacts.sh` **without** `--allow-unsigned-local`.
