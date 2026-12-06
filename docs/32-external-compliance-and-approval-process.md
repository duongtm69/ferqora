# 32 — External Compliance, Security & Third-Party Approval Process

**Document ID:** `FERQORA-DOC-32`  
**Scope:** Managing External Release Gates (`REMOTE-CI-01`, `EXT-SIGNING-01`, `EXT-STRIPE-LIVE-01`, `EXT-TAX-COMPLIANCE-01`, `EXT-LEGAL-01`, `EXT-PENTEST-01`)

---

## 1. Centralized Release-Gate Ledger Rules

All external release blockers are tracked centrally in [reports/phase-5/P5-04-external-release-gate-ledger.md](../reports/phase-5/P5-04-external-release-gate-ledger.md).

### Allowed Gate Status Codes

| Status | Meaning |
|---|---|
| `PASS` | Independently verified with recorded evidence and required approver sign-off |
| `BLOCK` | Critical prerequisite or third-party approval missing; release cannot proceed |
| `IN_PROGRESS` | External execution or third-party review actively underway |
| `AWAITING_USER_AUTHORIZATION` | Technical preparation complete; blocked awaiting explicit account/business owner approval |
| `AWAITING_THIRD_PARTY` | Scope/package ready; blocked awaiting external advisor, counsel, provider, or auditor |
| `NOT_CONFIGURED` | Required external infrastructure or credentials not provisioned |
| `NOT_RUN` | Verification procedure exists but has not been executed in the target environment |
| `NOT_APPLICABLE` | Explicitly excluded by an approved restricted scope |

**Strict Integrity Rule:** An internally prepared engineering document, unit test, or developer self-review can **never** move a third-party gate (`EXT-TAX-COMPLIANCE-01`, `EXT-LEGAL-01`, `EXT-PENTEST-01`) or live financial gate (`EXT-STRIPE-LIVE-01`) to `PASS`.

---

## 2. Step-by-Step Closure Workflow per External Gate

### 2.1 `REMOTE-CI-01` & `EXT-SIGNING-01` (GitHub & Sigstore)
1. Account owner approves exact GitHub repository (`<owner>/<repo>`), visibility (`PRIVATE` vs `PUBLIC`), and remote push of `feat/phase-5-03-pilot-readiness` (preserving `main` at `bb6abe5`).
2. Configure available branch/tag protection rules and record exact GitHub plan capabilities without altering visibility solely to bypass plan limits.
3. Run `.github/workflows/ci.yml` remotely; capture run IDs, timestamps, URLs, and confirm all 6 jobs pass.
4. Obtain explicit owner approval for Sigstore Rekor public transparency-log metadata disclosure (repository URI, workflow ref, artifact digests).
5. Trigger `.github/workflows/release.yml` on a protected tag; download artifacts to a clean machine; execute `scripts/verify-release-artifacts.sh` in strict mode (no `--allow-unsigned-local`).

### 2.2 `EXT-STRIPE-LIVE-01` (Stripe Live Merchant Readiness)
1. Complete engineering prerequisites (`S-GAP-01..04`: outbound `POST /v1/payment_intents`, `POST /v1/refunds`, `Stripe.js` Elements, per-store encrypted key storage & dispute webhook handlers).
2. Execute full Stripe **Test-Mode** lifecycle against live `api.stripe.com` test endpoints (success, 3DS2, failure, duplicate/out-of-order webhooks, full & partial refunds).
3. Merchant owner completes Stripe KYC, bank/payout setup, and live HTTPS webhook registration outside Git.
4. Obtain explicit written owner authorization for controlled live penny-test amount, currency, account, and refund; record sanitized reconciliation evidence (zero secret keys or PANs).

### 2.3 `EXT-TAX-COMPLIANCE-01` (Independent Tax Advisor)
1. Business owner locks exact launch jurisdictions and operating model (self-hosted Community Edition vs hosted pilot).
2. Deliver [P5-04-tax-compliance-technical-evidence.md](../reports/phase-5/P5-04-tax-compliance-technical-evidence.md) to an independent qualified tax professional (CPA / Tax Attorney).
3. Remediate any mandatory technical/invoicing changes identified by the advisor and archive the signed written opinion reference in the gate ledger.

### 2.4 `EXT-LEGAL-01` (Qualified Legal & Trademark Counsel)
1. Deliver [P5-04-legal-review-package.md](../reports/phase-5/P5-04-legal-review-package.md) to qualified external counsel.
2. Obtain counsel-approved Terms of Service, Privacy Policy, Cookie Policy, DPA, Merchant Agreement, AUP, Developer Terms, and OSS notice review, plus formal trademark clearance for `FERQORA` (Classes 9, 35, 42) and `ferqora.app`.
3. Publish approved legal documents in product UIs (`apps/admin`, `apps/storefront`, `ferqora.app`) and archive counsel sign-off dates/versions.

### 2.5 `EXT-PENTEST-01` (Independent Third-Party Security Provider)
1. Provision an isolated production-like staging deployment with synthetic test fixtures only (zero real customer data, zero live payments).
2. Sign Rules of Engagement based on [P5-04-pentest-scope-and-remediation.md](../reports/phase-5/P5-04-pentest-scope-and-remediation.md).
3. Receive independent penetration test report, remediate **100% of Critical and High findings**, and obtain independent retest sign-off before Public Beta.

---

## 3. Evidence Sanitization Policy

- **Never commit** API keys, webhook secrets, Stripe live tokens, raw database dumps, customer PII, unredacted penetration-test exploit payloads against live hosts, or private counsel attorney-client privileged memos into the Git repository.
- Record **sanitized metadata** in the ledger: approver/firm name (where appropriate), date, covered scope, document/report version ID, artifact SHA-256 digests, and exact remaining conditions.
