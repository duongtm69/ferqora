# Security Policy (`SECURITY.md`)

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `1.0.x` (Planned GA) | Planned | Active security updates & advisories once GA is released |
| `0.5.x` (Pre-1.0 Community Preview) | Best-Effort Security Hardening | Pre-release source-only Community Preview (`UNSIGNED`) |

## Reporting a Vulnerability

**Do NOT open a public GitHub issue or pull request for suspected security vulnerabilities.**

Please report suspected vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

1. Open [Report a vulnerability](https://github.com/duongtm69/ferqora/security/advisories/new) (or navigate to **Security → Advisories → Report a vulnerability** on this repository).
2. Include the affected version/commit SHA, clear reproduction steps, impact assessment, and sanitized logs (never include live credentials or real customer PII).

### Response & Remediation Targets (Aspirational Engineering Targets)
- **Initial Acknowledgement:** Within **24–48 hours**
- **Triage & Severity Classification (CVSS 4.0):** Within **72 hours**
- **Critical (Financial bypass, RCE, Cross-store data leak, Auth bypass):** Target patch within **7 days**
- **High (Stored XSS, SSRF, Privilege escalation):** Target patch within **14 days**
- **Medium / Low:** Next scheduled release

## High-Priority Security Invariants in Scope
1. Payment webhook replay or forged signature acceptance (`ferqora-payment`)
2. Cumulative refund cap bypass (`trg_payment_refunds_ceiling`)
3. Inventory oversell on non-backorder SKUs (`ferqora-inventory`)
4. Cross-store data leakage (`(store_id, id)` composite boundary)
5. Outbound SSRF in webhook delivery (`ferqora-extension`)
6. Authentication, RBAC, session, and TOTP step-up MFA bypass (`ferqora-auth`)
7. Supply-chain and container build integrity (`APK_REPOSITORY_BASE`, pinned digests, SBOM)
