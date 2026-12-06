# FERQORA Project Governance (`GOVERNANCE.md`)

## 1. Roles

- **Contributors:** Anyone who submits code, documentation, bug reports, or design reviews under the DCO 1.1.
- **Maintainers:** Domain owners responsible for reviewing PRs and maintaining module boundaries (`CODEOWNERS`).
- **Technical Steering Committee (TSC):** Principal Software Architect, Security Lead, and Commerce Core Lead.

## 2. Decision-Making & ADR Process

- Any change to financial invariants, database migrations, public OpenAPI routes, state machines, or cryptographic protocols requires an Architecture Decision Record (`docs/08-decisions-and-open-questions.md`) and explicit sign-off from both the Commerce Core Lead and Security Lead.
- Breaking changes to `/api/v1/*` after `1.0.0` GA require a formal RFC and a minimum 12-month deprecation window.
