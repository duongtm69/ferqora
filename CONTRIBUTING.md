# Contributing to FERQORA (`CONTRIBUTING.md`)

Thank you for contributing to **FERQORA — The Open Commerce Platform**.

## 1. Clean-Room & Licensing Attestation (Mandatory)

1. **Apache-2.0 License:** All contributions are licensed under Apache-2.0.
2. **Developer Certificate of Origin (DCO 1.1):** Every commit must include a `Signed-off-by:` trailer (`git commit -s`).
3. **Strict Clean-Room Rule:** Never copy, translate, or port copyrighted source code, SQL schemas, or templates from Magento/Adobe Commerce, Shopify, or any proprietary software.

## 2. Engineering & Financial Invariant Rules

- **No Floating-Point Money:** Use `ferqora_foundation::Money` (`i64` minor units + currency exponent). `f32`/`f64` for currency arithmetic is strictly forbidden.
- **No Direct Push to `main`:** All changes require a Pull Request and passing CI checks.
- **No Unexecuted Test Claims:** Every bug fix or state transition change must include an executed automated test.
- **Migration Discipline:** Every database change requires paired `.up.sql` and `.down.sql` migrations verified on PostgreSQL 16+.

## 3. Contribution Workflow (Fork → PR → CI → Review)

1. **Discuss First for Large Changes:** Open a [GitHub Discussion](https://github.com/duongtm69/ferqora/discussions) or [Issue](https://github.com/duongtm69/ferqora/issues/new/choose) before implementing major features or architecture changes. Changes affecting financial invariants, migrations, OpenAPI routes, state machines, or cryptography require an ADR (`docs/08-decisions-and-open-questions.md`).
2. **Fork & Branch:** Fork `duongtm69/ferqora` and create a focused branch from `main` (e.g., `fix/checkout-rounding` or `feat/shipping-rate-filter`).
3. **Sign Every Commit (DCO 1.1):** Commit using `git commit -s` so every commit includes a `Signed-off-by:` trailer (verified automatically in CI).
4. **Run Local Checks:** Execute the validation commands below before opening a Pull Request.
5. **Open a Pull Request:** Fill out the PR checklist. Automated CI checks (`ci.yml`) will run on your PR (first-time outside contributors require a quick maintainer click to approve workflow execution).
6. **Review & Merge:** Address review feedback from `CODEOWNERS`; once approved with all checks passing, a maintainer merges your PR into `main`.

## 4. Local Validation Commands

```bash
# 1. Validate OpenAPI 3.1 contract & schemas
python3 tests/contract/validate_openapi.py
python3 tests/contract/validate_schemas.py

# 2. Compile & test TypeScript SDK
cd packages/sdk-ts && npx --yes --package=typescript tsc --project tsconfig.json && node --test ./test/contract.test.mjs

# 3. Format, lint, and test Rust workspace against PostgreSQL 16
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
