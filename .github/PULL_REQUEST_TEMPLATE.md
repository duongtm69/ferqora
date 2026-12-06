## Summary

<!-- Describe what this PR changes and why. Link any related Issue (e.g., Fixes #123). -->

## Type of Change

- [ ] Bug fix (non-breaking change)
- [ ] Feature / enhancement
- [ ] Documentation / developer experience
- [ ] Refactor / chore / CI
- [ ] Breaking change (requires ADR/RFC)

## Mandatory Contributor Checklist

- [ ] **DCO 1.1 Sign-Off:** Every commit includes `Signed-off-by:` (`git commit -s`).
- [ ] **Clean-Room & Apache-2.0:** All code, SQL, and assets are original work under Apache-2.0 (never copied/ported from proprietary software).
- [ ] **Financial & Tenant Invariants:** Zero `f32`/`f64` for money (uses `ferqora_foundation::Money` `i64`); multi-tenant `(store_id, id)` isolation preserved.
- [ ] **Migrations (if DB touched):** Paired `.up.sql` and `.down.sql` migrations verified on PostgreSQL 16.
- [ ] **Automated Tests:** Added or updated tests covering the change and ran local validation checks (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, contract validators).
