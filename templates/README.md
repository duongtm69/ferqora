# FERQORA Developer Scaffold Templates (`templates/`)

Verified blueprints for extending FERQORA cleanly while respecting the L0–L4 crate DAG, MSRV 1.89.0, `#![forbid(unsafe_code)]`, store-scoped composite FKs, and declarative UI/theme/extension contracts.

| Template | Path | Purpose |
|---|---|---|
| Rust Domain Crate | `templates/rust-domain-crate/` | Layer-compliant crate with `rust-version = "1.89.0"` & `[lints] workspace = true` |
| Axum API Handler | `templates/api-handler/handler.rs.tpl` | Store-scoped, RBAC-guarded handler returning uniform `ApiErrorEnvelope` |
| Forward-Only Migration | `templates/migration/00XX_feature.{up,down}.sql` | Composite `(store_id, id)` table with transactional forward-fix safety |
| Frontend Feature Module | `templates/frontend-feature/FeaturePage.tsx.tpl` | `@ferqora/sdk`-only React 19 + TypeScript module with integer minor-unit formatting |
| Theme Starter (`ferqora theme init`) | `templates/theme-starter/` (aligned with `themes/starter/`) | Validated `@ferqora/theme-sdk` declarative theme (`schema_version: 1`, `^1.0.0`) |
| Extension Starter (`ferqora extension init`) | `templates/extension-starter/` (plus `examples/extensions/starter-app/`) | Out-of-process `@ferqora/extension-sdk` least-privilege HMAC-SHA256 webhook service + Dockerfile |
