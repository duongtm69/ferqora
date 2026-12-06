# 22 — FERQORA CLI Reference (`ferqora`)

**Document ID:** `FERQORA-P5-22`  
**Binary:** `apps/cli` (`ferqora-cli` / binary `ferqora`)  
**MSRV:** Rust `1.89.0`  
**Date:** `2026-11-20`

---

## 1. Command Overview

All commands support `--json` for machine-readable CI output and return exit code `0` on success or `1` on failure.

### Self-Hosted Operations Commands (P5-01 — Preserved Unchanged)

| Command | Description |
|---|---|
| `ferqora version [--json]` | Prints CLI version, schema target (`v10`), MSRV (`1.89.0`), and platform. |
| `ferqora config validate [--json]` | Validates environment & `*_FILE` secret mounts against `ApiConfig` (redacts all secrets). |
| `ferqora doctor [--api-url URL] [--json]` | Checks config, PG16 connectivity, schema `v10`, migration SHA-256 checksums, and `/readyz`. |
| `ferqora migrate [--json]` | Runs forward-only `MigrationRunner::run_pending_migrations`. |
| `ferqora bootstrap-admin --store-slug <slug> --store-name <name> --email <email> --full-name <name> [--currency USD] [--create-publishable-key]` | One-time initial store + Owner + TOTP MFA + optional `pk_` key creation (password via `FERQORA_BOOTSTRAP_ADMIN_PASSWORD` env only; `--password` flag rejected). |
| `ferqora storefront-key create --store-slug <slug> [--name <label>] [--json]` | Mints a channel-scoped `pk_live_...` storefront publishable key. |
| `ferqora backup --output <file.dump> [--json]` | Custom `pg_dump` + `.sha256` sidecar + mode `0600` + `pg_restore --list` verification. |
| `ferqora restore --input <file.dump> --confirm-restore <db_name> [--json]` | Verifies `.sha256` sidecar + exact database confirmation guard + `pg_restore` + schema/row verification. |

### Developer Ecosystem Commands (P5-02)

| Command | Description |
|---|---|
| `ferqora theme init <name> [--dir <path>] [--force] [--json]` | Scaffolds a declarative storefront theme offline from checked-in `templates/theme-starter/`. |
| `ferqora theme validate <path> [--json]` | Statically validates `theme.json` + `theme.config.json` against `crates/ferqora-content` v1 rules. |
| `ferqora extension init <name> [--dir <path>] [--force] [--json]` | Scaffolds an out-of-process extension offline from checked-in `templates/extension-starter/`. |
| `ferqora extension validate <path> [--json]` | Statically validates `ferqora.extension.json` against `crates/ferqora-extension` v1 rules. |

---

## 2. Scaffolding Safety Guarantees

- **100% Offline & Deterministic:** Templates are embedded at compile time directly from `templates/theme-starter/` and `templates/extension-starter/`.
- **Identifier & Path-Traversal Protection:** Rejects invalid slugs, path separators inside names, and any `..` traversal component in `--dir` (`PATH_TRAVERSAL_FORBIDDEN`).
- **Overwrite Protection:** Refuses to overwrite non-empty directories (`TARGET_DIRECTORY_EXISTS`) unless `--force` is explicitly supplied.
- **Zero Embedded Credentials:** Generated `.env.example` files contain placeholder strings only — never real keys or secrets.

---

## 3. Static Validation vs. Live Integration Testing

Both `ferqora theme validate` and `ferqora extension validate` emit `"validation_scope": "static_only"` in `--json` output and print an explicit note in human output:

- **What static validation proves:** Schema version, SemVer format, compatibility constraints, allowed tokens/sections/assets (themes), least-privilege permissions and allowlisted events (extensions), and XSS/traversal rejection — matching the exact Rust server validators.
- **What static validation does NOT prove:** That a theme renders as expected in a live browser or that an extension service starts, authenticates to `ferqora-api`, and processes real signed webhooks. Always follow static validation with unit tests (`npm test`) and local integration tests against a running FERQORA Community Edition stack.

---

## 4. CI Examples

```bash
# Validate a theme in CI (exit 0 = PASS, exit 1 = FAIL)
ferqora theme validate ./my-theme --json

# Validate an extension manifest in CI (exit 0 = PASS, exit 1 = FAIL)
ferqora extension validate ./my-extension --json
```
