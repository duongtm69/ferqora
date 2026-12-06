# 24 — Developer Compatibility, Versioning & Deprecation Policy

**Document ID:** `FERQORA-P5-24`  
**Date:** `2026-11-20`

---

## 1. Versioned Public Surfaces

| Artifact / Contract | Current Version | Versioning Scheme | Compatibility Guarantee |
|---|---|---|---|
| `@ferqora/sdk` | `1.0.0-phase3` | SemVer 2.0.0 | Additive methods & optional fields in `1.x`. |
| `@ferqora/theme-sdk` | `1.1.0` | SemVer 2.0.0 | Backward-compatible with `1.0.0` (retains `checkCompatibilityVersion`, `validateThemePackage`, `computeThemeEtag`, `prepareThemePublishPayload`). |
| `@ferqora/extension-sdk` | `1.0.0` | SemVer 2.0.0 | Stable v1 export surface for `/api/v1/integrations/*` & webhook v1. |
| Theme Manifest & Config Schema | `schema_version: 1` (`STOREFRONT_THEME_CONTRACT_MAJOR = 1`) | Integer schema version + SemVer contract | Themes pinning `compatibility_version: "^1.0.0"` remain valid across all FERQORA `v1.x` theme engines. |
| Extension Manifest Schema | `schema_version: 1` (`EXTENSION_SDK_CONTRACT_MAJOR = 1`) | Integer schema version + SemVer contract | Extensions pinning `sdk_constraint: "^1.0.0"` remain valid across all FERQORA `v1.x` extension registries. |
| FERQORA REST API | `/api/v1/*` | URL major version | Additive fields and new endpoints only within `/api/v1/*`. |
| Outbound Webhook Envelope & Signature | `api_version: "2026-01"`, signature `v1=` | Dated API version + signature scheme prefix | Existing `X-Ferqora-Signature` `v1=` calculation and envelope fields are frozen for `2026-01`. |
| Supported Node.js Runtime | `>= 20.0.0` (tested on Node 22/24) | Active LTS baseline | All developer SDKs have **zero** third-party runtime dependencies. |
| Supported Rust MSRV (`ferqora` CLI) | `1.89.0` | Workspace `rust-version` | Enforced in CI and `tests/contract/validate_dag.py`. |

---

## 2. Compatibility Rules

- **Wildcard Constraints Forbidden:** Neither `compatibility_version: "*"` (themes) nor `sdk_constraint: "*"` (extensions) is allowed. Authors must explicitly pin to a major version range (e.g., `^1.0.0`).
- **Fail-Closed Major Mismatch:** A `^2.0.0` theme or extension manifest is rejected cleanly by both the CLI/SDK and the live API rather than silently attempting partial execution.
- **Additive Evolution Inside Major v1:**
  - New optional manifest fields, new allowlisted webhook event types, and new Storefront CSS tokens may be introduced in minor versions (`1.x`) without breaking existing `1.0.0` themes or extensions.
  - Existing required fields, permission scope names, HMAC signature calculation, and API error codes will not be changed incompatibly inside `v1`.

---

## 3. Deprecation & Breaking-Change Policy

1. **Deprecation Notice:** Deprecated SDK functions, manifest fields, or webhook fields must emit structured warnings (`severity: "warning"`) and be documented in release notes at least **one minor release** and **90 days** before removal (once Public GA begins).
2. **Breaking Changes Require Major Bump:** Removing an exported function, tightening a previously valid schema rule incompatibly, changing the `X-Ferqora-Signature` format (`v2=`), or bumping `STOREFRONT_THEME_CONTRACT_MAJOR` / `EXTENSION_SDK_CONTRACT_MAJOR` requires a new major version (`2.0.0` / `schema_version: 2`).
3. **Internal Files Are Not Public API:** Importing files from `crates/*`, `apps/*`, or internal `dist/` subpaths outside package `exports` is unsupported and may break in any patch release.

---

## 4. Upgrade Guidance

1. Run `ferqora theme validate <dir>` or `ferqora extension validate <dir>` after upgrading `ferqora` CLI or SDK packages to detect any new deprecation warnings.
2. Review `warnings` in the JSON output (for example, `MISSING_SCHEMA_VERSION` when upgrading a P5-01 `theme.json` to P5-02 — add `"schema_version": 1`).
3. Re-run `npm test` and local integration tests against the upgraded FERQORA Community Edition stack before deploying to production.
