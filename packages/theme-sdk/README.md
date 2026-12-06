# `@ferqora/theme-sdk`

Typed Theme Manifest, JSON Schema, Declarative Configuration Validator, Compatibility Checker & ETag Packager for FERQORA Storefront Themes (`STOREFRONT_THEME_CONTRACT_MAJOR = 1`).

- **Zero runtime dependencies** (isomorphic Node.js 20+ and modern browsers via Web Crypto).
- **100% declarative & XSS-safe** — mirrors `crates/ferqora-content::validate_theme_configuration` and `apps/storefront/src/features/theme/themeTokens.ts`.
- **Structured errors & warnings** with machine-readable error codes and field paths.

## Installation (Local Workspace / Packed Tarball)

```bash
npm install @ferqora/theme-sdk
```

## Quick Example

```ts
import fs from 'node:fs';
import {
  parseThemeManifest,
  validateThemePackage,
  prepareThemePublishPayload,
  computeThemeEtag,
} from '@ferqora/theme-sdk';

const manifest = parseThemeManifest(fs.readFileSync('./theme.json', 'utf8'));
const config = JSON.parse(fs.readFileSync('./theme.config.json', 'utf8'));

const result = validateThemePackage(manifest, config);
if (!result.valid) {
  console.error('Validation errors:', result.errors);
  process.exit(1);
}

const etag = await computeThemeEtag(manifest, config);
const payload = prepareThemePublishPayload(manifest, config);
console.log('Ready for PUT /api/v1/admin/themes', { etag, themeId: payload.theme_id });
```

## Exported API Surface

- `validateThemeManifest(input)` — validates `theme.json` schema, SemVer, compatibility, assets, and allowed sections.
- `parseThemeManifest(raw)` — parses JSON string or object and throws `ThemeValidationError` on failure.
- `checkThemeCompatibility(constraint)` — verifies `compatibility_version` against FERQORA storefront contract `v1.0.0`.
- `validateThemeAssets(assets)` — enforces safe asset keys, deduplication, `https://` or `/assets/...` (no traversal), and allowlisted MIME types.
- `validateThemePackage(manifest, config)` — full package validation returning `{ valid, errors, warnings }`.
- `computeThemeEtag(manifest, config)` — SHA-256 ETag matching `crates/ferqora-content`.
- `prepareThemePublishPayload(manifest, config)` — produces a validated `PUT /api/v1/admin/themes` payload.
- JSON Schemas: `@ferqora/theme-sdk/schemas/theme-manifest.v1.schema.json` and `@ferqora/theme-sdk/schemas/theme-config.v1.schema.json`.

## License

Apache-2.0 — see [LICENSE](./LICENSE).
