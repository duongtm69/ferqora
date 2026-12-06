# 20 — FERQORA Theme Development Guide

**Document ID:** `FERQORA-P5-20`  
**Contract:** Storefront Theme Contract `v1.0.0` (`STOREFRONT_THEME_CONTRACT_MAJOR = 1`)  
**SDK:** `@ferqora/theme-sdk` (`v1.1.0`)  
**CLI:** `ferqora theme init` / `ferqora theme validate`  
**Date:** `2026-11-20`

---

## 1. Architecture Overview

FERQORA storefront themes are **100% declarative JSON packages** (`theme.json` + `theme.config.json` + optional static media assets).

- Themes customize visual design tokens (`colors`, `typography`, `radii`) and declarative section content (`announcement_bar`, `hero`, `category_grid`, `featured_products`, `footer_links`) consumed safely by `apps/storefront`.
- Themes **never** execute custom JavaScript, inject raw HTML/CSS, load remote scripts, or call `eval`/`new Function`.
- Every theme draft is validated server-side by `crates/ferqora-content::validate_theme_configuration` before storage in `theme_instances` / `theme_settings` and served publicly with a canonical SHA-256 `ETag` (`304 Not Modified`) at `GET /api/v1/storefront/theme`.

---

## 2. Manifest Structure (`theme.json`)

Machine-readable schema: `packages/theme-sdk/schemas/theme-manifest.v1.schema.json`.

```json
{
  "schema_version": 1,
  "theme_id": "nordic-minimal",
  "name": "Nordic Minimal Storefront",
  "description": "Clean editorial storefront theme.",
  "theme_version": "1.0.0",
  "compatibility_version": "^1.0.0",
  "author": "Your Studio",
  "license": "Apache-2.0",
  "documentation_url": "https://example.com/docs/nordic-minimal",
  "locale": "en-US",
  "allowed_sections": [
    "announcement_bar",
    "hero",
    "category_grid",
    "featured_products",
    "footer_links"
  ],
  "assets": []
}
```

### Required & Validated Fields
- `schema_version`: Must be integer `1`.
- `theme_id`: `3..=80` characters matching `^[a-z0-9][a-z0-9_-]{2,79}$`.
- `name`: `2..=120` plain-text characters (HTML tags `<` / `>` rejected).
- `theme_version`: Exact SemVer `MAJOR.MINOR.PATCH`.
- `compatibility_version`: Must target major v1 (`^1.0.0`, `~1.0.0`, or `1.0.0`). Wildcards (`*`) and incompatible majors (`^2.0.0`) are rejected.
- `allowed_sections`: Unique subset of the 8 server-allowlisted section types (`announcement_bar`, `hero`, `featured_products`, `product_grid`, `category_grid`, `rich_text`, `editorial_banner`, `footer_links`).

---

## 3. Declarative Configuration (`theme.config.json`)

Machine-readable schema: `packages/theme-sdk/schemas/theme-config.v1.schema.json`.

### Server-Enforced Limits
- Maximum serialized JSON size: **262,144 bytes (256 KiB)**.
- Maximum JSON nesting depth: **8 levels**.
- Top-level keys strictly limited to: `tokens`, `sections`, `layout`, `navigation`, `components`, `assets`, `responsive`. Unknown root fields are rejected.

### Storefront v1 Actively Consumed Tokens (`apps/storefront/src/features/theme/themeTokens.ts`)
- **`tokens.colors`** (strict `#RGB` or `#RRGGBB` hex): `bg_canvas`, `bg_surface`, `bg_surface_muted`, `border_subtle`, `text_primary`, `text_secondary`, `brand_primary`, `brand_primary_hover`, `text_on_brand`, `accent_warm`.
- **`tokens.typography`** (safe font stack `<= 120` chars): `heading_font`, `body_font`, `mono_font`.
- **`tokens.radii`** (`\d{1,3}(px|rem)|9999px|0`): `card`, `button`, `input`.
- **`sections`**: `announcement_bar` (`enabled`, `text`), `hero` (`eyebrow`, `heading`, `subheading`, `cta_label`, `cta_href`, `secondary_cta_label`, `secondary_cta_href`, `image_url`), `category_grid`, `featured_products`, `footer_links` (`tagline`, `copyright`).
- Categories accepted by the server schema (`spacing`, `shadows`, `breakpoints`) or extra section types (`product_grid`, `rich_text`, `editorial_banner`) produce non-fatal `@ferqora/theme-sdk` warnings when not actively rendered by Storefront v1.

---

## 4. Asset Restrictions

- `asset_key`: Unique across the theme, `1..=80` characters matching `^[A-Za-z0-9._-]{1,80}$`.
- `url`: Must start with `https://` or relative `/assets/`. Plain `http://`, `..` traversal, backslashes, `javascript:`, and `data:` URIs are strictly rejected.
- `mime_type`: Strictly limited to `image/png`, `image/jpeg`, `image/webp`, `image/avif`, and `font/woff2`. `image/svg+xml` and executable scripts are blocked to eliminate stored XSS vectors.
- `alt_text`: Plain text only (recommended on all images for WCAG 2.2 AA).

---

## 5. Local Development, Validation & Publishing Workflow

```bash
# 1. Scaffold a new theme offline
ferqora theme init nordic-minimal --dir ./nordic-minimal

# 2. Customize theme.json and theme.config.json
cd nordic-minimal

# 3. Run offline static CLI validation (mirrors crates/ferqora-content)
ferqora theme validate .

# 4. Run SDK validation, unit tests, and emit a PUT /api/v1/admin/themes payload
npm test
npm run pack:payload > /tmp/nordic-theme-payload.json

# 5. Upload draft & publish to your local FERQORA Community Edition store
#    (requires Staff Bearer token with `themes.write`)
curl -fsS -X PUT http://127.0.0.1:8080/api/v1/admin/themes \
  -H "Authorization: Bearer $FERQORA_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d @/tmp/nordic-theme-payload.json

curl -fsS -X POST http://127.0.0.1:8080/api/v1/admin/themes/<theme_instance_uuid>/publish \
  -H "Authorization: Bearer $FERQORA_ADMIN_TOKEN"

# 6. Verify live Storefront theme resolution & ETag caching
curl -i http://127.0.0.1:8080/api/v1/storefront/theme \
  -H "X-Ferqora-Publishable-Key: $FERQORA_PUBLIC_PUBLISHABLE_KEY"
```

---

## 6. Programmatic Validation with `@ferqora/theme-sdk`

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

const outcome = validateThemePackage(manifest, config);
if (!outcome.valid) {
  for (const err of outcome.errors) {
    console.error(`[${err.code}] ${err.path}: ${err.message}`);
  }
  process.exit(1);
}

const etag = await computeThemeEtag(manifest, config);
const payload = prepareThemePublishPayload(manifest, config);
console.log('Validated theme payload ready:', payload.theme_id, etag);
```
