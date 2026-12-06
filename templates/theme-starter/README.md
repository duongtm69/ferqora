# FERQORA Theme Starter

Official declarative Storefront Theme template aligned with `themes/starter/` and FERQORA Theme Engine v1 (`STOREFRONT_THEME_CONTRACT_MAJOR = 1`).

## Files

- `theme.json` — Versioned theme manifest (`schema_version: 1`, `theme_id`, `theme_version`, `compatibility_version`, `allowed_sections`, `assets`).
- `theme.config.json` — Declarative design tokens (`colors`, `typography`, `radii`), sections (`announcement_bar`, `hero`, `category_grid`, `featured_products`, `footer_links`), layout, and assets.
- `assets/` — Static allowlisted media assets (`image/png`, `image/jpeg`, `image/webp`, `image/avif`, `font/woff2`). Never store scripts or raw HTML here.
- `scripts/validate.mjs` — Validates the theme and emits a ready-to-submit `PUT /api/v1/admin/themes` payload using `@ferqora/theme-sdk`.
- `tests/theme.test.mjs` — Automated theme package test suite.

## Workflow

```bash
# 1. Static validation via FERQORA CLI (works offline)
ferqora theme validate .

# 2. SDK validation & tests
npm test
npm run validate

# 3. Generate PUT /api/v1/admin/themes payload and publish to local FERQORA Community Edition
npm run pack:payload > /tmp/theme-payload.json
curl -X PUT http://127.0.0.1:8080/api/v1/admin/themes \
  -H "Authorization: Bearer $FERQORA_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d @/tmp/theme-payload.json

curl -X POST http://127.0.0.1:8080/api/v1/admin/themes/<theme_id>/publish \
  -H "Authorization: Bearer $FERQORA_ADMIN_TOKEN"
```
