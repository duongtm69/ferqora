# FERQORA Starter Theme (`ferqora-starter`)

A production-ready declarative storefront theme package compliant with FERQORA Storefront Theme Contract `^1.0.0`.

## Security & Architecture Guarantees
- Strictly declarative JSON configuration (`theme.json` + `theme.config.json`).
- Uses only allowlisted `tokens` (`colors`, `typography`, `spacing`, `radii`) and `sections` (`announcement_bar`, `hero`, `category_grid`, `featured_products`, `footer_links`).
- Zero arbitrary JavaScript execution, zero server-side code execution, and zero raw HTML injection.

## Validate Locally
```bash
cd packages/theme-sdk
npx --yes --package=typescript tsc --project tsconfig.json
node --test test/theme-sdk.test.mjs
```

## Publish to a Running FERQORA Store
Use `prepareThemePublishPayload()` from `@ferqora/theme-sdk` and submit to `PUT /api/v1/admin/themes` followed by `POST /api/v1/admin/themes/{theme_id}/publish` (or paste into the Merchant Admin Dashboard at `/admin/themes`).
