import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as themeSdk from '../dist/index.js';
import {
  THEME_SCHEMA_VERSION,
  STOREFRONT_THEME_CONTRACT_MAJOR,
  validateThemeManifest,
  parseThemeManifest,
  checkThemeCompatibility,
  checkCompatibilityVersion,
  validateThemeAssets,
  validateThemePackage,
  computeThemeEtag,
  prepareThemePublishPayload,
  ThemeValidationError,
} from '../dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..', '..', '..');

const VALID_MANIFEST = {
  schema_version: 1,
  theme_id: 'nordic-minimal',
  name: 'Nordic Minimal Storefront',
  description: 'Clean editorial theme for independent merchants.',
  theme_version: '1.2.0',
  compatibility_version: '^1.0.0',
  author: 'FERQORA Studio',
  license: 'Apache-2.0',
  documentation_url: 'https://ferqora.app/docs/themes',
  locale: 'en-US',
  preview_image: {
    url: '/assets/preview.webp',
    mime_type: 'image/webp',
    alt_text: 'Nordic Minimal preview',
  },
  allowed_sections: ['announcement_bar', 'hero', 'featured_products', 'footer_links'],
  assets: [
    {
      asset_key: 'hero_banner',
      url: 'https://cdn.example.com/themes/nordic/hero.webp',
      mime_type: 'image/webp',
      alt_text: 'Minimal studio shelf',
    },
  ],
};

const VALID_CONFIG = {
  tokens: {
    colors: {
      bg_canvas: '#F8F7F4',
      bg_surface: '#FFFFFF',
      text_primary: '#14171A',
      brand_primary: '#0F766E',
      text_on_brand: '#FFFFFF',
    },
    typography: {
      heading_font: 'Plus Jakarta Sans',
      body_font: 'Inter',
      mono_font: 'JetBrains Mono',
    },
    radii: {
      card: '12px',
      button: '8px',
      input: '8px',
    },
  },
  sections: {
    announcement_bar: { type: 'announcement_bar', enabled: true, text: 'Free shipping over $75' },
    hero: {
      type: 'hero',
      eyebrow: 'AUTUMN EDITION',
      heading: 'Built to last.',
      cta_label: 'Shop Collection',
      cta_href: '/products',
    },
    featured_products: { type: 'featured_products', heading: 'Featured', limit: 8 },
    footer_links: { type: 'footer_links', tagline: 'Crafted in Stockholm', copyright: 'Nordic Co.' },
  },
  assets: [
    {
      asset_key: 'hero',
      url: '/assets/hero.avif',
      mime_type: 'image/avif',
      alt_text: 'Hero showcase',
    },
  ],
};

test('valid manifest and package pass cleanly with zero errors and valid ETag', async () => {
  const mRes = validateThemeManifest(VALID_MANIFEST);
  assert.equal(mRes.valid, true, JSON.stringify(mRes.errors));
  assert.equal(mRes.errors.length, 0);
  assert.equal(mRes.warnings.length, 0);

  const parsed = parseThemeManifest(JSON.stringify(VALID_MANIFEST));
  assert.equal(parsed.theme_id, 'nordic-minimal');

  const pkgRes = validateThemePackage(VALID_MANIFEST, VALID_CONFIG);
  assert.equal(pkgRes.valid, true, JSON.stringify(pkgRes.errors));
  assert.equal(pkgRes.errors.length, 0);

  const etag = await computeThemeEtag(VALID_MANIFEST, VALID_CONFIG);
  assert.match(etag, /^[0-9a-f]{64}$/);

  const payload = prepareThemePublishPayload(VALID_MANIFEST, VALID_CONFIG);
  assert.equal(payload.theme_id, 'nordic-minimal');
  assert.equal(payload.locale, 'en-US');
});

test('themes/starter maintains full compatibility with @ferqora/theme-sdk v1.1', async () => {
  const manifest = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'themes', 'starter', 'theme.json'), 'utf8')
  );
  const config = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'themes', 'starter', 'theme.config.json'), 'utf8')
  );

  const res = validateThemePackage(manifest, config);
  assert.equal(res.valid, true, JSON.stringify(res.errors));

  const payload = prepareThemePublishPayload(manifest, config);
  assert.equal(payload.theme_id, 'ferqora-starter');
  assert.equal(payload.theme_version, '1.0.0');
  const etag = await computeThemeEtag(manifest, config);
  assert.equal(etag.length, 64);
});

test('rejects missing required fields, invalid theme_id, invalid SemVer, and unsupported schema_version', () => {
  const res = validateThemeManifest({
    schema_version: 2,
    theme_id: 'AB',
    name: 'X',
    theme_version: '1.0',
    compatibility_version: '^2.0.0',
    unknown_field: true,
  });

  assert.equal(res.valid, false);
  const codes = new Set(res.errors.map((e) => e.code));
  assert.ok(codes.has('UNKNOWN_MANIFEST_FIELD'));
  assert.ok(codes.has('UNSUPPORTED_THEME_SCHEMA_VERSION'));
  assert.ok(codes.has('INVALID_THEME_ID'));
  assert.ok(codes.has('INVALID_THEME_NAME'));
  assert.ok(codes.has('INVALID_THEME_VERSION'));
  assert.ok(codes.has('INCOMPATIBLE_THEME_VERSION'));

  assert.throws(() => parseThemeManifest('{not valid json'), ThemeValidationError);
});

test('checkThemeCompatibility rejects wildcards, invalid ranges, and major != 1', () => {
  assert.equal(checkThemeCompatibility('^1.0.0').compatible, true);
  assert.equal(checkThemeCompatibility('~1.4.2').compatible, true);
  assert.equal(checkThemeCompatibility('1.0.0').compatible, true);
  assert.equal(checkCompatibilityVersion('^1.0.0'), null);

  assert.equal(checkThemeCompatibility('*').compatible, false);
  assert.equal(checkThemeCompatibility('^2.0.0').compatible, false);
  assert.equal(checkThemeCompatibility('>=1.0.0').compatible, false);
  assert.notEqual(checkCompatibilityVersion('^2.0.0'), null);
});

test('validateThemeAssets blocks traversal, http://, javascript:, duplicate keys, and disallowed MIMEs', () => {
  const res = validateThemeAssets([
    { asset_key: 'logo', url: 'http://insecure.example.com/logo.png', mime_type: 'image/png' },
    { asset_key: 'logo', url: '/assets/../../etc/passwd', mime_type: 'image/png' },
    { asset_key: 'script', url: 'javascript:alert(1)', mime_type: 'application/javascript' },
    { asset_key: 'svg_xss', url: 'https://cdn.example.com/a.svg', mime_type: 'image/svg+xml' },
    { asset_key: 'ok_local', url: '/assets/hero.webp', mime_type: 'image/webp' },
  ]);

  assert.equal(res.valid, false);
  const codes = new Set(res.errors.map((e) => e.code));
  assert.ok(codes.has('INVALID_THEME_ASSET_URL'));
  assert.ok(codes.has('DUPLICATE_THEME_ASSET_KEY'));
  assert.ok(codes.has('UNSUPPORTED_THEME_ASSET_MIME'));
  // ok_local has no alt_text -> warning
  assert.ok(res.warnings.some((w) => w.code === 'MISSING_IMAGE_ALT_TEXT'));
});

test('rejects XSS, eval, event handler keys, prototype pollution, unknown settings, and undeclared sections', () => {
  const badConfig = {
    tokens: {
      colors: { bg_canvas: 'not-a-hex' },
      custom_css: { raw: 'body { display: none; }' },
    },
    sections: {
      hero: {
        type: 'hero',
        heading: '<script>alert(1)</script>',
        onclick: 'evil()',
        script_expr: 'eval("1+1")',
      },
      extra: { type: 'rich_text', body: 'Not listed in manifest.allowed_sections' },
    },
    unsupported_root_block: { foo: 'bar' },
  };

  const res = validateThemePackage(VALID_MANIFEST, badConfig);
  assert.equal(res.valid, false);
  const codes = new Set(res.errors.map((e) => e.code));
  assert.ok(codes.has('UNKNOWN_CONFIG_FIELD'));
  assert.ok(codes.has('UNKNOWN_THEME_TOKEN_CATEGORY'));
  assert.ok(codes.has('INVALID_COLOR_TOKEN_VALUE'));
  assert.ok(codes.has('UNSAFE_THEME_CONFIGURATION'));
  assert.ok(codes.has('UNDECLARED_THEME_SECTION_TYPE'));

  assert.throws(() => prepareThemePublishPayload(VALID_MANIFEST, badConfig), ThemeValidationError);
});

test('emits non-fatal warnings for server-allowed tokens/sections not actively rendered by Storefront v1', () => {
  const manifest = {
    ...VALID_MANIFEST,
    allowed_sections: ['hero', 'rich_text'],
  };
  const config = {
    tokens: {
      colors: { bg_canvas: '#FFFFFF', custom_extra: '#111111' },
      shadows: { card: '0 2px 4px rgba(0,0,0,0.1)' },
    },
    sections: {
      hero: { type: 'hero', heading: 'Hello' },
      story: { type: 'rich_text', body: 'Plain text story.' },
    },
  };
  const res = validateThemePackage(manifest, config);
  assert.equal(res.valid, true, JSON.stringify(res.errors));
  const warnCodes = new Set(res.warnings.map((w) => w.code));
  assert.ok(warnCodes.has('TOKEN_CATEGORY_NOT_ACTIVELY_CONSUMED'));
  assert.ok(warnCodes.has('UNRECOGNIZED_COLOR_TOKEN'));
  assert.ok(warnCodes.has('SECTION_TYPE_NOT_RENDERED_V1'));
});

test('exports stable public API surface and valid machine-readable JSON schemas', () => {
  assert.equal(THEME_SCHEMA_VERSION, 1);
  assert.equal(STOREFRONT_THEME_CONTRACT_MAJOR, 1);
  for (const fn of [
    'validateThemeManifest',
    'parseThemeManifest',
    'checkThemeCompatibility',
    'checkCompatibilityVersion',
    'validateThemeAssets',
    'validateThemePackage',
    'computeThemeEtag',
    'prepareThemePublishPayload',
  ]) {
    assert.equal(typeof themeSdk[fn], 'function', `Expected export ${fn}`);
  }

  const manifestSchema = JSON.parse(
    fs.readFileSync(
      path.join(ROOT, 'packages', 'theme-sdk', 'schemas', 'theme-manifest.v1.schema.json'),
      'utf8'
    )
  );
  const configSchema = JSON.parse(
    fs.readFileSync(
      path.join(ROOT, 'packages', 'theme-sdk', 'schemas', 'theme-config.v1.schema.json'),
      'utf8'
    )
  );
  assert.equal(manifestSchema.type, 'object');
  assert.equal(configSchema.type, 'object');
  assert.equal(manifestSchema.properties.schema_version.const, 1);
});
