/**
 * @ferqora/theme-sdk — Declarative Storefront Theme Validator, Compatibility Checker & Publish Packager
 *
 * Mirrors every server-side rule enforced by `crates/ferqora-content`
 * (`STOREFRONT_THEME_CONTRACT_MAJOR = 1`) and aligns with the Storefront token consumer
 * in `apps/storefront/src/features/theme/themeTokens.ts`.
 *
 * Zero runtime dependencies; works in Node.js 20+ and modern browsers.
 */

export const THEME_SCHEMA_VERSION = 1 as const;
export const STOREFRONT_THEME_CONTRACT_MAJOR = 1 as const;
export const STOREFRONT_THEME_CONTRACT_VERSION = '1.0.0' as const;
export const MAX_THEME_CONFIG_BYTES = 262_144;
export const MAX_THEME_JSON_DEPTH = 8;

const THEME_ID_RE = /^[a-z0-9][a-z0-9_-]{2,79}$/;
const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)$/;
const ASSET_KEY_RE = /^[A-Za-z0-9._-]{1,80}$/;
const HEX_COLOR_RE = /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/;
const SAFE_FONT_RE = /^[a-zA-Z0-9 ,'"_-]{1,120}$/;
const SAFE_RADIUS_RE = /^(\d{1,3}(px|rem)|9999px|0)$/;
const LOCALE_RE = /^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8})*$/;

export const ALLOWED_MANIFEST_KEYS = new Set<string>([
  'schema_version',
  'theme_id',
  'name',
  'description',
  'theme_version',
  'compatibility_version',
  'author',
  'license',
  'documentation_url',
  'locale',
  'preview_image',
  'allowed_sections',
  'assets',
]);

export const ALLOWED_CONFIG_TOP_KEYS = new Set<string>([
  'tokens',
  'sections',
  'layout',
  'navigation',
  'components',
  'assets',
  'responsive',
]);

export const ALLOWED_TOKEN_TOP_KEYS = new Set<string>([
  'colors',
  'typography',
  'spacing',
  'radii',
  'shadows',
  'breakpoints',
]);

/** Token categories actively applied as CSS custom properties by Storefront v1 (`themeTokens.ts`). */
export const STOREFRONT_CONSUMED_TOKEN_KEYS = new Set<string>([
  'colors',
  'typography',
  'radii',
]);

export const ALLOWED_COLOR_TOKEN_KEYS = new Set<string>([
  'bg_canvas',
  'bg_surface',
  'bg_surface_muted',
  'border_subtle',
  'text_primary',
  'text_secondary',
  'brand_primary',
  'brand_primary_hover',
  'text_on_brand',
  'accent_warm',
  'background',
  'surface',
  'surface_muted',
  'border',
  'foreground',
  'muted_foreground',
  'primary',
  'primary_hover',
  'accent',
  'on_primary',
]);

export const ALLOWED_TYPOGRAPHY_TOKEN_KEYS = new Set<string>([
  'heading_font',
  'body_font',
  'mono_font',
  'font_display',
  'font_sans',
  'font_mono',
  'font_heading',
  'font_body',
  'base_size_px',
]);

export const ALLOWED_RADII_TOKEN_KEYS = new Set<string>([
  'card',
  'button',
  'input',
  'lg',
  'md',
  'card_px',
  'button_px',
]);

export const ALLOWED_SECTION_TYPES = new Set<string>([
  'announcement_bar',
  'hero',
  'featured_products',
  'product_grid',
  'category_grid',
  'rich_text',
  'editorial_banner',
  'footer_links',
]);

/** Section types actively rendered on Storefront v1 pages (`apps/storefront`). */
export const STOREFRONT_RENDERED_SECTION_TYPES = new Set<string>([
  'announcement_bar',
  'hero',
  'category_grid',
  'featured_products',
  'footer_links',
]);

export const ALLOWED_ASSET_MIMES = new Set<string>([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/avif',
  'font/woff2',
]);

export const ALLOWED_PREVIEW_IMAGE_MIMES = new Set<string>([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/avif',
]);

const FORBIDDEN_PATTERNS: readonly string[] = [
  '<script',
  '</script',
  '<iframe',
  '<object',
  '<embed',
  '<applet',
  '<meta',
  '<link',
  '<style',
  '<svg',
  '<math',
  'javascript:',
  'vbscript:',
  'data:text/html',
  'onerror=',
  'onload=',
  'onclick=',
  'onmouseover=',
  'onfocus=',
  'expression(',
  'eval(',
  'new function(',
];

const FORBIDDEN_JSON_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

export type ValidationSeverity = 'error' | 'warning';

export interface ThemeValidationIssue {
  readonly code: string;
  readonly path: string;
  readonly message: string;
  readonly severity: ValidationSeverity;
}

export interface ThemeAsset {
  readonly asset_key: string;
  readonly url: string;
  readonly mime_type: string;
  readonly alt_text?: string | null;
}

export interface ThemePreviewImage {
  readonly url: string;
  readonly mime_type: 'image/png' | 'image/jpeg' | 'image/webp' | 'image/avif';
  readonly alt_text?: string;
}

export interface ThemeManifest {
  readonly schema_version?: 1;
  readonly theme_id: string;
  readonly name: string;
  readonly description?: string;
  readonly theme_version: string;
  readonly compatibility_version: string;
  readonly author?: string;
  readonly license?: string;
  readonly documentation_url?: string;
  readonly locale?: string;
  readonly preview_image?: ThemePreviewImage;
  readonly allowed_sections?: readonly string[];
  readonly assets?: readonly ThemeAsset[];
}

export interface ThemeConfigPayload {
  readonly tokens: Record<string, unknown>;
  readonly sections: Record<string, unknown>;
  readonly layout?: Record<string, unknown>;
  readonly navigation?: Record<string, unknown>;
  readonly components?: Record<string, unknown>;
  readonly assets?: readonly ThemeAsset[];
  readonly responsive?: Record<string, unknown>;
}

export interface ThemeCompatibilityResult {
  readonly compatible: boolean;
  readonly constraint: string;
  readonly engineVersion: string;
  readonly issue?: ThemeValidationIssue;
}

export interface ThemeValidationOutcome {
  readonly valid: boolean;
  readonly errors: readonly ThemeValidationIssue[];
  readonly warnings: readonly ThemeValidationIssue[];
  readonly normalizedEtag?: string;
}

export interface ThemePublishPayload {
  readonly theme_id: string;
  readonly name: string;
  readonly theme_version: string;
  readonly compatibility_version: string;
  readonly locale: string;
  readonly config: ThemeConfigPayload;
}

export class ThemeValidationError extends Error {
  public readonly issues: readonly ThemeValidationIssue[];

  constructor(message: string, issues: readonly ThemeValidationIssue[]) {
    super(message);
    this.name = 'ThemeValidationError';
    this.issues = issues;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isSafeAssetUrl(raw: string): boolean {
  const url = raw.trim();
  if (!url || url.length > 512) return false;
  const lower = url.toLowerCase();
  if (
    url.includes('..') ||
    url.includes('\\') ||
    url.includes('\0') ||
    lower.includes('javascript:') ||
    lower.includes('vbscript:') ||
    lower.includes('data:')
  ) {
    return false;
  }
  return url.startsWith('https://') || url.startsWith('/assets/');
}

function scanJsonTree(
  val: unknown,
  depth: number,
  path: string,
  errors: ThemeValidationIssue[]
): void {
  if (depth > MAX_THEME_JSON_DEPTH) {
    errors.push({
      code: 'THEME_CONFIG_DEPTH_EXCEEDED',
      path,
      message: `Theme configuration nesting depth exceeds maximum (${MAX_THEME_JSON_DEPTH})`,
      severity: 'error',
    });
    return;
  }

  if (typeof val === 'string') {
    const lower = val.toLowerCase();
    for (const pat of FORBIDDEN_PATTERNS) {
      if (lower.includes(pat)) {
        errors.push({
          code: 'UNSAFE_THEME_CONFIGURATION',
          path,
          message: `Theme string contains forbidden executable or markup pattern '${pat}'`,
          severity: 'error',
        });
      }
    }
    return;
  }

  if (Array.isArray(val)) {
    val.forEach((item, idx) => scanJsonTree(item, depth + 1, `${path}[${idx}]`, errors));
    return;
  }

  if (isPlainObject(val)) {
    for (const [k, v] of Object.entries(val)) {
      const childPath = path ? `${path}.${k}` : k;
      if (FORBIDDEN_JSON_KEYS.has(k)) {
        errors.push({
          code: 'UNSAFE_THEME_CONFIGURATION',
          path: childPath,
          message: `Forbidden property key '${k}' is not allowed in theme configuration`,
          severity: 'error',
        });
      } else if (
        k.toLowerCase().startsWith('on') &&
        k.length > 2 &&
        /^[a-zA-Z]$/.test(k.charAt(2))
      ) {
        errors.push({
          code: 'UNSAFE_THEME_CONFIGURATION',
          path: childPath,
          message: `Event handler property '${k}' is forbidden in theme configuration`,
          severity: 'error',
        });
      }
      scanJsonTree(v, depth + 1, childPath, errors);
    }
  }
}

/**
 * Checks whether a theme's `compatibility_version` constraint is compatible with
 * the current FERQORA Storefront Theme Contract (`v1.0.0`).
 */
export function checkThemeCompatibility(constraint: string): ThemeCompatibilityResult {
  const raw = typeof constraint === 'string' ? constraint.trim() : '';
  if (!raw || raw === '*') {
    return {
      compatible: false,
      constraint: raw,
      engineVersion: STOREFRONT_THEME_CONTRACT_VERSION,
      issue: {
        code: 'INCOMPATIBLE_THEME_VERSION',
        path: 'manifest.compatibility_version',
        message: "compatibility_version must not be empty or wildcard '*'; pin to ^1.0.0",
        severity: 'error',
      },
    };
  }
  const cleaned = raw.replace(/^[~^]/, '').replace(/^v/, '');
  const m = SEMVER_RE.exec(cleaned);
  if (!m) {
    return {
      compatible: false,
      constraint: raw,
      engineVersion: STOREFRONT_THEME_CONTRACT_VERSION,
      issue: {
        code: 'INVALID_COMPATIBILITY_VERSION',
        path: 'manifest.compatibility_version',
        message: `compatibility_version '${raw}' must be MAJOR.MINOR.PATCH (optional ^ or ~ prefix)`,
        severity: 'error',
      },
    };
  }
  const major = Number(m[1]);
  if (major !== STOREFRONT_THEME_CONTRACT_MAJOR) {
    return {
      compatible: false,
      constraint: raw,
      engineVersion: STOREFRONT_THEME_CONTRACT_VERSION,
      issue: {
        code: 'INCOMPATIBLE_THEME_VERSION',
        path: 'manifest.compatibility_version',
        message: `compatibility_version '${raw}' is incompatible with FERQORA storefront contract v${STOREFRONT_THEME_CONTRACT_VERSION}`,
        severity: 'error',
      },
    };
  }
  return {
    compatible: true,
    constraint: raw,
    engineVersion: STOREFRONT_THEME_CONTRACT_VERSION,
  };
}

/**
 * Backward-compatible helper retained from `@ferqora/theme-sdk` v1.0.0.
 * Returns an error message string if incompatible, or `null` if compatible.
 */
export function checkCompatibilityVersion(constraint: string): string | null {
  const res = checkThemeCompatibility(constraint);
  return res.compatible ? null : (res.issue?.message ?? 'Incompatible compatibility_version');
}

/**
 * Validates theme asset entries (safe asset keys, duplicate detection, allowlisted MIME types,
 * safe `https://` or `/assets/...` URLs without traversal, and sanitized alt text).
 */
export function validateThemeAssets(
  assets: readonly unknown[],
  basePath = 'assets'
): ThemeValidationOutcome {
  const errors: ThemeValidationIssue[] = [];
  const warnings: ThemeValidationIssue[] = [];
  const seenKeys = new Set<string>();

  assets.forEach((raw, idx) => {
    const itemPath = `${basePath}[${idx}]`;
    if (!isPlainObject(raw)) {
      errors.push({
        code: 'INVALID_THEME_ASSET',
        path: itemPath,
        message: 'Theme asset entry must be an object',
        severity: 'error',
      });
      return;
    }

    const allowedKeys = new Set(['asset_key', 'url', 'mime_type', 'alt_text']);
    for (const key of Object.keys(raw)) {
      if (!allowedKeys.has(key)) {
        errors.push({
          code: 'UNKNOWN_THEME_ASSET_FIELD',
          path: `${itemPath}.${key}`,
          message: `Unsupported field '${key}' in theme asset entry`,
          severity: 'error',
        });
      }
    }

    const assetKey = typeof raw['asset_key'] === 'string' ? raw['asset_key'].trim() : '';
    if (!ASSET_KEY_RE.test(assetKey)) {
      errors.push({
        code: 'INVALID_THEME_ASSET_KEY',
        path: `${itemPath}.asset_key`,
        message: `asset_key '${assetKey}' must match ^[A-Za-z0-9._-]{1,80}$`,
        severity: 'error',
      });
    } else if (seenKeys.has(assetKey)) {
      errors.push({
        code: 'DUPLICATE_THEME_ASSET_KEY',
        path: `${itemPath}.asset_key`,
        message: `Duplicate theme asset_key '${assetKey}'`,
        severity: 'error',
      });
    } else {
      seenKeys.add(assetKey);
    }

    const url = typeof raw['url'] === 'string' ? raw['url'].trim() : '';
    if (!isSafeAssetUrl(url)) {
      errors.push({
        code: 'INVALID_THEME_ASSET_URL',
        path: `${itemPath}.url`,
        message: `Theme asset '${assetKey || idx}' URL must use https:// or relative /assets/ path without traversal`,
        severity: 'error',
      });
    }

    const mimeType = typeof raw['mime_type'] === 'string' ? raw['mime_type'].trim() : '';
    if (!ALLOWED_ASSET_MIMES.has(mimeType)) {
      errors.push({
        code: 'UNSUPPORTED_THEME_ASSET_MIME',
        path: `${itemPath}.mime_type`,
        message: `Theme asset '${assetKey || idx}' uses disallowed MIME type '${mimeType}'`,
        severity: 'error',
      });
    }

    if (raw['alt_text'] !== undefined && raw['alt_text'] !== null) {
      if (typeof raw['alt_text'] !== 'string') {
        errors.push({
          code: 'INVALID_THEME_ASSET_ALT',
          path: `${itemPath}.alt_text`,
          message: 'alt_text must be a string or null',
          severity: 'error',
        });
      } else {
        scanJsonTree(raw['alt_text'], 0, `${itemPath}.alt_text`, errors);
      }
    } else if (mimeType.startsWith('image/')) {
      warnings.push({
        code: 'MISSING_IMAGE_ALT_TEXT',
        path: `${itemPath}.alt_text`,
        message: `Image asset '${assetKey || idx}' is missing accessible alt_text (recommended for WCAG 2.2 AA)`,
        severity: 'warning',
      });
    }
  });

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

/**
 * Validates a `theme.json` manifest object with structured errors and warnings.
 */
export function validateThemeManifest(input: unknown): ThemeValidationOutcome {
  const errors: ThemeValidationIssue[] = [];
  const warnings: ThemeValidationIssue[] = [];

  if (!isPlainObject(input)) {
    return {
      valid: false,
      errors: [
        {
          code: 'INVALID_THEME_MANIFEST',
          path: 'manifest',
          message: 'Theme manifest must be a JSON object',
          severity: 'error',
        },
      ],
      warnings: [],
    };
  }

  for (const key of Object.keys(input)) {
    if (!ALLOWED_MANIFEST_KEYS.has(key)) {
      errors.push({
        code: 'UNKNOWN_MANIFEST_FIELD',
        path: `manifest.${key}`,
        message: `Unsupported field '${key}' in theme manifest`,
        severity: 'error',
      });
    }
  }

  if (input['schema_version'] === undefined) {
    warnings.push({
      code: 'MISSING_SCHEMA_VERSION',
      path: 'manifest.schema_version',
      message: 'schema_version is omitted; defaulting to v1 (explicitly set "schema_version": 1)',
      severity: 'warning',
    });
  } else if (input['schema_version'] !== THEME_SCHEMA_VERSION) {
    errors.push({
      code: 'UNSUPPORTED_THEME_SCHEMA_VERSION',
      path: 'manifest.schema_version',
      message: `Unsupported theme schema_version '${String(input['schema_version'])}'; expected ${THEME_SCHEMA_VERSION}`,
      severity: 'error',
    });
  }

  const themeId = typeof input['theme_id'] === 'string' ? input['theme_id'].trim() : '';
  if (!THEME_ID_RE.test(themeId)) {
    errors.push({
      code: 'INVALID_THEME_ID',
      path: 'manifest.theme_id',
      message: `Invalid theme_id '${themeId}'; must match ^[a-z0-9][a-z0-9_-]{2,79}$ (3..=80 chars)`,
      severity: 'error',
    });
  }

  const name = typeof input['name'] === 'string' ? input['name'].trim() : '';
  if (name.length < 2 || name.length > 120 || name.includes('<') || name.includes('>')) {
    errors.push({
      code: 'INVALID_THEME_NAME',
      path: 'manifest.name',
      message: 'Theme name must be 2..=120 plain-text characters without HTML markup',
      severity: 'error',
    });
  }

  const themeVersion =
    typeof input['theme_version'] === 'string' ? input['theme_version'].trim() : '';
  if (!SEMVER_RE.test(themeVersion)) {
    errors.push({
      code: 'INVALID_THEME_VERSION',
      path: 'manifest.theme_version',
      message: `Invalid theme_version '${themeVersion}'; expected MAJOR.MINOR.PATCH`,
      severity: 'error',
    });
  }

  const compat = checkThemeCompatibility(
    typeof input['compatibility_version'] === 'string' ? input['compatibility_version'] : ''
  );
  if (!compat.compatible && compat.issue) {
    errors.push(compat.issue);
  }

  if (input['description'] !== undefined) {
    if (typeof input['description'] !== 'string' || input['description'].length > 500) {
      errors.push({
        code: 'INVALID_THEME_DESCRIPTION',
        path: 'manifest.description',
        message: 'description must be a string <= 500 characters',
        severity: 'error',
      });
    } else {
      scanJsonTree(input['description'], 0, 'manifest.description', errors);
    }
  }

  if (input['author'] !== undefined) {
    if (
      typeof input['author'] !== 'string' ||
      input['author'].trim().length === 0 ||
      input['author'].trim().length > 120
    ) {
      errors.push({
        code: 'INVALID_THEME_AUTHOR',
        path: 'manifest.author',
        message: 'author must be a non-empty string <= 120 characters',
        severity: 'error',
      });
    }
  }

  if (input['license'] !== undefined) {
    if (
      typeof input['license'] !== 'string' ||
      input['license'].trim().length === 0 ||
      input['license'].trim().length > 64
    ) {
      errors.push({
        code: 'INVALID_THEME_LICENSE',
        path: 'manifest.license',
        message: 'license must be a valid SPDX string <= 64 characters',
        severity: 'error',
      });
    }
  }

  if (input['documentation_url'] !== undefined) {
    if (
      typeof input['documentation_url'] !== 'string' ||
      !input['documentation_url'].trim().startsWith('https://')
    ) {
      errors.push({
        code: 'INVALID_DOCUMENTATION_URL',
        path: 'manifest.documentation_url',
        message: 'documentation_url must start with https://',
        severity: 'error',
      });
    }
  }

  if (input['locale'] !== undefined) {
    const locale = typeof input['locale'] === 'string' ? input['locale'].trim() : '';
    if (locale.length < 2 || locale.length > 16 || !LOCALE_RE.test(locale)) {
      errors.push({
        code: 'INVALID_LOCALE',
        path: 'manifest.locale',
        message: `Invalid locale '${locale}'; expected BCP-47 locale (2..=16 chars, e.g. en-US)`,
        severity: 'error',
      });
    }
  }

  if (input['preview_image'] !== undefined) {
    const pi = input['preview_image'];
    if (!isPlainObject(pi)) {
      errors.push({
        code: 'INVALID_PREVIEW_IMAGE',
        path: 'manifest.preview_image',
        message: 'preview_image must be an object with url and mime_type',
        severity: 'error',
      });
    } else {
      const piUrl = typeof pi['url'] === 'string' ? pi['url'].trim() : '';
      const piMime = typeof pi['mime_type'] === 'string' ? pi['mime_type'].trim() : '';
      if (!isSafeAssetUrl(piUrl)) {
        errors.push({
          code: 'INVALID_PREVIEW_IMAGE_URL',
          path: 'manifest.preview_image.url',
          message: 'preview_image.url must be https:// or safe /assets/... path without traversal',
          severity: 'error',
        });
      }
      if (!ALLOWED_PREVIEW_IMAGE_MIMES.has(piMime)) {
        errors.push({
          code: 'UNSUPPORTED_PREVIEW_IMAGE_MIME',
          path: 'manifest.preview_image.mime_type',
          message: `preview_image.mime_type '${piMime}' must be one of image/png, image/jpeg, image/webp, image/avif`,
          severity: 'error',
        });
      }
    }
  }

  if (input['allowed_sections'] !== undefined) {
    if (!Array.isArray(input['allowed_sections'])) {
      errors.push({
        code: 'INVALID_ALLOWED_SECTIONS',
        path: 'manifest.allowed_sections',
        message: 'allowed_sections must be an array of section type identifiers',
        severity: 'error',
      });
    } else {
      const seenSec = new Set<string>();
      input['allowed_sections'].forEach((sec, idx) => {
        if (typeof sec !== 'string' || !ALLOWED_SECTION_TYPES.has(sec)) {
          errors.push({
            code: 'DISALLOWED_THEME_SECTION_TYPE',
            path: `manifest.allowed_sections[${idx}]`,
            message: `Disallowed section type '${String(sec)}' in manifest.allowed_sections`,
            severity: 'error',
          });
          return;
        }
        if (seenSec.has(sec)) {
          errors.push({
            code: 'DUPLICATE_ALLOWED_SECTION',
            path: `manifest.allowed_sections[${idx}]`,
            message: `Duplicate section type '${sec}' in manifest.allowed_sections`,
            severity: 'error',
          });
        } else {
          seenSec.add(sec);
        }
      });
    }
  }

  if (input['assets'] !== undefined) {
    if (!Array.isArray(input['assets'])) {
      errors.push({
        code: 'INVALID_THEME_ASSETS',
        path: 'manifest.assets',
        message: 'manifest.assets must be an array',
        severity: 'error',
      });
    } else {
      const assetRes = validateThemeAssets(input['assets'], 'manifest.assets');
      errors.push(...assetRes.errors);
      warnings.push(...assetRes.warnings);
    }
  }

  scanJsonTree(input, 0, 'manifest', errors);

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

/**
 * Parses and strictly validates a raw JSON string or object into a typed `ThemeManifest`.
 * Throws `ThemeValidationError` on invalid input.
 */
export function parseThemeManifest(raw: string | unknown): ThemeManifest {
  let parsed: unknown = raw;
  if (typeof raw === 'string') {
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new ThemeValidationError('Malformed JSON in theme manifest', [
        {
          code: 'INVALID_THEME_JSON',
          path: 'manifest',
          message: err instanceof Error ? err.message : 'Invalid JSON',
          severity: 'error',
        },
      ]);
    }
  }
  const outcome = validateThemeManifest(parsed);
  if (!outcome.valid) {
    throw new ThemeValidationError(
      `Invalid theme manifest: ${outcome.errors.map((e) => `${e.path}: ${e.message}`).join('; ')}`,
      outcome.errors
    );
  }
  return parsed as ThemeManifest;
}

/**
 * Computes the canonical SHA-256 ETag digest matching `crates/ferqora-content::validate_theme_configuration`.
 */
export async function computeThemeEtag(
  manifest: ThemeManifest,
  config: ThemeConfigPayload
): Promise<string> {
  const serialized = JSON.stringify(config);
  const bytes = new TextEncoder().encode(
    `${manifest.theme_id}:${manifest.theme_version}:${serialized}`
  );
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Strictly validates a complete theme package (`theme.json` + `theme.config.json`) against
 * FERQORA Theme Engine v1 rules, returning structured errors and Storefront v1 consumption warnings.
 */
export function validateThemePackage(
  manifest: unknown,
  config: unknown
): ThemeValidationOutcome {
  const manifestRes = validateThemeManifest(manifest);
  const errors: ThemeValidationIssue[] = [...manifestRes.errors];
  const warnings: ThemeValidationIssue[] = [...manifestRes.warnings];

  if (!isPlainObject(config)) {
    errors.push({
      code: 'INVALID_THEME_CONFIG',
      path: 'config',
      message: 'Theme configuration must be a JSON object',
      severity: 'error',
    });
    return { valid: false, errors, warnings };
  }

  for (const key of Object.keys(config)) {
    if (!ALLOWED_CONFIG_TOP_KEYS.has(key)) {
      errors.push({
        code: 'UNKNOWN_CONFIG_FIELD',
        path: `config.${key}`,
        message: `Unsupported top-level field '${key}' in theme configuration`,
        severity: 'error',
      });
    }
  }

  const serialized = JSON.stringify(config);
  if (new TextEncoder().encode(serialized).byteLength > MAX_THEME_CONFIG_BYTES) {
    errors.push({
      code: 'THEME_CONFIG_TOO_LARGE',
      path: 'config',
      message: `Theme configuration exceeds maximum size of ${MAX_THEME_CONFIG_BYTES} bytes`,
      severity: 'error',
    });
  }

  // Tokens validation
  const tokensVal = config['tokens'];
  if (!isPlainObject(tokensVal)) {
    errors.push({
      code: 'INVALID_THEME_TOKENS',
      path: 'config.tokens',
      message: 'config.tokens must be a JSON object',
      severity: 'error',
    });
  } else {
    for (const [groupKey, groupVal] of Object.entries(tokensVal)) {
      if (!ALLOWED_TOKEN_TOP_KEYS.has(groupKey)) {
        errors.push({
          code: 'UNKNOWN_THEME_TOKEN_CATEGORY',
          path: `config.tokens.${groupKey}`,
          message: `Unknown or disallowed top-level token category '${groupKey}'`,
          severity: 'error',
        });
        continue;
      }
      if (!STOREFRONT_CONSUMED_TOKEN_KEYS.has(groupKey)) {
        warnings.push({
          code: 'TOKEN_CATEGORY_NOT_ACTIVELY_CONSUMED',
          path: `config.tokens.${groupKey}`,
          message: `Token category '${groupKey}' is accepted by the server schema but not actively mapped to CSS variables by Storefront v1`,
          severity: 'warning',
        });
      }
      if (!isPlainObject(groupVal)) {
        errors.push({
          code: 'INVALID_THEME_TOKEN_GROUP',
          path: `config.tokens.${groupKey}`,
          message: `Token category '${groupKey}' must be a JSON object`,
          severity: 'error',
        });
        continue;
      }

      if (groupKey === 'colors') {
        for (const [ck, cv] of Object.entries(groupVal)) {
          if (!ALLOWED_COLOR_TOKEN_KEYS.has(ck)) {
            warnings.push({
              code: 'UNRECOGNIZED_COLOR_TOKEN',
              path: `config.tokens.colors.${ck}`,
              message: `Color token '${ck}' is not mapped by Storefront v1 themeTokens.ts`,
              severity: 'warning',
            });
          }
          if (typeof cv !== 'string' || !HEX_COLOR_RE.test(cv.trim())) {
            errors.push({
              code: 'INVALID_COLOR_TOKEN_VALUE',
              path: `config.tokens.colors.${ck}`,
              message: `Color token '${ck}' must be a valid hex color (#RGB or #RRGGBB)`,
              severity: 'error',
            });
          }
        }
      } else if (groupKey === 'typography') {
        for (const [tk, tv] of Object.entries(groupVal)) {
          if (!ALLOWED_TYPOGRAPHY_TOKEN_KEYS.has(tk)) {
            warnings.push({
              code: 'UNRECOGNIZED_TYPOGRAPHY_TOKEN',
              path: `config.tokens.typography.${tk}`,
              message: `Typography token '${tk}' is not mapped by Storefront v1 themeTokens.ts`,
              severity: 'warning',
            });
          }
          if (tk === 'base_size_px') {
            if (typeof tv !== 'number' || tv < 12 || tv > 24) {
              errors.push({
                code: 'INVALID_TYPOGRAPHY_TOKEN_VALUE',
                path: `config.tokens.typography.${tk}`,
                message: 'base_size_px must be a number between 12 and 24',
                severity: 'error',
              });
            }
          } else if (typeof tv !== 'string' || !SAFE_FONT_RE.test(tv.trim())) {
            errors.push({
              code: 'INVALID_TYPOGRAPHY_TOKEN_VALUE',
              path: `config.tokens.typography.${tk}`,
              message: `Typography token '${tk}' must be a safe font stack string (<= 120 chars)`,
              severity: 'error',
            });
          }
        }
      } else if (groupKey === 'radii') {
        for (const [rk, rv] of Object.entries(groupVal)) {
          if (!ALLOWED_RADII_TOKEN_KEYS.has(rk)) {
            warnings.push({
              code: 'UNRECOGNIZED_RADII_TOKEN',
              path: `config.tokens.radii.${rk}`,
              message: `Radius token '${rk}' is not mapped by Storefront v1 themeTokens.ts`,
              severity: 'warning',
            });
          }
          if (typeof rv === 'string') {
            if (!SAFE_RADIUS_RE.test(rv.trim())) {
              errors.push({
                code: 'INVALID_RADIUS_TOKEN_VALUE',
                path: `config.tokens.radii.${rk}`,
                message: `Radius token '${rk}' must match ^(\\d{1,3}(px|rem)|9999px|0)$`,
                severity: 'error',
              });
            }
          } else if (typeof rv !== 'number' || rv < 0 || rv > 9999) {
            errors.push({
              code: 'INVALID_RADIUS_TOKEN_VALUE',
              path: `config.tokens.radii.${rk}`,
              message: `Radius token '${rk}' must be a valid CSS length string or non-negative pixel integer`,
              severity: 'error',
            });
          }
        }
      }
    }
  }

  // Sections validation
  const sectionsVal = config['sections'];
  const declaredSections =
    isPlainObject(manifest) && Array.isArray(manifest['allowed_sections'])
      ? new Set(manifest['allowed_sections'].filter((s): s is string => typeof s === 'string'))
      : null;

  if (!isPlainObject(sectionsVal)) {
    errors.push({
      code: 'INVALID_THEME_SECTIONS',
      path: 'config.sections',
      message: 'config.sections must be a JSON object',
      severity: 'error',
    });
  } else {
    for (const [secKey, secVal] of Object.entries(sectionsVal)) {
      if (!isPlainObject(secVal)) {
        errors.push({
          code: 'INVALID_THEME_SECTION',
          path: `config.sections.${secKey}`,
          message: `Section '${secKey}' must be a JSON object`,
          severity: 'error',
        });
        continue;
      }
      const secType = secVal['type'];
      if (typeof secType !== 'string' || !ALLOWED_SECTION_TYPES.has(secType)) {
        errors.push({
          code: 'DISALLOWED_THEME_SECTION_TYPE',
          path: `config.sections.${secKey}.type`,
          message: `Section '${secKey}' uses disallowed or missing component type '${String(secType)}'`,
          severity: 'error',
        });
        continue;
      }
      if (declaredSections && declaredSections.size > 0 && !declaredSections.has(secType)) {
        errors.push({
          code: 'UNDECLARED_THEME_SECTION_TYPE',
          path: `config.sections.${secKey}.type`,
          message: `Section type '${secType}' is not listed in manifest.allowed_sections`,
          severity: 'error',
        });
      }
      if (!STOREFRONT_RENDERED_SECTION_TYPES.has(secType)) {
        warnings.push({
          code: 'SECTION_TYPE_NOT_RENDERED_V1',
          path: `config.sections.${secKey}.type`,
          message: `Section type '${secType}' is server-allowed but not actively rendered by Storefront v1`,
          severity: 'warning',
        });
      }
    }
  }

  // Assets validation (config.assets)
  if (config['assets'] !== undefined) {
    if (!Array.isArray(config['assets'])) {
      errors.push({
        code: 'INVALID_THEME_ASSETS',
        path: 'config.assets',
        message: 'config.assets must be an array',
        severity: 'error',
      });
    } else {
      const assetRes = validateThemeAssets(config['assets'], 'config.assets');
      errors.push(...assetRes.errors);
      warnings.push(...assetRes.warnings);
    }
  }

  scanJsonTree(config, 0, 'config', errors);

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

/**
 * Prepares a ready-to-submit `PUT /api/v1/admin/themes` payload after strict validation.
 * Throws `ThemeValidationError` if validation fails.
 */
export function prepareThemePublishPayload(
  manifest: ThemeManifest,
  config: ThemeConfigPayload
): ThemePublishPayload {
  const outcome = validateThemePackage(manifest, config);
  if (!outcome.valid) {
    throw new ThemeValidationError(
      `Invalid theme package: ${outcome.errors.map((e) => `${e.path}: ${e.message}`).join('; ')}`,
      outcome.errors
    );
  }
  return {
    theme_id: manifest.theme_id.trim(),
    name: manifest.name.trim(),
    theme_version: manifest.theme_version.trim(),
    compatibility_version: manifest.compatibility_version.trim(),
    locale: (manifest.locale ?? 'en-US').trim(),
    config,
  };
}
