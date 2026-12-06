import type { ThemeConfiguration } from '@ferqora/sdk';
import { safeImageUrl, safeInternalPath } from '../../lib/safeText';

export interface ResolvedThemeTokens {
  readonly colors: {
    readonly bgCanvas: string;
    readonly bgSurface: string;
    readonly bgSurfaceMuted: string;
    readonly borderSubtle: string;
    readonly textPrimary: string;
    readonly textSecondary: string;
    readonly brandPrimary: string;
    readonly brandPrimaryHover: string;
    readonly textOnBrand: string;
    readonly accentWarm: string;
  };
  readonly typography: {
    readonly headingFont: string;
    readonly bodyFont: string;
    readonly monoFont: string;
  };
  readonly radii: {
    readonly card: string;
    readonly button: string;
    readonly input: string;
  };
  readonly announcement: {
    readonly enabled: boolean;
    readonly text: string;
  };
  readonly hero: {
    readonly eyebrow: string;
    readonly heading: string;
    readonly subheading: string;
    readonly ctaLabel: string;
    readonly ctaHref: string;
    readonly secondaryCtaLabel: string;
    readonly secondaryCtaHref: string;
    readonly imageUrl: string | null;
  };
  readonly footer: {
    readonly tagline: string;
    readonly copyright: string;
  };
  readonly brandName: string;
  readonly isSystemDefault: boolean;
  readonly themeId: string;
  readonly themeVersion: string;
  readonly revision: number;
}

export const SYSTEM_DEFAULT_THEME: ResolvedThemeTokens = {
  colors: {
    bgCanvas: '#F8F7F4',
    bgSurface: '#FFFFFF',
    bgSurfaceMuted: '#F1EFEA',
    borderSubtle: '#E5E2DA',
    textPrimary: '#14171A',
    textSecondary: '#4B5563',
    brandPrimary: '#0F766E',
    brandPrimaryHover: '#115E59',
    textOnBrand: '#FFFFFF',
    accentWarm: '#B45309',
  },
  typography: {
    headingFont: "'Plus Jakarta Sans', 'Inter', -apple-system, BlinkMacSystemFont, sans-serif",
    bodyFont: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
    monoFont: "'JetBrains Mono', ui-monospace, SFMono-Regular, monospace",
  },
  radii: {
    card: '14px',
    button: '10px',
    input: '10px',
  },
  announcement: {
    enabled: true,
    text: 'Complimentary standard shipping on qualifying orders · Secure guest checkout',
  },
  hero: {
    eyebrow: 'NEW SEASON COLLECTION',
    heading: 'Thoughtfully engineered essentials for everyday craft.',
    subheading:
      'Explore small-batch physical goods and instant digital editions with transparent, server-authoritative pricing.',
    ctaLabel: 'Shop all products',
    ctaHref: '/products',
    secondaryCtaLabel: 'Track an order',
    secondaryCtaHref: '/orders/lookup',
    imageUrl: null,
  },
  footer: {
    tagline: 'Built on FERQORA Open Commerce — honest pricing, real inventory, privacy-first guest checkout.',
    copyright: 'FERQORA Storefront',
  },
  brandName: 'FERQORA',
  isSystemDefault: true,
  themeId: 'ferqora-default',
  themeVersion: '1.0.0',
  revision: 0,
};

const HEX_COLOR_RE = /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/;
const SAFE_FONT_RE = /^[a-zA-Z0-9 ,'"_-]{1,120}$/;
const SAFE_RADIUS_RE = /^(\d{1,3}(px|rem)|9999px|0)$/;
const FORBIDDEN_SUBSTRINGS = ['<', '>', 'javascript:', 'expression(', 'url(', 'var(', ';', '{', '}'];

function asRecord(val: unknown): Record<string, unknown> {
  if (val && typeof val === 'object' && !Array.isArray(val)) {
    return val as Record<string, unknown>;
  }
  return {};
}

export function sanitizeHexColor(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  return HEX_COLOR_RE.test(trimmed) ? trimmed : fallback;
}

export function sanitizeFontStack(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (!trimmed || !SAFE_FONT_RE.test(trimmed)) return fallback;
  if (FORBIDDEN_SUBSTRINGS.some((bad) => lower.includes(bad))) return fallback;
  return trimmed;
}

export function sanitizeRadius(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  return SAFE_RADIUS_RE.test(trimmed) ? trimmed : fallback;
}

export function sanitizeThemeText(raw: unknown, fallback: string, maxLen = 220): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (!trimmed || trimmed.length > maxLen) return fallback;
  if (FORBIDDEN_SUBSTRINGS.some((bad) => lower.includes(bad))) return fallback;
  return trimmed;
}

/**
 * Strictly validates and maps a live `ThemeConfiguration` payload from `GET /api/v1/storefront/theme`
 * into allowlisted design tokens and declarative section content. Never evaluates scripts or raw CSS.
 */
export function resolveSafeTheme(
  theme: ThemeConfiguration | null | undefined,
  fallbackBrandName = SYSTEM_DEFAULT_THEME.brandName
): ResolvedThemeTokens {
  if (!theme) {
    return { ...SYSTEM_DEFAULT_THEME, brandName: fallbackBrandName };
  }

  const tokens = asRecord(theme.tokens);
  const colors = asRecord(tokens['colors']);
  const typography = asRecord(tokens['typography']);
  const radii = asRecord(tokens['radii']);
  const sections = asRecord(theme.sections);
  const heroSec = asRecord(sections['hero']);
  const announceSec = asRecord(sections['announcement_bar']);
  const footerSec = asRecord(sections['footer_links'] ?? sections['footer']);

  const brandPrimary = sanitizeHexColor(
    colors['brand_primary'] ?? colors['primary'] ?? colors['accent'],
    SYSTEM_DEFAULT_THEME.colors.brandPrimary
  );

  const heroAsset = (theme.assets ?? []).find((a) => a.asset_key === 'hero' || a.asset_key === 'hero_banner');

  const announceEnabled =
    typeof announceSec['enabled'] === 'boolean'
      ? announceSec['enabled']
      : SYSTEM_DEFAULT_THEME.announcement.enabled;

  return {
    colors: {
      bgCanvas: sanitizeHexColor(
        colors['bg_canvas'] ?? colors['background'],
        SYSTEM_DEFAULT_THEME.colors.bgCanvas
      ),
      bgSurface: sanitizeHexColor(
        colors['bg_surface'] ?? colors['surface'],
        SYSTEM_DEFAULT_THEME.colors.bgSurface
      ),
      bgSurfaceMuted: sanitizeHexColor(
        colors['bg_surface_muted'] ?? colors['surface_muted'],
        SYSTEM_DEFAULT_THEME.colors.bgSurfaceMuted
      ),
      borderSubtle: sanitizeHexColor(
        colors['border_subtle'] ?? colors['border'],
        SYSTEM_DEFAULT_THEME.colors.borderSubtle
      ),
      textPrimary: sanitizeHexColor(
        colors['text_primary'] ?? colors['foreground'],
        SYSTEM_DEFAULT_THEME.colors.textPrimary
      ),
      textSecondary: sanitizeHexColor(
        colors['text_secondary'] ?? colors['muted_foreground'],
        SYSTEM_DEFAULT_THEME.colors.textSecondary
      ),
      brandPrimary,
      brandPrimaryHover: sanitizeHexColor(
        colors['brand_primary_hover'] ?? colors['primary_hover'],
        brandPrimary === SYSTEM_DEFAULT_THEME.colors.brandPrimary
          ? SYSTEM_DEFAULT_THEME.colors.brandPrimaryHover
          : brandPrimary
      ),
      textOnBrand: sanitizeHexColor(
        colors['text_on_brand'] ?? colors['on_primary'],
        SYSTEM_DEFAULT_THEME.colors.textOnBrand
      ),
      accentWarm: sanitizeHexColor(
        colors['accent_warm'],
        SYSTEM_DEFAULT_THEME.colors.accentWarm
      ),
    },
    typography: {
      headingFont: sanitizeFontStack(
        typography['heading_font'] ?? typography['font_display'],
        SYSTEM_DEFAULT_THEME.typography.headingFont
      ),
      bodyFont: sanitizeFontStack(
        typography['body_font'] ?? typography['font_sans'],
        SYSTEM_DEFAULT_THEME.typography.bodyFont
      ),
      monoFont: sanitizeFontStack(
        typography['mono_font'] ?? typography['font_mono'],
        SYSTEM_DEFAULT_THEME.typography.monoFont
      ),
    },
    radii: {
      card: sanitizeRadius(radii['card'] ?? radii['lg'], SYSTEM_DEFAULT_THEME.radii.card),
      button: sanitizeRadius(radii['button'] ?? radii['md'], SYSTEM_DEFAULT_THEME.radii.button),
      input: sanitizeRadius(radii['input'] ?? radii['md'], SYSTEM_DEFAULT_THEME.radii.input),
    },
    announcement: {
      enabled: announceEnabled,
      text: sanitizeThemeText(
        announceSec['text'] ?? announceSec['message'],
        SYSTEM_DEFAULT_THEME.announcement.text,
        180
      ),
    },
    hero: {
      eyebrow: sanitizeThemeText(heroSec['eyebrow'], SYSTEM_DEFAULT_THEME.hero.eyebrow, 80),
      heading: sanitizeThemeText(
        heroSec['heading'] ?? heroSec['title'],
        SYSTEM_DEFAULT_THEME.hero.heading,
        160
      ),
      subheading: sanitizeThemeText(
        heroSec['subheading'] ?? heroSec['subtitle'] ?? heroSec['description'],
        SYSTEM_DEFAULT_THEME.hero.subheading,
        260
      ),
      ctaLabel: sanitizeThemeText(
        heroSec['cta_label'],
        SYSTEM_DEFAULT_THEME.hero.ctaLabel,
        48
      ),
      ctaHref: safeInternalPath(
        typeof heroSec['cta_href'] === 'string' ? heroSec['cta_href'] : null,
        SYSTEM_DEFAULT_THEME.hero.ctaHref
      ),
      secondaryCtaLabel: sanitizeThemeText(
        heroSec['secondary_cta_label'],
        SYSTEM_DEFAULT_THEME.hero.secondaryCtaLabel,
        48
      ),
      secondaryCtaHref: safeInternalPath(
        typeof heroSec['secondary_cta_href'] === 'string' ? heroSec['secondary_cta_href'] : null,
        SYSTEM_DEFAULT_THEME.hero.secondaryCtaHref
      ),
      imageUrl: safeImageUrl(
        (typeof heroSec['image_url'] === 'string' ? heroSec['image_url'] : null) ?? heroAsset?.url
      ),
    },
    footer: {
      tagline: sanitizeThemeText(
        footerSec['tagline'],
        SYSTEM_DEFAULT_THEME.footer.tagline,
        200
      ),
      copyright: sanitizeThemeText(
        footerSec['copyright'],
        fallbackBrandName,
        100
      ),
    },
    brandName: sanitizeThemeText(theme.name, fallbackBrandName, 80),
    isSystemDefault: Boolean(theme.is_system_default),
    themeId: theme.theme_id || SYSTEM_DEFAULT_THEME.themeId,
    themeVersion: theme.theme_version || SYSTEM_DEFAULT_THEME.themeVersion,
    revision: theme.revision ?? 0,
  };
}

export function applyThemeCssVariables(tokens: ResolvedThemeTokens, target?: HTMLElement): void {
  const root = target ?? (typeof document !== 'undefined' ? document.documentElement : null);
  if (!root) return;
  root.style.setProperty('--sf-bg-canvas', tokens.colors.bgCanvas);
  root.style.setProperty('--sf-bg-surface', tokens.colors.bgSurface);
  root.style.setProperty('--sf-bg-surface-muted', tokens.colors.bgSurfaceMuted);
  root.style.setProperty('--sf-border-subtle', tokens.colors.borderSubtle);
  root.style.setProperty('--sf-text-primary', tokens.colors.textPrimary);
  root.style.setProperty('--sf-text-secondary', tokens.colors.textSecondary);
  root.style.setProperty('--sf-brand-primary', tokens.colors.brandPrimary);
  root.style.setProperty('--sf-brand-primary-hover', tokens.colors.brandPrimaryHover);
  root.style.setProperty('--sf-text-on-brand', tokens.colors.textOnBrand);
  root.style.setProperty('--sf-accent-warm', tokens.colors.accentWarm);
  root.style.setProperty('--sf-font-heading', tokens.typography.headingFont);
  root.style.setProperty('--sf-font-body', tokens.typography.bodyFont);
  root.style.setProperty('--sf-font-mono', tokens.typography.monoFont);
  root.style.setProperty('--sf-radius-card', tokens.radii.card);
  root.style.setProperty('--sf-radius-button', tokens.radii.button);
  root.style.setProperty('--sf-radius-input', tokens.radii.input);
}
