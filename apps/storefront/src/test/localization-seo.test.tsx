import React from 'react';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import type { Product } from '@ferqora/sdk';
import {
  I18nProvider,
  LOCALE_STORAGE_KEY,
  detectTextDirection,
  extractLocalePrefixFromPath,
  formatLocalizedDateTime,
  normalizeLocaleTag,
  useI18n,
} from '../features/i18n/I18nContext';
import { StorefrontRoutes } from '../App';
import {
  applySeoMetadata,
  buildBreadcrumbJsonLd,
  buildCollectionPageJsonLd,
  buildJsonLdGraph,
  buildProductJsonLd,
  buildWebSiteJsonLd,
} from '../lib/seo';
import { CartProvider } from '../features/cart/CartContext';

const mockGetLocalization = vi.fn();
const mockListProducts = vi.fn();
const mockGetProductByHandle = vi.fn();

vi.mock('../features/theme/ThemeContext', () => ({
  useStorefront: () => ({
    client: {
      storefrontGetLocalization: mockGetLocalization,
      listProducts: mockListProducts,
      getProductByHandle: mockGetProductByHandle,
      getCart: vi.fn(),
      createCart: vi.fn(),
      storefrontCreatePrivacyDsar: vi.fn(),
      storefrontGetPrivacyDsar: vi.fn(),
      storefrontUpdatePrivacyPreferences: vi.fn(),
    },
    config: { apiBaseUrl: 'http://localhost:8080/api/v1', publishableKey: 'pk_test', defaultCurrency: 'USD', defaultLocale: 'en-US' },
    configReady: true,
    theme: {
      themeId: 'ferqora-default',
      themeVersion: '1.0.0',
      revision: 1,
      isSystemDefault: true,
      brandName: 'Ferqora Global',
      announcement: { enabled: false, text: '' },
      footer: { tagline: 'Global Open Commerce', copyright: 'Ferqora' },
    },
    categories: [],
  }),
  StorefrontProvider: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));

const SAMPLE_PRODUCT: Product = {
  id: '11111111-1111-4111-8111-111111111111',
  store_id: '33333333-3333-4333-8333-333333333333',
  handle: 'classic-tee',
  title: 'Classic Tee',
  subtitle: 'Heavyweight cotton',
  description_html: '<p>Soft organic cotton tee.</p>',
  seo_title: 'Classic Tee',
  seo_description: 'Heavyweight cotton tee',
  tax_class: 'standard',
  version: 1,
  status: 'active',
  variants: [
    {
      id: '22222222-2222-4222-8222-222222222222',
      product_id: '11111111-1111-4111-8111-111111111111',
      sku: 'TEE-01',
      title: 'Medium',
      price: { amount_minor: 2500, currency: 'USD' },
      compare_at_price: null,
      available_for_sale: true,
      available_quantity: 12,
      track_inventory: true,
      allow_backorder: false,
      requires_shipping: true,
    },
  ],
  media: [],
  categories: [],
  attributes: [],
};

function I18nProbe(): React.JSX.Element {
  const { locale, direction, setLocale, t, tPlural, formatCurrency, formatDateTime } = useI18n();
  return (
    <div>
      <span data-testid="probe-locale">{locale}</span>
      <span data-testid="probe-dir">{direction}</span>
      <span data-testid="probe-nav">{t('nav.shopAll')}</span>
      <span data-testid="probe-fallback">{t('nonexistent.translation.key')}</span>
      <span data-testid="probe-plural">{tPlural('catalog.itemCount', 3)}</span>
      <span data-testid="probe-money">{formatCurrency({ amount_minor: 2500, currency: 'USD' })}</span>
      <span data-testid="probe-dt-ny">{formatDateTime('2026-07-15T12:00:00Z', 'America/New_York')}</span>
      <span data-testid="probe-dt-la">{formatDateTime('2026-07-15T12:00:00Z', 'America/Los_Angeles')}</span>
      <button type="button" onClick={() => setLocale('vi-VN')}>
        to-vi
      </button>
      <button type="button" onClick={() => setLocale('ja-JP')}>
        to-ja
      </button>
      <button type="button" onClick={() => setLocale('ar-SA')}>
        to-ar
      </button>
    </div>
  );
}

describe('P5-12E Storefront Localization, RTL, Currency Independence & International SEO', () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.documentElement.lang = 'en-US';
    document.documentElement.dir = 'ltr';
    document.head.innerHTML = '';
    mockGetLocalization.mockResolvedValue({
      resolved_locale: 'en-US',
      direction: 'ltr',
      resolution_source: 'merchant_default',
      fallback_chain: ['en-US'],
      default_locale: 'en-US',
      fallback_locale: 'en-US',
      enabled_locales: ['en-US', 'vi-VN', 'ja-JP', 'ar-SA'],
      show_language_switcher: true,
      default_timezone: 'Asia/Ho_Chi_Minh',
      currency_display_mode: 'transaction_locked',
      locale_independence_note: 'Display locale does not imply country activation.',
    });
    mockListProducts.mockResolvedValue({ items: [SAMPLE_PRODUCT], next_cursor: null });
    mockGetProductByHandle.mockResolvedValue(SAMPLE_PRODUCT);
  });

  it('normalizes BCP 47 tags, detects RTL languages, and parses locale URL prefixes', () => {
    expect(normalizeLocaleTag('vi_vn')).toBe('vi-VN');
    expect(normalizeLocaleTag('zh_hant_tw')).toBe('zh-Hant-TW');
    expect(normalizeLocaleTag('../etc/passwd')).toBe('en-US');
    expect(detectTextDirection('ar-SA')).toBe('rtl');
    expect(detectTextDirection('he-IL')).toBe('rtl');
    expect(detectTextDirection('ja-JP')).toBe('ltr');
    expect(extractLocalePrefixFromPath('/ar-SA/products/classic-tee', ['en-US', 'ar-SA'])).toEqual({
      localePrefix: 'ar-SA',
      strippedPath: '/products/classic-tee',
    });
    expect(extractLocalePrefixFromPath('/products/classic-tee', ['en-US', 'ar-SA'])).toEqual({
      localePrefix: null,
      strippedPath: '/products/classic-tee',
    });
  });

  it('switches across en-US, vi-VN, ja-JP, and ar-SA (RTL) while keeping transaction currency locked', async () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <I18nProvider>
          <I18nProbe />
        </I18nProvider>
      </MemoryRouter>
    );

    expect(screen.getByTestId('probe-locale').textContent).toBe('en-US');
    expect(screen.getByTestId('probe-dir').textContent).toBe('ltr');
    expect(screen.getByTestId('probe-nav').textContent).toBe('Shop All');
    expect(screen.getByTestId('probe-fallback').textContent).toBe('nonexistent.translation.key');
    expect(screen.getByTestId('probe-plural').textContent).toBe('3 items');
    // Distinct IANA timezones in the same country (US) format differently for the same UTC instant
    expect(screen.getByTestId('probe-dt-ny').textContent).not.toBe(
      screen.getByTestId('probe-dt-la').textContent
    );

    fireEvent.click(screen.getByText('to-vi'));
    await waitFor(() => expect(screen.getByTestId('probe-locale').textContent).toBe('vi-VN'));
    expect(screen.getByTestId('probe-nav').textContent).toBe('Tất cả sản phẩm');
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('vi-VN');
    // Currency MUST remain USD (never auto-converted to VND!)
    expect(screen.getByTestId('probe-money').textContent).toMatch(/US\$|USD|\$/);
    expect(screen.getByTestId('probe-money').textContent).not.toContain('₫');

    fireEvent.click(screen.getByText('to-ja'));
    await waitFor(() => expect(screen.getByTestId('probe-locale').textContent).toBe('ja-JP'));
    expect(screen.getByTestId('probe-nav').textContent).toBe('すべての商品');
    expect(screen.getByTestId('probe-money').textContent).not.toContain('¥');

    fireEvent.click(screen.getByText('to-ar'));
    await waitFor(() => expect(screen.getByTestId('probe-locale').textContent).toBe('ar-SA'));
    expect(screen.getByTestId('probe-dir').textContent).toBe('rtl');
    expect(document.documentElement.dir).toBe('rtl');
    expect(document.documentElement.lang).toBe('ar-SA');
    expect(screen.getByTestId('probe-nav').textContent).toBe('تسوق الكل');
  });

  it('emits canonical, hreflang alternates, x-default, and canonical Product JSON-LD', () => {
    applySeoMetadata({
      title: 'Áo thun — Ferqora Global',
      description: 'Mô tả sản phẩm',
      canonicalPath: '/products/classic-tee',
      locale: 'vi-VN',
      defaultLocale: 'en-US',
      enabledLocales: ['en-US', 'vi-VN', 'ja-JP', 'ar-SA'],
      jsonLd: buildProductJsonLd(SAMPLE_PRODUCT, 'Ferqora Global', 'https://shop.ferqora.test', 'vi-VN'),
    });

    const canonical = document.head.querySelector<HTMLLinkElement>('link[rel="canonical"]');
    expect(canonical?.getAttribute('href')).toContain('/vi-VN/products/classic-tee');

    const alternates = Array.from(
      document.head.querySelectorAll<HTMLLinkElement>('link[rel="alternate"]')
    ).map((el) => [el.getAttribute('hreflang'), el.getAttribute('href')]);

    expect(alternates.map(([h]) => h)).toEqual(['en-US', 'vi-VN', 'ja-JP', 'ar-SA', 'x-default']);
    expect(alternates.find(([h]) => h === 'x-default')?.[1]).toContain('/products/classic-tee');

    const jsonLd = document.head.querySelector<HTMLScriptElement>('script[type="application/ld+json"]');
    const parsed = JSON.parse(jsonLd?.textContent ?? '{}');
    expect(parsed['@type']).toBe('Product');
    expect(parsed.inLanguage).toBe('vi-VN');
    expect(parsed.offers.priceCurrency).toBe('USD');
  });

  it('emits Twitter card meta tags, WebSite SearchAction, CollectionPage + BreadcrumbList JSON-LD @graph, and escapes script injection', () => {
    const graph = buildJsonLdGraph([
      buildWebSiteJsonLd('Ferqora </script><script>evil()', 'https://shop.ferqora.test', 'en-US'),
      buildCollectionPageJsonLd('All Products', 'Catalog items', [SAMPLE_PRODUCT], 'https://shop.ferqora.test', 'en-US'),
      buildBreadcrumbJsonLd(
        [
          { name: 'Home', path: '/' },
          { name: 'Products', path: '/products' },
        ],
        'https://shop.ferqora.test'
      ),
    ]);

    applySeoMetadata({
      title: 'All Products — Ferqora Global',
      description: 'Browse catalog',
      canonicalPath: '/products',
      ogImage: 'https://cdn.ferqora.test/hero.png',
      jsonLd: graph,
    });

    expect(document.head.querySelector('meta[name="twitter:card"]')?.getAttribute('content')).toBe(
      'summary_large_image'
    );
    expect(document.head.querySelector('meta[name="twitter:image"]')?.getAttribute('content')).toBe(
      'https://cdn.ferqora.test/hero.png'
    );

    const script = document.head.querySelector<HTMLScriptElement>('script[data-ferqora-jsonld="true"]');
    expect(script?.textContent).not.toContain('</script>');
    const parsed = JSON.parse(script?.textContent ?? '{}');
    expect(Array.isArray(parsed['@graph'])).toBe(true);
    expect(parsed['@graph'].map((n: Record<string, unknown>) => n['@type'])).toEqual([
      'WebSite',
      'CollectionPage',
      'BreadcrumbList',
    ]);
    expect(parsed['@graph'][0].potentialAction['@type']).toBe('SearchAction');
  });

  it('handles DST-aware timezone formatting cleanly for winter vs summer UTC instants', () => {
    const winter = formatLocalizedDateTime('2026-01-15T17:00:00Z', 'en-US', 'America/New_York');
    const summer = formatLocalizedDateTime('2026-07-15T17:00:00Z', 'en-US', 'America/New_York');
    // 17:00Z is 12:00 PM EST in January vs 1:00 PM EDT in July
    expect(winter).toContain('12:00');
    expect(summer).toContain('1:00');
  });

  it('renders locale-prefixed RTL privacy route with unchecked optional consent boxes', async () => {
    render(
      <MemoryRouter initialEntries={['/ar-SA/privacy']}>
        <I18nProvider>
          <CartProvider>
            <StorefrontRoutes />
          </CartProvider>
        </I18nProvider>
      </MemoryRouter>
    );

    await waitFor(() => expect(screen.getByTestId('storefront-privacy-page')).toBeTruthy());
    expect(document.documentElement.dir).toBe('rtl');
    expect(screen.getByText('بوابة الخصوصية وحقوق البيانات')).toBeTruthy();
    const marketing = screen.getByTestId('marketing-opt-in-checkbox') as HTMLInputElement;
    const analytics = screen.getByTestId('analytics-opt-in-checkbox') as HTMLInputElement;
    expect(marketing.checked).toBe(false);
    expect(analytics.checked).toBe(false);
  });
});
