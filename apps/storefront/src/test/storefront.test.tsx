import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { FerqoraApiError, FerqoraClient, type Cart, type Product, type ThemeConfiguration } from '@ferqora/sdk';
import {
  computeDiscountPercent,
  currencyMinorDigits,
  formatMoney,
  formatTransactionMoney,
} from '../lib/money';
import { htmlToPlainParagraphs, safeImageUrl, safeInternalPath } from '../lib/safeText';
import { formatStorefrontError } from '../lib/sdk';
import { resolveSafeTheme, SYSTEM_DEFAULT_THEME } from '../features/theme/themeTokens';
import { StorefrontProvider } from '../features/theme/ThemeContext';
import { CartProvider } from '../features/cart/CartContext';
import { StorefrontRoutes } from '../App';

const TEST_CONFIG = {
  apiBaseUrl: 'https://api.test.local/api/v1',
  publishableKey: 'pk_test_unit_storefront',
  defaultCurrency: 'USD' as const,
  defaultLocale: 'en-US',
  storeName: 'Atelier Test',
};

const SAMPLE_THEME: ThemeConfiguration = {
  theme_id: 'atelier-editorial',
  name: 'Atelier Editorial',
  theme_version: '1.2.0',
  compatibility_version: '^1.0.0',
  locale: 'en-US',
  revision: 4,
  etag: 'etag-r4',
  is_system_default: false,
  tokens: {
    colors: { brand_primary: '#1D4ED8', bg_canvas: '#FAF9F6' },
    typography: { heading_font: 'Plus Jakarta Sans' },
    radii: { card: '16px' },
  },
  sections: {
    hero: {
      heading: 'Precision Ceramic & Digital Editions',
      cta_label: 'Browse Collection',
      cta_href: '/products',
    },
  },
  layout: {},
  navigation: {},
  components: {},
  assets: [],
  responsive: {},
};

const DIGITAL_PRODUCT: Product = {
  id: 'prod-dig-1',
  store_id: 'store-1',
  title: 'Roaster Brewing Field Guide',
  subtitle: 'Instant PDF edition',
  handle: 'roaster-field-guide',
  description_html: '<p>Master extraction ratios.</p><p>Instant download after confirmation.</p>',
  status: 'active',
  tax_class: 'zero',
  version: 1,
  variants: [
    {
      id: 'var-dig-1',
      product_id: 'prod-dig-1',
      sku: 'DIG-GUIDE-01',
      title: 'PDF Edition',
      price: { amount_minor: 1900, currency: 'USD' },
      compare_at_price: { amount_minor: 2500, currency: 'USD' },
      available_for_sale: true,
      available_quantity: 0,
      requires_shipping: false,
      track_inventory: false,
      allow_backorder: false,
    },
  ],
};

const OUT_OF_STOCK_PHYSICAL: Product = {
  id: 'prod-oos-1',
  store_id: 'store-1',
  title: 'Limited Espresso Tamper',
  handle: 'limited-tamper',
  status: 'active',
  tax_class: 'standard',
  version: 1,
  variants: [
    {
      id: 'var-oos-1',
      product_id: 'prod-oos-1',
      sku: 'PHY-OOS-01',
      title: 'Walnut 58mm',
      price: { amount_minor: 8500, currency: 'USD' },
      available_for_sale: false,
      available_quantity: 0,
      requires_shipping: true,
      track_inventory: true,
      allow_backorder: false,
    },
  ],
};

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});

describe('Integer Money Formatting (Zero Float)', () => {
  it('formats USD, VND, JPY, KWD and negative values accurately', () => {
    expect(formatMoney({ amount_minor: 4899, currency: 'USD' })).toBe('$48.99');
    expect(formatMoney({ amount_minor: 0, currency: 'USD' })).toBe('$0.00');
    expect(formatMoney({ amount_minor: -1500, currency: 'USD' })).toBe('-$15.00');
    expect(formatMoney({ amount_minor: 250000, currency: 'VND' }, 'vi-VN')).toBe('250.000 ₫');
    expect(formatMoney({ amount_minor: 3200, currency: 'JPY' })).toBe('¥3,200');
    expect(formatMoney({ amount_minor: 1250, currency: 'KWD' })).toBe('KD 1.250');
  });

  it('formats global 0/2/3-decimal currencies with locale separators without mutating currency', () => {
    expect(currencyMinorDigits('CLP')).toBe(0);
    expect(currencyMinorDigits('ISK')).toBe(0);
    expect(currencyMinorDigits('BHD')).toBe(3);
    expect(currencyMinorDigits('TND')).toBe(3);
    expect(currencyMinorDigits('XCG')).toBe(2);

    // Changing display locale updates separators ONLY — never alters transaction currency
    expect(formatMoney({ amount_minor: 123450, currency: 'USD' }, 'de-DE')).toBe('$1.234,50');
    expect(formatTransactionMoney({ amount_minor: 123450, currency: 'USD' }, 'de-DE')).toBe('$1.234,50 USD');
    expect(formatTransactionMoney({ amount_minor: 123450, currency: 'EUR' }, 'de-DE')).toBe('€1.234,50 EUR');
    expect(formatTransactionMoney({ amount_minor: 15000, currency: 'KRW' }, 'en-US')).toBe('₩15,000 KRW');
    expect(formatTransactionMoney({ amount_minor: 15000, currency: 'CLP' }, 'en-US')).toBe('CLP 15,000');
    expect(formatTransactionMoney({ amount_minor: 1250, currency: 'BHD' }, 'en-US')).toBe('BHD 1.250');
    expect(formatTransactionMoney({ amount_minor: 1250, currency: 'KWD' }, 'en-US')).toBe('KD 1.250 KWD');

    // Rejects non-canonical, non-commerce, and withdrawn currency codes
    expect(() => formatMoney({ amount_minor: 100, currency: 'usd' })).toThrow(/NON_CANONICAL_CURRENCY_CODE/);
    expect(() => formatMoney({ amount_minor: 100, currency: 'XTS' })).toThrow(/NON_COMMERCE_CURRENCY/);
    expect(() => formatMoney({ amount_minor: 100, currency: 'BGN' })).toThrow(/WITHDRAWN_CURRENCY/);
  });

  it('computes integer discount savings badge safely', () => {
    expect(
      computeDiscountPercent(
        { amount_minor: 4200, currency: 'USD' },
        { amount_minor: 4800, currency: 'USD' }
      )
    ).toBe(13);
    expect(
      computeDiscountPercent(
        { amount_minor: 4800, currency: 'USD' },
        { amount_minor: 4200, currency: 'USD' }
      )
    ).toBeNull();
  });
});

describe('Theme Token Sanitization & Safe Content Helpers', () => {
  it('applies valid theme overrides and rejects unsafe CSS/XSS payloads', () => {
    const safe = resolveSafeTheme(SAMPLE_THEME, 'Fallback');
    expect(safe.colors.brandPrimary).toBe('#1D4ED8');
    expect(safe.hero.heading).toBe('Precision Ceramic & Digital Editions');

    const malicious: ThemeConfiguration = {
      ...SAMPLE_THEME,
      tokens: {
        colors: { brand_primary: 'red; background: url(javascript:alert(1))' },
        typography: { heading_font: 'Inter; }</style><script>alert(1)</script>' },
        radii: { card: 'expression(alert(1))' },
      },
      sections: {
        hero: {
          heading: '<script>alert(1)</script>',
          cta_href: 'javascript:alert(1)',
          image_url: 'javascript:alert(1)',
        },
      },
    };
    const sanitized = resolveSafeTheme(malicious, 'Fallback');
    expect(sanitized.colors.brandPrimary).toBe(SYSTEM_DEFAULT_THEME.colors.brandPrimary);
    expect(sanitized.typography.headingFont).toBe(SYSTEM_DEFAULT_THEME.typography.headingFont);
    expect(sanitized.radii.card).toBe(SYSTEM_DEFAULT_THEME.radii.card);
    expect(sanitized.hero.heading).toBe(SYSTEM_DEFAULT_THEME.hero.heading);
    expect(sanitized.hero.ctaHref).toBe('/products');
    expect(sanitized.hero.imageUrl).toBeNull();
  });

  it('converts HTML descriptions to plain paragraphs and blocks unsafe URLs', () => {
    expect(htmlToPlainParagraphs('<p>First &amp; best</p><p>Second line</p>')).toEqual([
      'First & best',
      'Second line',
    ]);
    expect(safeImageUrl('https://cdn.ferqora.app/img.webp')).toBe('https://cdn.ferqora.app/img.webp');
    expect(safeImageUrl('javascript:alert(1)')).toBeNull();
    expect(safeImageUrl('data:text/html,<script>1</script>')).toBeNull();
    expect(safeInternalPath('//evil.com/phish')).toBe('/products');
  });
});

describe('Storefront UI Journeys (PDP, Digital Cart, Checkout, Guest Lookup)', () => {
  it('allows adding an untracked digital variant with 0 physical stock while blocking out-of-stock tracked physical variant', async () => {
    const cartState: Cart = {
      id: 'cart-u1',
      store_id: 'store-1',
      currency: 'USD',
      status: 'open',
      cart_access_token: 'ctok_secret_test_1',
      lines: [
        {
          id: 'line-1',
          variant_id: 'var-dig-1',
          sku: 'DIG-GUIDE-01',
          title: 'PDF Edition',
          quantity: 1,
          unit_price: { amount_minor: 1900, currency: 'USD' },
          line_subtotal: { amount_minor: 1900, currency: 'USD' },
          requires_shipping: false,
          product_handle: 'roaster-field-guide',
        },
      ],
      subtotal: { amount_minor: 1900, currency: 'USD' },
      discount_total: { amount_minor: 0, currency: 'USD' },
      version: 2,
    };

    const mockClient = new FerqoraClient({
      baseUrl: TEST_CONFIG.apiBaseUrl,
      publishableKey: TEST_CONFIG.publishableKey,
      fetchImpl: vi.fn(async (url, init) => {
        const u = String(url);
        if (u.includes('/storefront/theme')) {
          return new Response(JSON.stringify(SAMPLE_THEME), { status: 200, headers: { ETag: '"etag-r4"' } });
        }
        if (u.includes('/storefront/categories')) {
          return new Response(JSON.stringify({ items: [] }), { status: 200 });
        }
        if (u.includes('/storefront/products/roaster-field-guide')) {
          return new Response(JSON.stringify(DIGITAL_PRODUCT), { status: 200 });
        }
        if (u.includes('/storefront/products/limited-tamper')) {
          return new Response(JSON.stringify(OUT_OF_STOCK_PHYSICAL), { status: 200 });
        }
        if (u.endsWith('/storefront/carts') && init?.method === 'POST') {
          return new Response(JSON.stringify({ ...cartState, lines: [], version: 1 }), { status: 201 });
        }
        if (u.includes('/storefront/carts/cart-u1/lines') && init?.method === 'POST') {
          return new Response(JSON.stringify(cartState), { status: 200 });
        }
        return new Response(JSON.stringify({ items: [], next_cursor: null }), { status: 200 });
      }),
    });

    const user = userEvent.setup();
    const { unmount } = render(
      <MemoryRouter initialEntries={['/products/roaster-field-guide']}>
        <StorefrontProvider initialConfig={TEST_CONFIG} clientOverride={mockClient}>
          <CartProvider>
            <StorefrontRoutes />
          </CartProvider>
        </StorefrontProvider>
      </MemoryRouter>
    );

    const addBtn = await screen.findByTestId('add-to-cart-btn');
    expect(addBtn).toBeEnabled();
    expect(screen.getByText('Instant Digital Delivery')).toBeInTheDocument();
    await user.click(addBtn);

    await waitFor(() => {
      expect(screen.getByTestId('cart-drawer')).toBeInTheDocument();
    });
    expect(screen.getByTestId('cart-line-DIG-GUIDE-01')).toBeInTheDocument();
    unmount();

    // Now render out-of-stock tracked physical product
    render(
      <MemoryRouter initialEntries={['/products/limited-tamper']}>
        <StorefrontProvider initialConfig={TEST_CONFIG} clientOverride={mockClient}>
          <CartProvider>
            <StorefrontRoutes />
          </CartProvider>
        </StorefrontProvider>
      </MemoryRouter>
    );

    const oosBtn = await screen.findByTestId('add-to-cart-btn');
    expect(oosBtn).toBeDisabled();
    expect(oosBtn).toHaveTextContent('Out of Stock');
  });

  it('sends guest lookup token in header (never URL) and renders rate-limit error cleanly', async () => {
    const capturedRequests: { url: string; headers: Record<string, string> }[] = [];
    let attempt = 0;

    const mockClient = new FerqoraClient({
      baseUrl: TEST_CONFIG.apiBaseUrl,
      publishableKey: TEST_CONFIG.publishableKey,
      fetchImpl: vi.fn(async (url, init) => {
        const u = String(url);
        const headers = (init?.headers ?? {}) as Record<string, string>;
        capturedRequests.push({ url: u, headers });
        if (u.includes('/storefront/theme')) {
          return new Response(JSON.stringify(SAMPLE_THEME), { status: 200 });
        }
        if (u.includes('/storefront/categories')) {
          return new Response(JSON.stringify({ items: [] }), { status: 200 });
        }
        if (u.includes('/storefront/orders/lookup')) {
          attempt += 1;
          if (attempt === 1) {
            return new Response(
              JSON.stringify({
                id: 'ord-1',
                store_id: 'store-1',
                order_number: 'FQ-2026-01',
                customer_email: 'guest@example.com',
                order_status: 'confirmed',
                payment_status: 'paid',
                fulfillment_status: 'unfulfilled',
                return_status: 'none',
                subtotal: { amount_minor: 1900, currency: 'USD' },
                discount_total: { amount_minor: 0, currency: 'USD' },
                shipping_total: { amount_minor: 0, currency: 'USD' },
                tax_total: { amount_minor: 0, currency: 'USD' },
                total: { amount_minor: 1900, currency: 'USD' },
                lines: [
                  {
                    id: 'ol-1',
                    sku_snapshot: 'DIG-GUIDE-01',
                    name_snapshot: 'PDF Edition',
                    quantity: 1,
                    unit_amount: { amount_minor: 1900, currency: 'USD' },
                    subtotal_amount: { amount_minor: 1900, currency: 'USD' },
                    discount_amount: { amount_minor: 0, currency: 'USD' },
                    tax_amount: { amount_minor: 0, currency: 'USD' },
                    total_amount: { amount_minor: 1900, currency: 'USD' },
                  },
                ],
                placed_at: '2026-11-20T00:00:00Z',
              }),
              { status: 200 }
            );
          }
          return new Response(
            JSON.stringify({
              code: 'RATE_LIMIT_EXCEEDED',
              message: 'Too many attempts',
              request_id: 'req-429',
            }),
            { status: 429 }
          );
        }
        return new Response(JSON.stringify({ items: [], next_cursor: null }), { status: 200 });
      }),
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={['/orders/lookup']}>
        <StorefrontProvider initialConfig={TEST_CONFIG} clientOverride={mockClient}>
          <CartProvider>
            <StorefrontRoutes />
          </CartProvider>
        </StorefrontProvider>
      </MemoryRouter>
    );

    const orderInput = await screen.findByLabelText(/Order number/i);
    const tokenInput = screen.getByLabelText(/Guest lookup token/i);
    await user.type(orderInput, 'FQ-2026-01');
    await user.type(tokenInput, 'glt_super_secret_token_value_1234567890');
    await user.click(screen.getByTestId('lookup-submit-btn'));

    expect(await screen.findByTestId('lookup-order-result')).toBeInTheDocument();
    expect(screen.getByText('Payment: paid')).toBeInTheDocument();

    const lookupCall = capturedRequests.find((r) => r.url.includes('/storefront/orders/lookup'));
    expect(lookupCall).toBeDefined();
    expect(lookupCall?.url).not.toContain('glt_super_secret_token');
    expect(lookupCall?.headers['X-Ferqora-Guest-Order-Token']).toBe('glt_super_secret_token_value_1234567890');

    // Second attempt triggers 429 rate-limit feedback
    await user.click(screen.getByTestId('lookup-submit-btn'));
    expect(await screen.findByTestId('lookup-error')).toHaveTextContent(/Too many attempts/i);
  });

  it('handles stale quote 409 on checkout by automatically refreshing quote and showing warning', async () => {
    const digitalCart: Cart = {
      id: 'cart-dig-9',
      store_id: 'store-1',
      currency: 'USD',
      status: 'open',
      lines: [
        {
          id: 'l-1',
          variant_id: 'var-dig-1',
          sku: 'DIG-GUIDE-01',
          title: 'PDF Edition',
          quantity: 1,
          unit_price: { amount_minor: 1900, currency: 'USD' },
          line_subtotal: { amount_minor: 1900, currency: 'USD' },
          requires_shipping: false,
        },
      ],
      subtotal: { amount_minor: 1900, currency: 'USD' },
      discount_total: { amount_minor: 0, currency: 'USD' },
      version: 2,
    };

    localStorage.setItem(
      `ferqora:sf:guest_cart:${TEST_CONFIG.publishableKey.slice(0, 12)}`,
      JSON.stringify({ cartId: digitalCart.id, cartToken: 'ctok_digital_9' })
    );

    let quoteCallCount = 0;
    const mockClient = new FerqoraClient({
      baseUrl: TEST_CONFIG.apiBaseUrl,
      publishableKey: TEST_CONFIG.publishableKey,
      fetchImpl: vi.fn(async (url, init) => {
        const u = String(url);
        if (u.includes('/storefront/theme')) {
          return new Response(JSON.stringify(SAMPLE_THEME), { status: 200 });
        }
        if (u.includes('/storefront/categories')) {
          return new Response(JSON.stringify({ items: [] }), { status: 200 });
        }
        if (u.endsWith('/storefront/carts/cart-dig-9')) {
          return new Response(JSON.stringify(digitalCart), { status: 200 });
        }
        if (u.endsWith('/storefront/checkouts') && init?.method === 'POST') {
          quoteCallCount += 1;
          const amount = quoteCallCount === 1 ? 1900 : 2100;
          return new Response(
            JSON.stringify({
              id: 'chk-9',
              cart_id: digitalCart.id,
              status: 'quoted',
              currency: 'USD',
              subtotal: { amount_minor: amount, currency: 'USD' },
              discount_total: { amount_minor: 0, currency: 'USD' },
              shipping_total: { amount_minor: 0, currency: 'USD' },
              tax_total: { amount_minor: 0, currency: 'USD' },
              grand_total: { amount_minor: amount, currency: 'USD' },
              tax_inclusive: false,
              quote_fingerprint: quoteCallCount === 1 ? 'fp_old_11111111111111' : 'fp_new_22222222222222',
              expires_at: '2026-11-20T12:00:00Z',
              version: quoteCallCount,
            }),
            { status: 200 }
          );
        }
        if (u.includes('/checkouts/chk-9/confirm')) {
          const err = new FerqoraApiError(409, {
            code: 'STALE_QUOTE',
            message: 'Price changed',
            request_id: 'req-409',
          });
          return new Response(JSON.stringify(err.error), { status: 409 });
        }
        return new Response(JSON.stringify({ items: [], next_cursor: null }), { status: 200 });
      }),
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={['/checkout']}>
        <StorefrontProvider initialConfig={TEST_CONFIG} clientOverride={mockClient}>
          <CartProvider>
            <StorefrontRoutes />
          </CartProvider>
        </StorefrontProvider>
      </MemoryRouter>
    );

    expect(await screen.findByTestId('digital-shipping-skipped')).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Email address/i), 'buyer@example.com');
    await user.click(screen.getByTestId('calculate-quote-btn'));

    expect(await screen.findByTestId('quote-grand-total')).toHaveTextContent('$19.00');
    await user.click(screen.getByTestId('confirm-order-btn'));

    expect(await screen.findByTestId('stale-quote-banner')).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByTestId('quote-grand-total')).toHaveTextContent('$21.00');
    });
  });

  it('supports non-postal HK international checkout, distinguishes prohibited sales vs unavailable delivery, and preserves currency', async () => {
    const prohibitedErr = formatStorefrontError(
      new FerqoraApiError(403, {
        code: 'SALES_PROHIBITED_IN_REGION',
        message: 'This store does not offer sales to the selected country or territory.',
        request_id: 'req-mkt-403',
      })
    );
    const shippingErr = formatStorefrontError(
      new FerqoraApiError(422, {
        code: 'SHIPPING_NOT_CONFIGURED_FOR_DESTINATION',
        message: 'No shipping zone',
        request_id: 'req-ship-422',
      })
    );
    expect(prohibitedErr.code).toBe('SALES_PROHIBITED_IN_REGION');
    expect(prohibitedErr.message).toMatch(/does not offer sales/i);
    expect(shippingErr.code).toBe('SHIPPING_NOT_CONFIGURED_FOR_DESTINATION');
    expect(shippingErr.message).toMatch(/Delivery is currently unavailable/i);

    localStorage.setItem(
      `ferqora:sf:guest_cart:${TEST_CONFIG.publishableKey.slice(0, 12)}`,
      JSON.stringify({ cartId: 'cart-hk', cartToken: 'ctok-hk' })
    );

    let capturedQuotePayload: Record<string, unknown> | null = null;
    const mockClient = new FerqoraClient({
      baseUrl: TEST_CONFIG.apiBaseUrl,
      publishableKey: TEST_CONFIG.publishableKey,
      fetchImpl: vi.fn(async (url, init) => {
        const u = String(url);
        if (u.includes('/storefront/theme')) {
          return new Response(JSON.stringify(SAMPLE_THEME), { status: 200 });
        }
        if (u.includes('/geography/countries/HK/subdivisions')) {
          return new Response(
            JSON.stringify({ country_code: 'HK', dataset_version: '2026-11-24.cldr49.1', count: 0, items: [] }),
            { status: 200 }
          );
        }
        if (u.includes('/storefront/carts/cart-hk')) {
          return new Response(
            JSON.stringify({
              id: 'cart-hk',
              store_id: 'store-1',
              currency: 'USD',
              status: 'open',
              coupon_code: null,
              lines: [
                {
                  id: 'line-hk-1',
                  variant_id: 'var-hk-1',
                  sku: 'HK-TEE-1',
                  title: 'Global Shirt',
                  quantity: 1,
                  unit_price: { amount_minor: 3500, currency: 'USD' },
                  line_subtotal: { amount_minor: 3500, currency: 'USD' },
                  requires_shipping: true,
                },
              ],
              subtotal: { amount_minor: 3500, currency: 'USD' },
              discount_total: { amount_minor: 0, currency: 'USD' },
              version: 1,
            }),
            { status: 200 }
          );
        }
        if (u.includes('/storefront/shipping/quotes')) {
          return new Response(
            JSON.stringify({
              cart_id: 'cart-hk',
              currency: 'USD',
              requires_shipping: true,
              package: { total_weight_grams: 200, billable_weight_grams: 200, item_count: 1, requires_shipping: true },
              pre_discount_subtotal: { amount_minor: 3500, currency: 'USD' },
              post_discount_subtotal: { amount_minor: 3500, currency: 'USD' },
              eligible_quotes: [
                {
                  method_id: 'sm-hk-1',
                  method_code: 'intl_express',
                  method_name: 'International Express',
                  zone_name: 'Asia-Pacific',
                  carrier_code: 'DHL',
                  base_amount: { amount_minor: 1500, currency: 'USD' },
                  effective_amount: { amount_minor: 1500, currency: 'USD' },
                  free_threshold_applied: false,
                  config_version: 1,
                },
              ],
              selected_quote: {
                method_id: 'sm-hk-1',
                method_code: 'intl_express',
                method_name: 'International Express',
                zone_name: 'Asia-Pacific',
                carrier_code: 'DHL',
                base_amount: { amount_minor: 1500, currency: 'USD' },
                effective_amount: { amount_minor: 1500, currency: 'USD' },
                free_threshold_applied: false,
                config_version: 1,
              },
              shipping_discount: { amount_minor: 0, currency: 'USD' },
              net_shipping: { amount_minor: 1500, currency: 'USD' },
              config_fingerprint: 'fp-hk-1',
              expires_at: '2026-12-31T00:00:00Z',
            }),
            { status: 200 }
          );
        }
        if (u.endsWith('/storefront/checkouts')) {
          capturedQuotePayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return new Response(
            JSON.stringify({
              id: 'chk-hk',
              cart_id: 'cart-hk',
              status: 'quoted',
              currency: 'USD',
              subtotal: { amount_minor: 3500, currency: 'USD' },
              discount_total: { amount_minor: 0, currency: 'USD' },
              shipping_total: { amount_minor: 1500, currency: 'USD' },
              tax_total: { amount_minor: 0, currency: 'USD' },
              grand_total: { amount_minor: 5000, currency: 'USD' },
              tax_inclusive: false,
              quote_fingerprint: 'fp-hk-quote',
              expires_at: '2026-12-31T00:00:00Z',
              version: 1,
            }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({ items: [], next_cursor: null }), { status: 200 });
      }),
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={['/checkout']}>
        <StorefrontProvider initialConfig={TEST_CONFIG} clientOverride={mockClient}>
          <CartProvider>
            <StorefrontRoutes />
          </CartProvider>
        </StorefrontProvider>
      </MemoryRouter>
    );

    const countryInput = await screen.findByLabelText(/Country \/ Territory/i);
    await user.clear(countryInput);
    await user.type(countryInput, 'HK');

    // Currency MUST remain USD — never silently converted to HKD
    expect(screen.getByTestId('currency-lock-notice')).toHaveTextContent('USD');

    // Fill HK address WITHOUT postal code (postal_code_requirement = not_used)
    await user.type(screen.getByLabelText(/Email address/i), 'mei@example.hk');
    await user.type(screen.getByLabelText(/Recipient full name/i), 'Mei Ling');
    await user.type(screen.getByLabelText(/Street address/i), '18 Connaught Rd');
    await user.type(screen.getByLabelText(/City \/ Locality/i), 'Hong Kong');
    await user.click(screen.getByTestId('calculate-quote-btn'));

    expect(await screen.findByTestId('quote-grand-total')).toHaveTextContent('$50.00');
    expect(capturedQuotePayload).not.toBeNull();
    const sentShip = (
      capturedQuotePayload as unknown as {
        shipping_address?: { country_code?: string; postal_code?: string };
      }
    )?.shipping_address;
    expect(sentShip?.country_code).toBe('HK');
    expect(sentShip?.postal_code).toBe('');
  });
});
