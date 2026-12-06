import React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { convertMoneyWithExactRate } from '@ferqora/sdk';
import { FxProvider, useFx } from '../features/fx/FxContext';
import { I18nProvider, useI18n } from '../features/i18n/I18nContext';
import { PriceDisplay } from '../components/PriceDisplay';

const mockGetFxCapabilities = vi.fn();
const mockPreviewDisplayFx = vi.fn();
const mockGetLocalizationConfig = vi.fn();

const mockClient = {
  storefrontGetFxCapabilities: mockGetFxCapabilities,
  storefrontPreviewDisplayFxConversion: mockPreviewDisplayFx,
  getStorefrontLocalizationConfig: mockGetLocalizationConfig,
};

vi.mock('../features/theme/ThemeContext', () => ({
  useStorefront: () => ({
    client: mockClient,
    configReady: true,
    config: {
      storeSlug: 'demo-store',
      defaultLocale: 'en-US',
    },
    theme: {
      brandName: 'FERQORA',
      themeId: 'editorial',
      themeVersion: '1.0.0',
      revision: 1,
      isSystemDefault: true,
      announcement: { enabled: false, text: '' },
      footer: { tagline: 'Global Commerce', copyright: 'FERQORA' },
    },
    categories: [],
  }),
}));

function FxHarness(): React.JSX.Element {
  const { locale, setLocale } = useI18n();
  const { baseCurrency, displayCurrency, transactionCurrency, setDisplayCurrency } = useFx();

  return (
    <div>
      <div data-testid="active-locale">{locale}</div>
      <div data-testid="base-currency">{baseCurrency}</div>
      <div data-testid="display-currency">{displayCurrency}</div>
      <div data-testid="transaction-currency">{transactionCurrency}</div>
      <button
        type="button"
        data-testid="switch-locale-vi"
        onClick={() => setLocale('vi-VN')}
      >
        Switch Locale to vi-VN
      </button>
      <button
        type="button"
        data-testid="switch-display-eur"
        onClick={() => setDisplayCurrency('EUR')}
      >
        Switch Display Currency to EUR
      </button>
      <PriceDisplay price={{ amount_minor: 10000, currency: 'USD' }} />
    </div>
  );
}

describe('P5-12F Storefront FX Display vs Transaction Currency & Locale Invariance', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    mockGetLocalizationConfig.mockResolvedValue({
      default_locale: 'en-US',
      fallback_locale: 'en-US',
      enabled_locales: ['en-US', 'vi-VN', 'ja-JP', 'ar-SA'],
      resolved_locale: 'en-US',
      resolved_direction: 'ltr',
      resolution_source: 'store_default',
      show_language_switcher: true,
      store_timezone: 'UTC',
      customer_timezone: 'UTC',
      currency_display_mode: 'transaction_locked',
      locale_catalog: [],
    });
    mockGetFxCapabilities.mockResolvedValue({
      base_currency: 'USD',
      allowed_display_currencies: ['USD', 'EUR', 'JPY', 'VND', 'KWD'],
      allowed_transaction_currencies: ['USD'],
      display_conversion_enabled: true,
      transaction_conversion_enabled: false,
      rounding_mode: 'half_even',
      spread_bps: 100,
      fixed_fee_minor: 0,
      fixed_fee_currency: null,
      proportional_fee_bps: 0,
      fee_recipient: 'none',
      policy_version: 2,
      locale_switch_never_converts_currency: true,
      display_conversion_is_indicative_only: true,
    });
    mockPreviewDisplayFx.mockResolvedValue({
      base_currency: 'USD',
      display_currency: 'EUR',
      source_amount: { amount_minor: 10000, currency: 'USD' },
      display_converted_amount: { amount_minor: 9343, currency: 'EUR' },
      base_rate_str: '0.925000',
      effective_rate_str: '0.934250',
      rate_type: 'indicative_rate',
      provider_code: 'ferqora_synthetic_test_fx_v1',
      source_version: 'synthetic-p5-12f-v1',
      provenance_tag: 'TEST_ONLY',
      is_synthetic_test_only: true,
      rate_timestamp: '2026-11-25T12:00:00Z',
      spread_bps: 100,
      spread_amount: { amount_minor: 93, currency: 'EUR' },
      total_fee_amount: { amount_minor: 0, currency: 'EUR' },
      legs: [],
      is_indicative_only: true,
      guaranteed_payable: false,
      cart_or_order_mutated: false,
      disclosure_notice: 'Indicative display estimate only',
    });
  });

  it('never alters display or transaction currency when switching locale, and clearly labels indicative FX estimates', async () => {
    render(
      <MemoryRouter>
        <I18nProvider>
          <FxProvider>
            <FxHarness />
          </FxProvider>
        </I18nProvider>
      </MemoryRouter>
    );

    await waitFor(() => expect(mockGetFxCapabilities).toHaveBeenCalledTimes(1));
    expect(screen.getByTestId('base-currency').textContent).toBe('USD');
    expect(screen.getByTestId('display-currency').textContent).toBe('USD');
    expect(screen.getByTestId('transaction-currency').textContent).toBe('USD');

    // Switching locale to vi-VN must NEVER silently convert display or transaction currency to VND!
    fireEvent.click(screen.getByTestId('switch-locale-vi'));
    await waitFor(() => expect(screen.getByTestId('active-locale').textContent).toBe('vi-VN'));
    expect(screen.getByTestId('display-currency').textContent).toBe('USD');
    expect(screen.getByTestId('transaction-currency').textContent).toBe('USD');

    // Explicitly switching display currency to EUR renders indicative estimate while keeping payable currency USD
    fireEvent.click(screen.getByTestId('switch-display-eur'));
    await waitFor(() => expect(screen.getByTestId('indicative-fx-estimate')).toBeTruthy());
    const estimateNode = screen.getByTestId('indicative-fx-estimate');
    expect(estimateNode.textContent).toContain('Indicative estimate');
    expect(estimateNode.textContent).toContain('1 USD = 0.934250 EUR');
    expect(estimateNode.textContent).toContain('TEST_ONLY');
    expect(estimateNode.textContent).toContain('Payable in USD');
    expect(screen.getByTestId('transaction-currency').textContent).toBe('USD');
  });

  it('performs exact zero-float BigInt conversion across 2-decimal, 0-decimal, and 3-decimal currencies', () => {
    const eur = convertMoneyWithExactRate(
      { amount_minor: 10000, currency: 'USD' },
      'EUR',
      '0.925',
      'half_even'
    );
    expect(eur).toEqual({ amount_minor: 9250, currency: 'EUR' });

    const jpy = convertMoneyWithExactRate(
      { amount_minor: 1999, currency: 'USD' },
      'JPY',
      '149.85',
      'half_even'
    );
    expect(jpy).toEqual({ amount_minor: 2996, currency: 'JPY' });

    const kwd = convertMoneyWithExactRate(
      { amount_minor: 10000, currency: 'USD' },
      'KWD',
      '0.3075',
      'half_even'
    );
    expect(kwd).toEqual({ amount_minor: 30750, currency: 'KWD' });
  });
});
