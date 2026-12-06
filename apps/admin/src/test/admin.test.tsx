import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import {
  currencyMinorExponent,
  formatMinorInputValue,
  formatMoney,
  formatMoneyWithCode,
  parseMoneyToMinor,
} from '../lib/money';
import { hasPermission, isStepUpFresh } from '../lib/permissions';
import { AuthProvider } from '../features/auth/AuthContext';
import { ToastProvider } from '../components/ToastContext';
import { AppRouter } from '../routes/AppRouter';

describe('Integer Minor-Unit Money Utilities (Zero Floating-Point Math)', () => {
  it('formats USD, EUR, VND, and KWD accurately without floating-point rounding', () => {
    expect(formatMoney(14500, 'USD')).toBe('$145.00');
    expect(formatMoney(-3550, 'USD')).toBe('-$35.50');
    expect(formatMoney(250000, 'VND')).toBe('₫250,000');
    expect(formatMoney(12500, 'EUR')).toBe('€125.00');
    expect(formatMoney(1250, 'KWD')).toBe('KWD 1.250');
  });

  it('parses decimal strings into exact integer minor units', () => {
    expect(parseMoneyToMinor('19.99', 'USD')).toBe(1999);
    expect(parseMoneyToMinor('0.10', 'USD')).toBe(10);
    expect(parseMoneyToMinor('19.999', 'USD')).toBeNull();
    expect(parseMoneyToMinor('250000', 'VND')).toBe(250000);
    expect(parseMoneyToMinor('250.5', 'VND')).toBeNull();
    expect(formatMinorInputValue(1999, 'USD')).toBe('19.99');
  });

  it('supports global 0/2/3-decimal ISO 4217 currencies, locale separators & unambiguous codes', () => {
    // 0-decimal global currencies (no hardcoded 2-decimal fallback)
    expect(currencyMinorExponent('CLP')).toBe(0);
    expect(currencyMinorExponent('ISK')).toBe(0);
    expect(currencyMinorExponent('KRW')).toBe(0);
    expect(currencyMinorExponent('XAF')).toBe(0);
    expect(formatMoney(15000, 'KRW')).toBe('₩15,000');
    expect(formatMoney(15000, 'CLP')).toBe('CLP 15,000');
    expect(parseMoneyToMinor('15000.5', 'CLP')).toBeNull();

    // 3-decimal global currencies
    expect(currencyMinorExponent('BHD')).toBe(3);
    expect(currencyMinorExponent('OMR')).toBe(3);
    expect(currencyMinorExponent('JOD')).toBe(3);
    expect(currencyMinorExponent('TND')).toBe(3);
    expect(formatMoney(1250, 'BHD')).toBe('BHD 1.250');
    expect(parseMoneyToMinor('1.250', 'BHD')).toBe(1250);
    expect(parseMoneyToMinor('1.2505', 'BHD')).toBeNull();
    expect(formatMinorInputValue(1250, 'BHD')).toBe('1.250');

    // Locale-aware grouping/decimal separators & unambiguous currency codes
    expect(formatMoney(123450, 'EUR', { locale: 'de-DE' })).toBe('€1.234,50');
    expect(formatMoneyWithCode(123450, 'EUR', 'de-DE')).toBe('€1.234,50 EUR');
    expect(formatMoneyWithCode(4550, 'CAD', 'en-US')).toBe('CA$45.50 CAD');
    expect(formatMoneyWithCode(14500, 'USD', 'de-DE')).toBe('$145,00 USD');

    // Rejects non-canonical, non-commerce, withdrawn, and unknown currency codes
    expect(() => formatMoney(100, 'usd')).toThrow(/NON_CANONICAL_CURRENCY_CODE/);
    expect(() => formatMoney(100, 'XAU')).toThrow(/NON_COMMERCE_CURRENCY/);
    expect(() => formatMoney(100, 'BGN')).toThrow(/WITHDRAWN_CURRENCY/);
    expect(() => formatMoney(100, 'ZZZ')).toThrow(/UNSUPPORTED_CURRENCY/);
  });
});

describe('Permission & Step-Up MFA Helpers', () => {
  it('evaluates single and OR permission requirements accurately', () => {
    const granted = ['store.read', 'catalog.read', 'orders.read'];
    expect(hasPermission(granted, 'store.read')).toBe(true);
    expect(hasPermission(granted, 'apps.manage')).toBe(false);
    expect(hasPermission(granted, ['pricing.write', 'catalog.read'])).toBe(true);
    expect(hasPermission(granted, ['pricing.write', 'apps.manage'])).toBe(false);
  });

  it('validates Step-Up MFA freshness window', () => {
    const future = new Date(Date.now() + 10 * 60_000).toISOString();
    const past = new Date(Date.now() - 60_000).toISOString();
    expect(isStepUpFresh(future)).toBe(true);
    expect(isStepUpFresh(past)).toBe(false);
    expect(isStepUpFresh(null)).toBe(false);
  });
});

describe('Admin Authentication, MFA Challenge, Route Guards & Security', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('redirects unauthenticated visitors to /login and blocks privileged routes', async () => {
    render(
      <MemoryRouter initialEntries={['/orders']}>
        <ToastProvider>
          <AuthProvider>
            <AppRouter />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText('FERQORA Merchant Admin')).toBeInTheDocument();
    expect(screen.getByLabelText('Work Email')).toBeInTheDocument();
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
  });

  it('enforces Login -> MFA Challenge -> TOTP verification without logging credentials', async () => {
    const user = userEvent.setup();
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/admin/auth/login')) {
        return new Response(
          JSON.stringify({
            mfa_required: true,
            challenge_id: 'ch-1',
            mfa_challenge_token: 'mfa_chall_test_token',
            expires_at: new Date(Date.now() + 300_000).toISOString(),
            access_token: null,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.endsWith('/admin/auth/mfa/verify')) {
        return new Response(
          JSON.stringify({
            session_id: 'sess-id-1',
            access_token: 'sess_live_token_abc',
            mfa_verified: true,
            expires_at: new Date(Date.now() + 3600_000).toISOString(),
            step_up_verified_until: new Date(Date.now() + 900_000).toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.endsWith('/admin/auth/me')) {
        return new Response(
          JSON.stringify({
            session_id: 'sess-id-1',
            user_id: 'u-1',
            email: 'owner@ferqora.app',
            full_name: 'Store Owner',
            store_id: 'st-1',
            store_slug: 'flagship',
            store_name: 'Flagship Store',
            store_currency: 'USD',
            role_slug: 'owner',
            permissions: ['store.read', 'orders.read', 'catalog.read'],
            mfa_verified: true,
            step_up_verified_until: new Date(Date.now() + 900_000).toISOString(),
            expires_at: new Date(Date.now() + 3600_000).toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/admin/analytics/overview')) {
        return new Response(
          JSON.stringify({
            range: '30d',
            from: '2026-10-20T00:00:00Z',
            to: '2026-11-20T00:00:00Z',
            currency: 'USD',
            gross_revenue_minor: 14500,
            refunded_minor: 0,
            net_revenue_minor: 14500,
            order_count: 1,
            average_order_value_minor: 14500,
            active_promotions_count: 2,
            low_stock_count: 0,
            out_of_stock_count: 0,
            payment_breakdown: { paid: 1, pending: 0, partially_refunded: 0, refunded: 0, failed: 0 },
            fulfillment_breakdown: { unfulfilled: 1, partially_fulfilled: 0, fulfilled: 0, cancelled: 0 },
            daily_series: [{ date: '2026-11-20', order_count: 1, gross_revenue_minor: 14500 }],
            low_stock_alerts: [],
            recent_orders: [],
            recent_activity: [],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    });

    render(
      <MemoryRouter initialEntries={['/login']}>
        <ToastProvider>
          <AuthProvider>
            <AppRouter />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    await user.type(screen.getByLabelText('Work Email'), 'owner@ferqora.app');
    await user.type(screen.getByLabelText('Password'), 'SuperSecretPass!2026');
    await user.click(screen.getByRole('button', { name: /Continue to MFA Verification/i }));

    expect(await screen.findByLabelText('6-Digit TOTP Code')).toBeInTheDocument();
    await user.type(screen.getByLabelText('6-Digit TOTP Code'), '654321');
    await user.click(screen.getByRole('button', { name: /Verify & Open Dashboard/i }));

    expect(await screen.findByText('Operations Overview')).toBeInTheDocument();
    expect(await screen.findByText('$145.00')).toBeInTheDocument();

    // Ensure no credentials or OTP were logged
    const allLogs = [...logSpy.mock.calls, ...errSpy.mock.calls].flat().join(' ');
    expect(allLogs).not.toContain('SuperSecretPass!2026');
    expect(allLogs).not.toContain('654321');
    expect(fetchMock).toHaveBeenCalled();
  });

  it('blocks unauthorized role on restricted route with explicit Insufficient Permission banner', async () => {
    window.sessionStorage.setItem('ferqora.admin.session.v1', 'sess_limited');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/admin/auth/me')) {
        return new Response(
          JSON.stringify({
            session_id: 'sess-2',
            user_id: 'u-2',
            email: 'catalog@ferqora.app',
            full_name: 'Catalog Staff',
            store_id: 'st-1',
            store_slug: 'flagship',
            store_name: 'Flagship Store',
            store_currency: 'USD',
            role_slug: 'catalog_manager',
            permissions: ['store.read', 'catalog.read'],
            mfa_verified: true,
            step_up_verified_until: null,
            expires_at: new Date(Date.now() + 3600_000).toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    });

    render(
      <MemoryRouter initialEntries={['/apps']}>
        <ToastProvider>
          <AuthProvider>
            <Routes>
              <Route path="/*" element={<AppRouter />} />
            </Routes>
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('Insufficient Permission')).toBeInTheDocument();
    });
    expect(screen.getByText(/apps\.manage/i)).toBeInTheDocument();
  });

  it('renders Markets & Regional Access console showing 0 SUPPORTED platform countries and live explainer', async () => {
    window.sessionStorage.setItem('ferqora.admin.session.v1', 'adm_tok_markets');
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/admin/auth/me')) {
        return new Response(
          JSON.stringify({
            session_id: 's-mkt',
            user_id: 'u-mkt',
            email: 'owner@ferqora.app',
            full_name: 'Owner Admin',
            store_id: 'st-mkt',
            store_slug: 'flagship',
            store_name: 'Flagship Store',
            store_currency: 'USD',
            role_slug: 'owner',
            permissions: ['store.read', 'store.manage', 'catalog.read', 'catalog.write'],
            mfa_verified: true,
            step_up_verified_until: new Date(Date.now() + 3600_000).toISOString(),
            expires_at: new Date(Date.now() + 3600_000).toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/admin/markets/platform-readiness')) {
        return new Response(
          JSON.stringify({
            total_countries: 249,
            supported_count: 0,
            conditional_count: 0,
            pending_review_count: 249,
            blocked_count: 0,
            items: [
              {
                country_code: 'US',
                alpha3: 'USA',
                numeric_code: '840',
                stable_id: 'geo_country_us',
                official_name_en: 'United States',
                entity_type: 'sovereign_state',
                readiness_state: 'pending_review',
                policy_version: 1,
                policy_source: 'p5_12b_initial_baseline',
                required_conditions: [],
                gate_evidence: [],
                owner_authorization_ref: null,
                notes: null,
                has_platform_hard_block: false,
                updated_at: '2026-11-24T00:00:00Z',
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (url.includes('/admin/markets/policy')) {
        return new Response(JSON.stringify({ configured: false, policy: null }), { status: 200 });
      }
      if (url.includes('/admin/markets/evaluate')) {
        return new Response(
          JSON.stringify({
            outcome: 'REQUIRES_REVIEW',
            decision_code: 'MARKET_REVIEW_PLATFORM_PENDING_REVIEW',
            reason_code: 'PLATFORM_COUNTRY_PENDING_REVIEW',
            policy_source: 'p5_12b_initial_baseline',
            country_code: 'US',
            subdivision_code: null,
            store_id: 'st-mkt',
            product_kind: 'physical',
            policy_version: 'p1:m0:r0:sp5-12b-boundary-v1',
            required_conditions: [],
            decided_at: '2026-11-24T00:00:00Z',
            trace_id: 'trace-admin-ui',
            customer_safe_message: 'Sales to this destination are currently unavailable pending regional availability review.',
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={['/settings/markets']}>
        <ToastProvider>
          <AuthProvider>
            <AppRouter />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    expect(await screen.findByTestId('markets-page')).toBeInTheDocument();
    expect(await screen.findByTestId('platform-readiness-summary')).toHaveTextContent('SUPPORTED: 0');
    expect(screen.getByTestId('platform-readiness-summary')).toHaveTextContent('PENDING_REVIEW: 249');

    await user.click(screen.getByTestId('evaluate-market-btn'));
    expect(await screen.findByTestId('market-eval-result')).toHaveTextContent('REQUIRES_REVIEW');
    expect(screen.getByTestId('market-eval-result')).toHaveTextContent('PLATFORM_COUNTRY_PENDING_REVIEW');
  });
});
