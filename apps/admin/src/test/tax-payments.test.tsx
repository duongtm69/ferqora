import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '../features/auth/AuthContext';
import { ToastProvider } from '../components/ToastContext';
import { AppRouter } from '../routes/AppRouter';

describe('Admin Global Tax & Payment Architecture Page (/settings/tax-payments)', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('renders tax jurisdiction governance, zero active production guardrails, and payment provider capability matrix', async () => {
    window.sessionStorage.setItem('ferqora.admin.session.v1', 'adm_tok_taxpay');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      const ok = (payload: unknown) =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      if (url.includes('/admin/auth/me')) {
        return ok({
          session_id: 's-taxpay',
          user_id: 'u-taxpay',
          email: 'owner@ferqora.app',
          full_name: 'Owner Admin',
          store_id: 'st-taxpay',
          store_slug: 'flagship',
          store_name: 'Flagship Store',
          store_currency: 'USD',
          role_slug: 'owner',
          permissions: ['store.read', 'store.manage', 'catalog.read', 'catalog.write'],
          mfa_verified: true,
          step_up_verified_until: new Date(Date.now() + 3600_000).toISOString(),
          expires_at: new Date(Date.now() + 3600_000).toISOString(),
        });
      }
      if (url.includes('/admin/tax/jurisdictions')) {
        return ok({ active_jurisdictions_count: 0, items: [] });
      }
      if (url.includes('/admin/tax/providers')) {
        return ok({
          capability_version: 'p5-12c-tax-v1',
          default_provider_id: 'ferqora_local_v1',
          configured_providers: [],
        });
      }
      if (url.includes('/admin/payments/providers')) {
        return ok({
          capability_version: 'p5-12c-v1',
          production_providers_active: 0,
          descriptors: [
            {
              provider_id: 'stripe_v1',
              display_name: 'Stripe (stripe_v1)',
              capability_version: 'p5-12c-v1',
              default_lifecycle_state: 'test_only',
              supported_countries: ['US', 'GB'],
              account_country_restrictions: ['US', 'GB'],
              supported_presentment_currencies: Array(43).fill('USD'),
              supports_all_active_iso_currencies: false,
              supported_payment_methods: ['card', 'wallet'],
              supported_capture_methods: ['automatic', 'manual'],
              supports_refunds: true,
              supports_partial_refunds: true,
              supports_disputes: true,
              supports_recurring: true,
              wire_encoding_note: 'Standard minor units; 3-decimal multiples of 10',
              catalog_scope_note: '43 currencies represent FERQORA vetted stripe_v1 allowlist',
            },
            {
              provider_id: 'vnpay_v1',
              display_name: 'VNPay (vnpay_v1)',
              capability_version: 'p5-12c-v1',
              default_lifecycle_state: 'unconfigured',
              supported_countries: ['VN'],
              account_country_restrictions: ['VN'],
              supported_presentment_currencies: ['VND'],
              supports_all_active_iso_currencies: false,
              supported_payment_methods: ['local_apm', 'bank_transfer'],
              supported_capture_methods: ['automatic'],
              supports_refunds: false,
              supports_partial_refunds: false,
              supports_disputes: false,
              supports_recurring: false,
              wire_encoding_note: 'VND minor_units = 0 internally; vnp_Amount = internal_vnd * 100',
              catalog_scope_note: 'Restricted Vietnam-domestic VND gateway adapter',
            },
          ],
          configured_providers: [],
        });
      }
      if (url.includes('/admin/tax/audits')) {
        return ok({ items: [] });
      }
      return ok({});
    });

    render(
      <MemoryRouter initialEntries={['/settings/tax-payments']}>
        <ToastProvider>
          <AuthProvider>
            <AppRouter />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    await waitFor(
      () => {
        expect(screen.getByTestId('tax-payments-architecture-page')).toBeInTheDocument();
      },
      { timeout: 5000 }
    );
    expect(screen.getByText(/Active Tax Jurisdictions: 0/i)).toBeInTheDocument();
    expect(screen.getByText(/Production Payment Providers Active: 0/i)).toBeInTheDocument();
    expect(screen.getByTestId('provider-row-stripe_v1')).toBeInTheDocument();
    expect(screen.getByTestId('provider-row-vnpay_v1')).toBeInTheDocument();
    expect(screen.getByText(/vnp_Amount = internal_vnd \* 100/i)).toBeInTheDocument();
  });
});
