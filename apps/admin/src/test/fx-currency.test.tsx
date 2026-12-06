import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { FxCurrencyPage } from '../features/fx/FxCurrencyPage';

const mockListProviders = vi.fn();
const mockGetPolicy = vi.fn();
const mockUpsertPolicy = vi.fn();
const mockListRates = vi.fn();
const mockRecordRate = vi.fn();
const mockListAudits = vi.fn();
const mockEnsureStepUp = vi.fn();
const mockPushToast = vi.fn();

const mockClient = {
  adminListFxProviders: mockListProviders,
  adminGetFxPolicy: mockGetPolicy,
  adminUpsertFxPolicy: mockUpsertPolicy,
  adminListFxRates: mockListRates,
  adminRecordFxRate: mockRecordRate,
  adminListFxAudits: mockListAudits,
};

vi.mock('../features/auth/AuthContext', () => ({
  useAuth: () => ({
    client: mockClient,
    ensureStepUp: mockEnsureStepUp,
  }),
}));

vi.mock('../components/ToastContext', () => ({
  useToast: () => ({ pushToast: mockPushToast }),
}));

describe('P5-12F Merchant Admin FX & Currency Conversion Engine Console', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEnsureStepUp.mockResolvedValue(true);
    mockListProviders.mockResolvedValue({
      production_fx_providers_active: 0,
      real_fx_api_calls: 0,
      real_fx_conversions_executed: 0,
      items: [
        {
          id: '00000000-0000-4000-8000-00000000f001',
          store_id: null,
          provider_code: 'ferqora_synthetic_test_fx_v1',
          display_name: 'FERQORA Synthetic Test FX Provider (Local/CI Only)',
          rate_type: 'executable_rate',
          lifecycle_state: 'sandbox_ready',
          health_status: 'healthy',
          supported_pairs: ['USD/EUR', 'USD/JPY', 'USD/VND', 'USD/KWD'],
          reference_freshness_ttl_seconds: 3600,
          executable_quote_ttl_seconds: 900,
          is_synthetic_test_only: true,
          version: 1,
          updated_at: '2026-11-25T00:00:00Z',
        },
      ],
    });
    mockGetPolicy.mockResolvedValue({
      store_id: '33333333-3333-4333-8333-333333333333',
      base_currency: 'USD',
      allowed_display_currencies: ['USD', 'EUR', 'JPY', 'VND', 'KWD'],
      allowed_transaction_currencies: ['USD'],
      display_conversion_enabled: false,
      transaction_conversion_enabled: false,
      triangulation_enabled: false,
      triangulation_pivot_currency: null,
      rounding_mode: 'half_even',
      spread_bps: 0,
      fixed_fee_minor: 0,
      fixed_fee_currency: null,
      proportional_fee_bps: 0,
      fee_recipient: 'none',
      policy_version: 1,
      updated_at: '2026-11-25T00:00:00Z',
    });
    mockUpsertPolicy.mockResolvedValue({
      store_id: '33333333-3333-4333-8333-333333333333',
      base_currency: 'USD',
      allowed_display_currencies: ['USD', 'EUR', 'JPY', 'VND', 'KWD'],
      allowed_transaction_currencies: ['USD', 'EUR'],
      display_conversion_enabled: true,
      transaction_conversion_enabled: true,
      triangulation_enabled: false,
      triangulation_pivot_currency: null,
      rounding_mode: 'half_even',
      spread_bps: 150,
      fixed_fee_minor: 100,
      fixed_fee_currency: 'EUR',
      proportional_fee_bps: 50,
      fee_recipient: 'merchant',
      policy_version: 2,
      updated_at: '2026-11-25T01:00:00Z',
    });
    mockListRates.mockResolvedValue({
      items: [
        {
          id: '44444444-4444-4444-8444-444444444444',
          store_id: '33333333-3333-4333-8333-333333333333',
          provider_code: 'ferqora_synthetic_test_fx_v1',
          base_currency: 'USD',
          quote_currency: 'EUR',
          scaled_rate: 925000,
          rate_scale: 6,
          rate_decimal_str: '0.925000',
          rate_type: 'indicative_rate',
          source_version: 'synthetic-p5-12f-v1',
          provenance_tag: 'TEST_ONLY',
          is_synthetic_test_only: true,
          quoted_at: '2026-11-25T00:00:00Z',
          effective_from: '2026-11-25T00:00:00Z',
          expires_at: '2026-11-25T01:00:00Z',
        },
      ],
    });
    mockRecordRate.mockResolvedValue({
      id: '55555555-5555-4555-8555-555555555555',
    });
    mockListAudits.mockResolvedValue({
      items: [
        {
          id: '66666666-6666-4666-8666-666666666666',
          store_id: '33333333-3333-4333-8333-333333333333',
          event_kind: 'fx_rate_observation_recorded',
          actor_type: 'staff',
          outcome: 'recorded',
          reason_code: 'TEST_ONLY',
          base_currency: 'USD',
          quote_currency: 'EUR',
          policy_version: 1,
          correlation_id: 'req-123',
          metadata_json: {},
          occurred_at: '2026-11-25T00:00:00Z',
        },
      ],
    });
  });

  it('renders production FX safeguard badges, saves store FX policy with Step-Up MFA, and records TEST_ONLY rate observations', async () => {
    render(<FxCurrencyPage />);

    await waitFor(() => expect(screen.getByTestId('admin-fx-currency-page')).toBeTruthy());
    expect(screen.getByText(/PRODUCTION_FX_PROVIDERS_ACTIVE: 0/)).toBeTruthy();
    expect(screen.getByText(/REAL_FX_API_CALLS: 0/)).toBeTruthy();
    expect(screen.getByText(/REAL_FX_CONVERSIONS_EXECUTED: 0/)).toBeTruthy();
    expect(screen.getByText(/COUNTRIES_MARKED_SUPPORTED: 0/)).toBeTruthy();

    fireEvent.click(screen.getByTestId('fx-display-enabled-checkbox'));
    fireEvent.change(screen.getByTestId('fx-spread-bps-input'), {
      target: { value: '150' },
    });
    fireEvent.click(screen.getByTestId('save-fx-policy-btn'));
    await waitFor(() => expect(mockUpsertPolicy).toHaveBeenCalledTimes(1));
    expect(mockEnsureStepUp).toHaveBeenCalled();

    fireEvent.change(screen.getByTestId('fx-obs-quote-input'), {
      target: { value: 'JPY' },
    });
    fireEvent.change(screen.getByTestId('fx-obs-rate-input'), {
      target: { value: '149.85' },
    });
    fireEvent.click(screen.getByTestId('record-fx-observation-btn'));
    await waitFor(() => expect(mockRecordRate).toHaveBeenCalledTimes(1));
  });
});
