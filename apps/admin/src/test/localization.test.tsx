import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { LocalizationPage } from '../features/localization/LocalizationPage';

const mockGetSettings = vi.fn();
const mockUpsertSettings = vi.fn();
const mockListTranslations = vi.fn();
const mockUpsertTranslation = vi.fn();
const mockApproveTranslation = vi.fn();
const mockPublishTranslation = vi.fn();
const mockUpsertCustoms = vi.fn();
const mockEnsureStepUp = vi.fn();
const mockPushToast = vi.fn();

const mockClient = {
  adminGetLocalizationSettings: mockGetSettings,
  adminUpsertLocalizationSettings: mockUpsertSettings,
  adminListCatalogTranslations: mockListTranslations,
  adminUpsertCatalogTranslation: mockUpsertTranslation,
  adminApproveCatalogTranslation: mockApproveTranslation,
  adminPublishCatalogTranslation: mockPublishTranslation,
  adminExportCatalogTranslations: vi.fn().mockResolvedValue({ count: 1, items: [] }),
  adminUpsertVariantCustomsMetadata: mockUpsertCustoms,
  adminListProducts: vi.fn().mockResolvedValue({
    items: [
      {
        id: '11111111-1111-4111-8111-111111111111',
        title: 'Classic Tee',
        handle: 'classic-tee',
        variants: [{ id: '22222222-2222-4222-8222-222222222222', sku: 'TEE-01' }],
      },
    ],
    next_cursor: null,
  }),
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

describe('P5-12E Merchant Admin Localization & Global Experience Console', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEnsureStepUp.mockResolvedValue(true);
    mockGetSettings.mockResolvedValue({
      store_id: '33333333-3333-4333-8333-333333333333',
      default_locale: 'en-US',
      fallback_locale: 'en-US',
      enabled_locales: ['en-US', 'vi-VN', 'ja-JP', 'ar-SA'],
      show_language_switcher: true,
      default_timezone: 'Asia/Ho_Chi_Minh',
      currency_display_mode: 'transaction_locked',
      updated_at: '2026-11-25T00:00:00Z',
    });
    mockUpsertSettings.mockResolvedValue({
      store_id: '33333333-3333-4333-8333-333333333333',
      default_locale: 'en-US',
      fallback_locale: 'en-US',
      enabled_locales: ['en-US', 'vi-VN', 'ja-JP', 'ar-SA'],
      show_language_switcher: true,
      default_timezone: 'America/New_York',
      currency_display_mode: 'transaction_locked',
      updated_at: '2026-11-25T01:00:00Z',
    });
    mockListTranslations.mockResolvedValue({
      items: [
        {
          id: '44444444-4444-4444-8444-444444444444',
          store_id: '33333333-3333-4333-8333-333333333333',
          entity_type: 'product',
          entity_id: '11111111-1111-4111-8111-111111111111',
          locale_code: 'vi-VN',
          title: 'Áo thun cổ điển',
          slug: 'ao-thun-co-dien',
          status: 'draft',
          is_machine_generated: true,
          content_json: {},
          version: 1,
          updated_at: '2026-11-25T00:00:00Z',
        },
      ],
      completeness: { total: 1, published: 0, approved: 0, needs_review: 0, draft: 1, not_translated: 0 },
    });
    mockApproveTranslation.mockResolvedValue({});
    mockPublishTranslation.mockResolvedValue({});
    mockUpsertCustoms.mockResolvedValue({});
  });

  it('loads settings, saves IANA timezone with step-up, approves/publishes translations, and saves customs metadata', async () => {
    render(<LocalizationPage />);

    await waitFor(() => expect(screen.getByTestId('admin-localization-page')).toBeTruthy());
    expect(screen.getByText(/COUNTRIES_MARKED_SUPPORTED: 0/)).toBeTruthy();
    expect(screen.getByTestId('translation-completeness').textContent).toContain('Total: 1');

    fireEvent.change(screen.getByTestId('loc-timezone-input'), {
      target: { value: 'America/New_York' },
    });
    fireEvent.click(screen.getByTestId('save-localization-settings-btn'));
    await waitFor(() => expect(mockUpsertSettings).toHaveBeenCalledTimes(1));
    expect(mockEnsureStepUp).toHaveBeenCalled();

    fireEvent.click(screen.getByTestId('approve-translation-vi-VN'));
    await waitFor(() =>
      expect(mockApproveTranslation).toHaveBeenCalledWith('44444444-4444-4444-8444-444444444444', 'true')
    );

    fireEvent.click(screen.getByTestId('publish-translation-vi-VN'));
    await waitFor(() =>
      expect(mockPublishTranslation).toHaveBeenCalledWith('44444444-4444-4444-8444-444444444444', 'true')
    );

    fireEvent.change(screen.getByTestId('customs-hs-input'), { target: { value: '6109.10' } });
    fireEvent.change(screen.getByTestId('customs-desc-input'), { target: { value: 'Cotton T-shirt' } });
    fireEvent.click(screen.getByTestId('save-customs-btn'));
    await waitFor(() => expect(mockUpsertCustoms).toHaveBeenCalledTimes(1));
  });
});
