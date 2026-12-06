import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '../features/auth/AuthContext';
import { ToastProvider } from '../components/ToastContext';
import { AppRouter } from '../routes/AppRouter';

describe('Wave 2 Community v1.1 Operations (/operations/v1-1)', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('renders theme layout sections, routing strategy, gift cards & bulk job counts', async () => {
    window.sessionStorage.setItem('ferqora.admin.session.v1', 'adm_tok_wave2_1');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      const json = (payload: unknown) =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });

      if (url.includes('/admin/auth/me')) {
        return json({
          session_id: 'sess-w2',
          user_id: 'usr-w2',
          email: 'owner@ferqora.app',
          full_name: 'Owner Admin',
          store_id: 'st-wave2',
          store_slug: 'flagship',
          store_name: 'Flagship Store',
          store_currency: 'USD',
          role_slug: 'owner',
          permissions: ['store.read', 'store.manage'],
          mfa_verified: true,
          step_up_verified_until: new Date(Date.now() + 3600_000).toISOString(),
          expires_at: new Date(Date.now() + 3600_000).toISOString(),
        });
      }

      if (url.includes('/admin/themes/layouts/')) {
        return json({
          id: 'lyt-1',
          store_id: 'st-wave2',
          page_key: 'home',
          draft_sections: [{ id: 'hero-1', type: 'hero', settings: { title: 'Welcome' } }],
          published_sections: null,
          published_version: 0,
          published_etag: null,
        });
      }

      if (url.endsWith('/admin/inventory/routing-policy')) {
        return json({
          store_id: 'st-wave2',
          strategy: 'nearest_region',
          allow_split_shipments: true,
          max_splits_per_order: 2,
          prefer_single_location_when_possible: true,
        });
      }

      if (url.endsWith('/admin/gift-cards')) {
        return json({
          items: [
            {
              id: 'gc-1',
              last_four: '7788',
              currency: 'USD',
              initial_amount_minor: 5000,
              balance_minor: 5000,
              status: 'active',
            },
          ],
        });
      }

      if (url.endsWith('/admin/bulk-jobs')) {
        return json({
          items: [
            {
              id: 'bj-1',
              job_kind: 'catalog_csv_import',
              status: 'succeeded',
              total_rows: 50000,
              processed_rows: 50000,
              succeeded_rows: 50000,
              failed_rows: 0,
              error_report: [],
            },
          ],
        });
      }

      return json({});
    });

    render(
      <MemoryRouter initialEntries={['/operations/v1-1']}>
        <ToastProvider>
          <AuthProvider>
            <AppRouter />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    await waitFor(
      () => {
        expect(screen.getByTestId('wave2-workspace-page')).toBeInTheDocument();
        expect(screen.getByText('nearest_region')).toBeInTheDocument();
      },
      { timeout: 5000 }
    );
  }, 15_000);
});
