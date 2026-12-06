import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '../features/auth/AuthContext';
import { ToastProvider } from '../components/ToastContext';
import { AppRouter } from '../routes/AppRouter';

describe('Admin Store Onboarding Wizard (/onboarding)', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('renders 6 live checklist steps and acknowledges a manual step cleanly', async () => {
    window.sessionStorage.setItem('ferqora.admin.session.v1', 'adm_tok_onboard_1');

    let ackedPayment = false;
    const makeStatus = () => {
      const steps = [
        {
          key: 'store_profile',
          title: 'Verify Store Profile & Currency',
          description: 'Confirm store profile.',
          completed: true,
          auto_detected: true,
          acknowledged: false,
          action_path: '/settings/store',
        },
        {
          key: 'catalog_first_product',
          title: 'Publish Your First Product',
          description: 'Create active product.',
          completed: true,
          auto_detected: true,
          acknowledged: false,
          action_path: '/products/new',
        },
        {
          key: 'inventory_configured',
          title: 'Configure Inventory & Stock',
          description: 'Set warehouse stock.',
          completed: false,
          auto_detected: false,
          acknowledged: false,
          action_path: '/inventory',
        },
        {
          key: 'shipping_and_tax',
          title: 'Set Shipping Rates & Tax Rules',
          description: 'Set shipping and tax.',
          completed: false,
          auto_detected: false,
          acknowledged: false,
          action_path: '/settings/shipping',
        },
        {
          key: 'payments_configured',
          title: 'Connect Payment Processing',
          description: 'Configure Stripe or manual payment.',
          completed: ackedPayment,
          auto_detected: false,
          acknowledged: ackedPayment,
          action_path: '/settings/tax-payments',
        },
        {
          key: 'notifications_and_launch',
          title: 'Enable Transactional Email & Storefront Key',
          description: 'Configure SMTP and API key.',
          completed: false,
          auto_detected: false,
          acknowledged: false,
          action_path: '/settings/notifications',
        },
      ];
      const completedSteps = steps.filter((s) => s.completed).length;
      return {
        store_id: 'st-onboard',
        completed_steps: completedSteps,
        total_steps: 6,
        percent_complete: Math.floor((completedSteps * 100) / 6),
        is_complete: completedSteps === 6,
        dismissed_at: null,
        completed_at: null,
        steps,
      };
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const json = (payload: unknown) =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });

      if (url.includes('/admin/auth/me')) {
        return json({
          session_id: 'sess-onb',
          user_id: 'usr-onb',
          email: 'owner@ferqora.app',
          full_name: 'Owner Admin',
          store_id: 'st-onboard',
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

      if (url.endsWith('/admin/onboarding') && method === 'GET') {
        return json(makeStatus());
      }

      if (url.endsWith('/admin/onboarding') && method === 'PUT') {
        ackedPayment = true;
        return json(makeStatus());
      }

      return json({});
    });

    render(
      <MemoryRouter initialEntries={['/onboarding']}>
        <ToastProvider>
          <AuthProvider>
            <AppRouter />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    await waitFor(
      () => {
        expect(screen.getByRole('heading', { name: 'Store Launch Checklist' })).toBeInTheDocument();
        expect(screen.getByText('2/6 Complete (33%)')).toBeInTheDocument();
      },
      { timeout: 5000 }
    );

    const markButtons = screen.getAllByRole('button', { name: 'Mark Complete' });
    fireEvent.click(markButtons[2]);

    await waitFor(
      () => {
        expect(screen.getByText('3/6 Complete (50%)')).toBeInTheDocument();
      },
      { timeout: 5000 }
    );
  }, 15_000);
});
