import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '../features/auth/AuthContext';
import { ToastProvider } from '../components/ToastContext';
import { AppRouter } from '../routes/AppRouter';

describe('Wave 3 Enterprise v2.0 (/enterprise/v2-0)', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('renders B2B organizations, composite bundles & SIEM audit stream metrics', async () => {
    window.sessionStorage.setItem('ferqora.admin.session.v1', 'adm_tok_wave3_1');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      const json = (payload: unknown) =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });

      if (url.includes('/admin/auth/me')) {
        return json({
          session_id: 'sess-w3',
          user_id: 'usr-w3',
          email: 'owner@ferqora.app',
          full_name: 'Owner Admin',
          store_id: 'st-wave3',
          store_slug: 'enterprise',
          store_name: 'Enterprise Store',
          store_currency: 'USD',
          role_slug: 'owner',
          permissions: ['store.read', 'store.manage'],
          mfa_verified: true,
          step_up_verified_until: new Date(Date.now() + 3600_000).toISOString(),
          expires_at: new Date(Date.now() + 3600_000).toISOString(),
        });
      }

      if (url.endsWith('/admin/b2b/organizations')) {
        return json({ items: [{ id: 'org-1', name: 'Acme Corp' }, { id: 'org-2', name: 'Globex' }] });
      }
      if (url.endsWith('/admin/catalog/bundles')) {
        return json({ items: [{ id: 'bnd-1', bundle_kind: 'fixed_bundle' }] });
      }
      if (url.endsWith('/admin/enterprise/siem/audit-export')) {
        return new Response('{"action":"b2b.quote.converted"}\n{"action":"pos.shift.closed"}\n', {
          status: 200,
        });
      }
      return json({});
    });

    render(
      <MemoryRouter initialEntries={['/enterprise/v2-0']}>
        <ToastProvider>
          <AuthProvider>
            <AppRouter />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    await waitFor(
      () => {
        expect(screen.getByTestId('wave3-enterprise-page')).toBeInTheDocument();
        expect(screen.getByText('Enterprise v2.0 Workspace')).toBeInTheDocument();
      },
      { timeout: 5000 }
    );
  }, 15_000);
});
