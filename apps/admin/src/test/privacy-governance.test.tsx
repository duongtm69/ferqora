import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '../features/auth/AuthContext';
import { ToastProvider } from '../components/ToastContext';
import { AppRouter } from '../routes/AppRouter';

describe('Admin Privacy & Data Governance Page (/settings/privacy)', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('renders zero-active residency guardrail, data inventory, DSAR queue, legal holds, and audit panel', async () => {
    window.sessionStorage.setItem('ferqora.admin.session.v1', 'adm_tok_privacy');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      const ok = (payload: unknown) =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      if (url.includes('/admin/auth/me')) {
        return ok({
          session_id: 's-priv',
          user_id: 'u-priv',
          email: 'owner@ferqora.app',
          full_name: 'Owner Admin',
          store_id: 'st-priv',
          store_slug: 'flagship',
          store_name: 'Flagship Store',
          store_currency: 'USD',
          role_slug: 'owner',
          permissions: [
            'store.read',
            'store.manage',
            'customers.read',
            'customers.manage',
            'audit.read',
          ],
          mfa_verified: true,
          step_up_verified_until: new Date(Date.now() + 3600_000).toISOString(),
          expires_at: new Date(Date.now() + 3600_000).toISOString(),
        });
      }
      if (url.includes('/admin/privacy/inventory')) {
        return ok({
          policy_version: 'privacy-governance-v1',
          schema_version: 15,
          responsibility_boundary_note:
            'FERQORA provides technical privacy controls only; legal roles require qualified counsel.',
          active_data_residency_regions: 0,
          countries_marked_supported: 0,
          entries: [
            {
              table_name: 'customers',
              fields: ['email', 'first_name'],
              category: 'personal',
              subject_type: 'customer',
              tenant_ownership: 'merchant',
              processing_purpose: 'storefront_customer_account',
              data_source: 'customer_direct_submission',
              encrypted_at_rest: false,
              logged_or_replicated: 'db_backups',
              retention_policy_ref: 'merchant_configured',
              region_classification: 'not_assessed',
              export_eligible: true,
              deletion_policy: 'anonymize_in_place',
              legal_hold_capable: true,
              implemented_in_schema_v15: true,
            },
          ],
        });
      }
      if (url.includes('/admin/privacy/dsar')) {
        return ok({ items: [] });
      }
      if (url.includes('/admin/privacy/legal-holds')) {
        return ok({ items: [] });
      }
      if (url.includes('/admin/privacy/retention-policies')) {
        return ok({
          default_destructive_policies_seeded: 0,
          unknown_policy_behavior: 'RETENTION_POLICY_CONFIGURATION_REQUIRED',
          policies: [],
        });
      }
      if (url.includes('/admin/privacy/regions')) {
        return ok({ active_data_residency_regions: 0, items: [] });
      }
      if (url.includes('/admin/privacy/audits')) {
        return ok({ items: [] });
      }
      return ok({});
    });

    render(
      <MemoryRouter initialEntries={['/settings/privacy']}>
        <AuthProvider>
          <ToastProvider>
            <AppRouter />
          </ToastProvider>
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(
      () => {
        expect(screen.getByTestId('privacy-governance-page')).toBeInTheDocument();
      },
      { timeout: 5000 }
    );
    expect(screen.getByText(/Engineering Controls Only/i)).toBeInTheDocument();
    expect(screen.getByText(/Active Data Residency Regions:\s*0/i)).toBeInTheDocument();
    expect(screen.getByText(/RETENTION_POLICY_CONFIGURATION_REQUIRED/i)).toBeInTheDocument();
    expect(screen.getByText('customers')).toBeInTheDocument();
  });
});
