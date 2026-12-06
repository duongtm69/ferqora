import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '../features/auth/AuthContext';
import { ToastProvider } from '../components/ToastContext';
import { AppRouter } from '../routes/AppRouter';

describe('Admin Transactional Email Notifications (/settings/notifications)', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('loads redacted email settings, saves SMTP credentials with step-up MFA, and queues a test email', async () => {
    window.sessionStorage.setItem('ferqora.admin.session.v1', 'adm_tok_notif_1');

    let savedEnabled = false;
    let savedProvider = 'disabled';
    const deliveries: unknown[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const json = (payload: unknown, status = 200) =>
        new Response(JSON.stringify(payload), {
          status,
          headers: { 'content-type': 'application/json' },
        });

      if (url.includes('/admin/auth/me')) {
        return json({
          session_id: 'sess-notif',
          user_id: 'usr-notif',
          email: 'owner@ferqora.app',
          full_name: 'Owner Admin',
          store_id: 'st-notif',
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

      if (url.endsWith('/admin/settings/notifications/email') && method === 'GET') {
        return json({
          store_id: 'st-notif',
          provider_kind: savedProvider,
          enabled: savedEnabled,
          from_name: 'Flagship Store',
          from_email: 'orders@flagship.example',
          reply_to_email: null,
          smtp_host: 'smtp.flagship.example',
          smtp_port: 587,
          smtp_tls_mode: 'starttls',
          smtp_username: 'mailer',
          has_credential: savedEnabled,
          credential_hint: savedEnabled ? '****abcd' : null,
          api_endpoint_url: null,
          notify_order_confirmed: true,
          notify_fulfillment_shipped: true,
          notify_refund_succeeded: true,
          last_tested_at: null,
          updated_at: null,
        });
      }

      if (url.endsWith('/admin/settings/notifications/email') && method === 'PUT') {
        expect((init?.headers as Record<string, string>)['X-Step-Up-Verified']).toBe('true');
        savedProvider = 'smtp';
        savedEnabled = true;
        return json({
          store_id: 'st-notif',
          provider_kind: 'smtp',
          enabled: true,
          from_name: 'Flagship Store',
          from_email: 'orders@flagship.example',
          reply_to_email: null,
          smtp_host: 'smtp.flagship.example',
          smtp_port: 587,
          smtp_tls_mode: 'starttls',
          smtp_username: 'mailer',
          has_credential: true,
          credential_hint: '****abcd',
          api_endpoint_url: null,
          notify_order_confirmed: true,
          notify_fulfillment_shipped: true,
          notify_refund_succeeded: true,
          last_tested_at: null,
          updated_at: '2026-12-06T10:00:00Z',
        });
      }

      if (url.endsWith('/admin/settings/notifications/email/test') && method === 'POST') {
        const queued = {
          id: 'del-notif-0001',
          store_id: 'st-notif',
          outbox_event_id: null,
          template_key: 'admin_test',
          locale: 'en-US',
          recipient_email_sha256: 'abc123def456abc123def456abc123def456abc123def456abc123def456abcd',
          subject: '[Flagship Store] FERQORA transactional email test',
          status: 'queued',
          attempts: 0,
          max_attempts: 6,
          next_attempt_at: '2026-12-06T10:01:00Z',
          provider_message_id: null,
          last_error_sanitized: null,
          sent_at: null,
          dead_lettered_at: null,
          created_at: '2026-12-06T10:01:00Z',
        };
        deliveries.push(queued);
        return json(queued, 202);
      }

      if (url.includes('/admin/notifications/email/deliveries')) {
        return json({ items: deliveries });
      }

      return json({}, 200);
    });

    render(
      <MemoryRouter initialEntries={['/settings/notifications']}>
        <ToastProvider>
          <AuthProvider>
            <AppRouter />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    await waitFor(
      () => {
        expect(
          screen.getByRole('heading', { name: 'Transactional Email Notifications' })
        ).toBeInTheDocument();
      },
      { timeout: 5000 }
    );

    const providerSelect = await screen.findByLabelText('Provider Adapter', {}, { timeout: 5000 });
    fireEvent.change(providerSelect, { target: { value: 'smtp' } });
    fireEvent.click(screen.getByLabelText('Enable transactional email delivery'));
    fireEvent.change(screen.getByLabelText(/Provider Credential/i), { target: { value: 'secret-pass-abcd' } });
    fireEvent.click(screen.getByRole('button', { name: /Save Email Settings/i }));

    await waitFor(
      () => {
        expect(screen.getByText('smtp active')).toBeInTheDocument();
      },
      { timeout: 5000 }
    );

    const recipientInput = screen.getByLabelText('Recipient Email');
    fireEvent.change(recipientInput, { target: { value: 'owner@ferqora.app' } });
    fireEvent.submit(screen.getByRole('button', { name: /Send Test Email/i }).closest('form')!);

    await waitFor(
      () => {
        expect(
          screen.getAllByText('[Flagship Store] FERQORA transactional email test').length
        ).toBeGreaterThanOrEqual(1);
      },
      { timeout: 5000 }
    );
  }, 15_000);
});
