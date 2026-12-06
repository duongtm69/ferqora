import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { StorefrontProvider } from '../features/theme/ThemeContext';
import { CartProvider } from '../features/cart/CartContext';
import { StorefrontRoutes } from '../App';

describe('P5-12D Storefront Privacy & Data Rights Portal (/privacy)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('never pre-checks optional marketing or analytics consents and submits anti-enumeration DSAR', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const ok = (payload: unknown, status = 200) =>
        new Response(JSON.stringify(payload), {
          status,
          headers: { 'content-type': 'application/json' },
        });
      if (url.includes('/storefront/theme')) {
        return ok({
          theme_id: 'starter',
          theme_version: '1.0.0',
          revision: 1,
          is_system_default: true,
          tokens_json: {},
          sections_json: {},
          navigation_json: {},
          layout_json: {},
          components_json: {},
          assets_json: {},
          responsive_json: {},
        });
      }
      if (url.includes('/storefront/categories')) {
        return ok({ items: [] });
      }
      if (url.includes('/storefront/privacy/dsar') && init?.method === 'POST') {
        return ok(
          {
            dsar_id: '550e8400-e29b-41d4-a716-446655440099',
            request_type: 'export',
            status: 'identity_verification_required',
            verification_required: true,
            replayed: false,
            message:
              'Your privacy request has been received. If matching records exist for this store, identity verification is required before fulfillment.',
          },
          202
        );
      }
      return ok({});
    });

    render(
      <MemoryRouter initialEntries={['/privacy']}>
        <StorefrontProvider>
          <CartProvider>
            <StorefrontRoutes />
          </CartProvider>
        </StorefrontProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByTestId('storefront-privacy-page')).toBeInTheDocument();
    });

    // Optional marketing and analytics checkboxes MUST NOT be pre-checked!
    const marketingBox = screen.getByTestId('marketing-opt-in-checkbox') as HTMLInputElement;
    const analyticsBox = screen.getByTestId('analytics-opt-in-checkbox') as HTMLInputElement;
    expect(marketingBox.checked).toBe(false);
    expect(analyticsBox.checked).toBe(false);

    // Submit anti-enumeration DSAR request
    fireEvent.change(screen.getByLabelText(/Email Address/i), {
      target: { value: 'nguyen.van.a@example.com' },
    });
    fireEvent.click(screen.getByTestId('sf-submit-dsar-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('dsar-intake-confirmation')).toBeInTheDocument();
    });
    expect(screen.getByTestId('dsar-intake-confirmation')).toHaveTextContent(
      'identity_verification_required'
    );
  });
});
