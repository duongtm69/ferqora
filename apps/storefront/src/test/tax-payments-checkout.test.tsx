import { describe, expect, it } from 'vitest';
import { FerqoraApiError } from '@ferqora/sdk';
import { formatStorefrontError } from '../lib/sdk';

describe('P5-12C Storefront Tax & Payment Capability Fail-Closed Error UX', () => {
  it('formats TAX_CONFIGURATION_REQUIRED clearly without exposing internal secrets', () => {
    const err = new FerqoraApiError(422, {
      code: 'TAX_CONFIGURATION_REQUIRED',
      message: 'Tax configuration is required for destination country DE',
      request_id: 'req-1',
    });
    const formatted = formatStorefrontError(err);
    expect(formatted.code).toBe('TAX_CONFIGURATION_REQUIRED');
    expect(formatted.message).toMatch(/Tax rules are not active/i);
  });

  it('formats TAX_PROVIDER_UNAVAILABLE fail-closed message without silently allowing zero tax', () => {
    const err = new FerqoraApiError(409, {
      code: 'TAX_PROVIDER_UNAVAILABLE',
      message: 'Tax provider unavailable',
      request_id: 'req-2',
    });
    const formatted = formatStorefrontError(err);
    expect(formatted.code).toBe('TAX_PROVIDER_UNAVAILABLE');
    expect(formatted.message).toMatch(/temporarily unavailable/i);
  });

  it('formats PROVIDER_UNSUPPORTED_CURRENCY and PROVIDER_UNSUPPORTED_PAYMENT_METHOD cleanly', () => {
    const ccyErr = new FerqoraApiError(422, {
      code: 'PROVIDER_UNSUPPORTED_CURRENCY',
      message: "Payment provider 'stripe_v1' does not support currency 'ISK'",
      request_id: 'req-3',
    });
    const methodErr = new FerqoraApiError(422, {
      code: 'PROVIDER_UNSUPPORTED_PAYMENT_METHOD',
      message: "Payment provider 'stripe_v1' does not support payment method 'manual_offline'",
      request_id: 'req-4',
    });
    expect(formatStorefrontError(ccyErr).code).toBe('PROVIDER_UNSUPPORTED_CURRENCY');
    expect(formatStorefrontError(methodErr).code).toBe('PROVIDER_UNSUPPORTED_PAYMENT_METHOD');
  });
});
