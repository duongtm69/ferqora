import { FerqoraApiError, FerqoraClient } from '@ferqora/sdk';
import type { StorefrontRuntimeConfig } from './config';

export function createStorefrontClient(
  config: StorefrontRuntimeConfig,
  cartToken?: string
): FerqoraClient {
  return new FerqoraClient({
    baseUrl: config.apiBaseUrl,
    publishableKey: config.publishableKey,
    cartToken,
  });
}

export interface FriendlyError {
  readonly code: string;
  readonly message: string;
  readonly status?: number;
}

export function formatStorefrontError(err: unknown): FriendlyError {
  if (err instanceof FerqoraApiError) {
    const code = err.error?.code ?? `HTTP_${err.status}`;
    if (err.status === 429 || code === 'RATE_LIMIT_EXCEEDED') {
      return {
        code: 'RATE_LIMIT_EXCEEDED',
        message: 'Too many attempts. Please wait a moment before trying again.',
        status: 429,
      };
    }
    if (code === 'STALE_QUOTE' || code === 'QUOTE_FINGERPRINT_MISMATCH' || code === 'CHECKOUT_QUOTE_EXPIRED') {
      return {
        code,
        message: 'Your cart or pricing changed since this quote was calculated. Review the refreshed total below before placing your order.',
        status: err.status,
      };
    }
    if (code === 'INSUFFICIENT_STOCK') {
      return {
        code,
        message: err.error?.message || 'Requested quantity exceeds currently available stock.',
        status: err.status,
      };
    }
    if (code === 'SALES_PROHIBITED_IN_REGION' || code === 'MARKET_ACCESS_DENIED' || code === 'PRODUCT_NOT_AVAILABLE_IN_REGION') {
      return {
        code,
        message: err.error?.message || 'Sales to this destination are not permitted for one or more items in your cart.',
        status: err.status,
      };
    }
    if (code === 'MARKET_ACCESS_REQUIRES_REVIEW' || code === 'MARKET_ACCESS_CONDITIONS_UNMET') {
      return {
        code,
        message: err.error?.message || 'Sales to this destination are currently unavailable pending regional availability requirements.',
        status: err.status,
      };
    }
    if (code === 'SHIPPING_UNAVAILABLE' || code === 'SHIPPING_NOT_CONFIGURED_FOR_DESTINATION') {
      return {
        code,
        message: 'Delivery is currently unavailable to this shipping address (no shipping method configured for your destination).',
        status: err.status,
      };
    }
    if (
      code === 'TAX_CONFIGURATION_REQUIRED' ||
      code === 'TAX_JURISDICTION_BLOCKED' ||
      code === 'TAX_TEST_ONLY_FORBIDDEN_IN_PROD'
    ) {
      return {
        code,
        message:
          'Tax rules are not active for this destination yet. Checkout cannot proceed until merchant tax configuration is completed.',
        status: err.status,
      };
    }
    if (code === 'TAX_PROVIDER_UNAVAILABLE') {
      return {
        code,
        message:
          'Tax calculation service is temporarily unavailable. Please try again in a moment; checkout will not proceed without verified tax calculation.',
        status: err.status,
      };
    }
    if (
      code === 'PROVIDER_UNSUPPORTED_CURRENCY' ||
      code === 'PROVIDER_UNSUPPORTED_COUNTRY' ||
      code === 'PROVIDER_UNSUPPORTED_PAYMENT_METHOD' ||
      code === 'PROVIDER_PRECISION_RESTRICTION' ||
      code === 'PAYMENT_PROVIDER_NOT_ACTIVATED' ||
      code === 'PAYMENT_PROVIDER_SUSPENDED'
    ) {
      return {
        code,
        message:
          err.error?.message ||
          'The selected payment method is not available for this currency or destination.',
        status: err.status,
      };
    }
    if (code === 'COUPON_NOT_FOUND' || code === 'PROMOTION_NOT_ELIGIBLE' || code === 'COUPON_EXPIRED') {
      return {
        code,
        message: err.error?.message || 'That promotion code is invalid or does not apply to your cart.',
        status: err.status,
      };
    }
    return {
      code,
      message: err.error?.message || `Request failed (${err.status})`,
      status: err.status,
    };
  }
  if (err instanceof Error) {
    return { code: 'CLIENT_ERROR', message: err.message };
  }
  return { code: 'UNKNOWN_ERROR', message: 'An unexpected error occurred. Please try again.' };
}
