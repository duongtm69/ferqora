import React, { useEffect } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { StripePaymentForm } from '../components/StripePaymentForm';

const confirmPaymentMock = vi.fn();

vi.mock('@stripe/stripe-js', () => ({
  loadStripe: vi.fn((pk: string) =>
    pk.startsWith('pk_test_') || pk.startsWith('pk_live_')
      ? Promise.resolve({ confirmPayment: confirmPaymentMock })
      : Promise.resolve(null)
  ),
}));

vi.mock('@stripe/react-stripe-js', () => ({
  Elements: ({ children }: { children: React.ReactNode }) => (
    <div data-testid="mock-stripe-elements">{children}</div>
  ),
  PaymentElement: ({ onReady }: { onReady?: () => void }) => {
    useEffect(() => {
      onReady?.();
    }, [onReady]);
    return <div data-testid="mock-payment-element">Stripe Payment Element</div>;
  },
  useStripe: () => ({ confirmPayment: confirmPaymentMock }),
  useElements: () => ({ submit: vi.fn() }),
}));

describe('StripePaymentForm (Official Stripe Payment Element Integration)', () => {
  beforeEach(() => {
    confirmPaymentMock.mockReset();
    localStorage.clear();
    sessionStorage.clear();
  });

  it('rejects secret/restricted keys and invalid keys before loading Stripe.js', async () => {
    render(
      <StripePaymentForm
        publishableKey="sk_test_never_allowed_in_browser_0001"
        clientSecret="pi_test_123_secret_abc"
        amountLabel="$54.44"
        returnUrl="http://localhost:3000/order-confirmation"
        onSubmitted={vi.fn()}
      />
    );

    expect(await screen.findByTestId('stripe-init-error')).toBeInTheDocument();
    expect(screen.queryByTestId('mock-payment-element')).not.toBeInTheDocument();
  });

  it('mounts PaymentElement in test mode, calls confirmPayment, and never persists client_secret to storage', async () => {
    confirmPaymentMock.mockResolvedValueOnce({
      paymentIntent: { id: 'pi_test_123', status: 'processing' },
    });
    const onSubmitted = vi.fn();

    render(
      <StripePaymentForm
        publishableKey="pk_test_merchant_pub_key_000001"
        clientSecret="pi_test_123_secret_never_store_me"
        amountLabel="$54.44"
        returnUrl="http://localhost:3000/order-confirmation"
        stripeMode="test"
        quoteExpiresAt={new Date(Date.now() + 600_000).toISOString()}
        onSubmitted={onSubmitted}
      />
    );

    expect(screen.getByTestId('stripe-test-mode-banner')).toBeInTheDocument();
    expect(screen.getByTestId('mock-payment-element')).toBeInTheDocument();

    const payBtn = screen.getByTestId('stripe-submit-payment-btn');
    await waitFor(() => expect(payBtn).not.toBeDisabled());
    fireEvent.click(payBtn);

    await waitFor(() => expect(onSubmitted).toHaveBeenCalledWith('processing'));
    expect(confirmPaymentMock).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(localStorage)).not.toContain('pi_test_123_secret_never_store_me');
    expect(JSON.stringify(sessionStorage)).not.toContain('pi_test_123_secret_never_store_me');
  });

  it('displays customer-facing card decline errors and keeps order unsubmitted for safe retry', async () => {
    confirmPaymentMock.mockResolvedValueOnce({
      error: { type: 'card_error', message: 'Your card has insufficient funds.' },
    });
    const onSubmitted = vi.fn();

    render(
      <StripePaymentForm
        publishableKey="pk_test_merchant_pub_key_000001"
        clientSecret="pi_test_decline_secret_001"
        amountLabel="$54.44"
        returnUrl="http://localhost:3000/order-confirmation"
        quoteExpiresAt={new Date(Date.now() + 600_000).toISOString()}
        onSubmitted={onSubmitted}
      />
    );

    const payBtn = screen.getByTestId('stripe-submit-payment-btn');
    await waitFor(() => expect(payBtn).not.toBeDisabled());
    fireEvent.click(payBtn);

    const alert = await screen.findByTestId('stripe-payment-error');
    expect(alert).toHaveTextContent('Your card has insufficient funds.');
    expect(onSubmitted).not.toHaveBeenCalled();
  });

  it('blocks payment submission when the checkout quote has expired', async () => {
    const onSubmitted = vi.fn();
    render(
      <StripePaymentForm
        publishableKey="pk_test_merchant_pub_key_000001"
        clientSecret="pi_test_expired_secret_001"
        amountLabel="$54.44"
        returnUrl="http://localhost:3000/order-confirmation"
        quoteExpiresAt={new Date(Date.now() - 60_000).toISOString()}
        onSubmitted={onSubmitted}
      />
    );

    const payBtn = screen.getByTestId('stripe-submit-payment-btn');
    expect(payBtn).toBeDisabled();
    expect(payBtn).toHaveTextContent('Quote Expired');
    expect(confirmPaymentMock).not.toHaveBeenCalled();
  });

  it('supports user cancellation cleanly without submitting payment', async () => {
    const onCancel = vi.fn();
    render(
      <StripePaymentForm
        publishableKey="pk_test_merchant_pub_key_000001"
        clientSecret="pi_test_cancel_secret_001"
        amountLabel="$54.44"
        returnUrl="http://localhost:3000/order-confirmation"
        onSubmitted={vi.fn()}
        onCancel={onCancel}
      />
    );

    fireEvent.click(screen.getByTestId('stripe-cancel-payment-btn'));
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(confirmPaymentMock).not.toHaveBeenCalled();
  });
});
