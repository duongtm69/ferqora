import React, { useEffect, useMemo, useState } from 'react';
import { loadStripe, type Stripe } from '@stripe/stripe-js';
import { Elements, PaymentElement, useElements, useStripe } from '@stripe/react-stripe-js';
import { AlertTriangle, Lock, ShieldCheck } from 'lucide-react';

export interface StripePaymentFormProps {
  readonly publishableKey: string;
  readonly clientSecret: string;
  readonly amountLabel: string;
  readonly returnUrl: string;
  readonly quoteExpiresAt?: string;
  readonly stripeMode?: 'test' | 'live' | null;
  readonly onSubmitted: (reportedStatus: string) => void;
  readonly onCancel?: () => void;
}

const stripeInstanceCache = new Map<string, Promise<Stripe | null>>();

function getStripePromise(publishableKey: string): Promise<Stripe | null> {
  if (!publishableKey.startsWith('pk_test_') && !publishableKey.startsWith('pk_live_')) {
    return Promise.resolve(null);
  }
  const existing = stripeInstanceCache.get(publishableKey);
  if (existing) return existing;
  const created = loadStripe(publishableKey);
  stripeInstanceCache.set(publishableKey, created);
  return created;
}

interface InnerPaymentFormProps {
  readonly amountLabel: string;
  readonly returnUrl: string;
  readonly quoteExpiresAt?: string;
  readonly onSubmitted: (reportedStatus: string) => void;
  readonly onCancel?: () => void;
}

function InnerStripePaymentForm({
  amountLabel,
  returnUrl,
  quoteExpiresAt,
  onSubmitted,
  onCancel,
}: InnerPaymentFormProps): React.JSX.Element {
  const stripe = useStripe();
  const elements = useElements();

  const [elementReady, setElementReady] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [infoNotice, setInfoNotice] = useState<string | null>(null);

  const isQuoteExpired = useMemo(() => {
    if (!quoteExpiresAt) return false;
    const expMs = Date.parse(quoteExpiresAt);
    return Number.isFinite(expMs) && Date.now() >= expMs;
  }, [quoteExpiresAt]);

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (submitting) return;

    if (quoteExpiresAt) {
      const expMs = Date.parse(quoteExpiresAt);
      if (Number.isFinite(expMs) && Date.now() >= expMs) {
        setErrorMessage(
          'Your checkout quote has expired. Please refresh your quote before submitting payment.'
        );
        return;
      }
    }

    if (!stripe || !elements) {
      setErrorMessage('Payment form is still initializing. Please wait a moment and try again.');
      return;
    }

    setSubmitting(true);
    setErrorMessage(null);
    setInfoNotice(null);

    try {
      const result = await stripe.confirmPayment({
        elements,
        confirmParams: {
          return_url: returnUrl,
        },
        redirect: 'if_required',
      });

      if (result.error) {
        if (result.error.type === 'card_error' || result.error.type === 'validation_error') {
          setErrorMessage(
            result.error.message ?? 'Your payment method was declined. Please check your details.'
          );
        } else {
          setErrorMessage(
            result.error.message ??
              'Unable to submit payment right now. Your order status will remain pending until confirmed.'
          );
        }
        return;
      }

      const reportedStatus = result.paymentIntent?.status ?? 'processing';
      if (reportedStatus === 'processing') {
        setInfoNotice(
          'Your payment is processing. Final confirmation will appear once verified by the server.'
        );
      } else if (reportedStatus === 'requires_action') {
        setInfoNotice('Additional authentication is required by your card issuer.');
      }

      // IMPORTANT: Never mark an order paid solely from client-side PaymentElement response.
      // Hand off to OrderConfirmationPage for authoritative server-side reconciliation.
      onSubmitted(reportedStatus);
    } catch {
      setErrorMessage(
        'A network error occurred while communicating with Stripe. Do not retry blindly — check your order status.'
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <form
      onSubmit={(e) => void handleSubmit(e)}
      data-testid="stripe-payment-element-form"
      aria-label="Stripe Card Payment Form"
      style={{ display: 'flex', flexDirection: 'column', gap: 14 }}
    >
      {errorMessage ? (
        <div className="sf-alert sf-alert-error" role="alert" data-testid="stripe-payment-error">
          <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
          <span>{errorMessage}</span>
        </div>
      ) : null}

      {infoNotice ? (
        <div className="sf-alert sf-alert-info" role="status" data-testid="stripe-payment-status">
          <span>{infoNotice}</span>
        </div>
      ) : null}

      <div
        style={{
          padding: 14,
          borderRadius: 10,
          border: '1px solid var(--sf-border)',
          background: 'var(--sf-bg-surface)',
        }}
      >
        <PaymentElement
          onReady={() => setElementReady(true)}
          onLoadError={() =>
            setErrorMessage(
              'Unable to load Stripe Payment Element. Verify your browser connection or choose Manual Bank Transfer.'
            )
          }
        />
      </div>

      <div className="sf-alert sf-alert-info" style={{ fontSize: 12 }}>
        <ShieldCheck size={15} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
        <span>
          Card details are tokenized directly inside Stripe Payment Element. Authoritative payment
          confirmation is established exclusively by server-side webhook verification.
        </span>
      </div>

      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
        <button
          type="submit"
          className="sf-btn sf-btn-primary"
          style={{ flex: 1 }}
          disabled={submitting || !stripe || !elements || !elementReady || isQuoteExpired}
          data-testid="stripe-submit-payment-btn"
        >
          <Lock size={15} aria-hidden="true" />
          {submitting
            ? 'Submitting payment...'
            : isQuoteExpired
              ? 'Quote Expired — Re-quote Required'
              : `Pay ${amountLabel}`}
        </button>

        {onCancel ? (
          <button
            type="button"
            className="sf-btn sf-btn-secondary"
            disabled={submitting}
            onClick={onCancel}
            data-testid="stripe-cancel-payment-btn"
          >
            Cancel
          </button>
        ) : null}
      </div>
    </form>
  );
}

export function StripePaymentForm({
  publishableKey,
  clientSecret,
  amountLabel,
  returnUrl,
  quoteExpiresAt,
  stripeMode,
  onSubmitted,
  onCancel,
}: StripePaymentFormProps): React.JSX.Element {
  const [loadFailed, setLoadFailed] = useState(false);

  const isValidPublishableKey =
    publishableKey.startsWith('pk_test_') || publishableKey.startsWith('pk_live_');

  const stripePromise = useMemo(() => {
    if (!isValidPublishableKey) return null;
    return getStripePromise(publishableKey);
  }, [isValidPublishableKey, publishableKey]);

  useEffect(() => {
    let active = true;
    if (!stripePromise) {
      setLoadFailed(true);
      return;
    }
    setLoadFailed(false);
    stripePromise
      .then((instance) => {
        if (active && !instance) {
          setLoadFailed(true);
        }
      })
      .catch(() => {
        if (active) setLoadFailed(true);
      });
    return () => {
      active = false;
    };
  }, [stripePromise]);

  if (!isValidPublishableKey || loadFailed || !stripePromise) {
    return (
      <div className="sf-alert sf-alert-error" role="alert" data-testid="stripe-init-error">
        <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
        <span>
          Stripe payment form could not be initialized. Verify the merchant publishable key
          configuration or complete your order via Manual Bank Transfer.
        </span>
      </div>
    );
  }

  return (
    <div data-testid="stripe-elements-container">
      {stripeMode === 'test' ? (
        <div
          className="sf-alert sf-alert-warning"
          style={{ marginBottom: 12, fontSize: 12 }}
          data-testid="stripe-test-mode-banner"
        >
          <span>
            <strong>Stripe Test Mode:</strong> Use Stripe test cards only. No real charges will be
            processed.
          </span>
        </div>
      ) : null}
      <Elements
        stripe={stripePromise}
        options={{
          clientSecret,
          appearance: { theme: 'stripe' },
        }}
      >
        <InnerStripePaymentForm
          amountLabel={amountLabel}
          returnUrl={returnUrl}
          quoteExpiresAt={quoteExpiresAt}
          onSubmitted={onSubmitted}
          onCancel={onCancel}
        />
      </Elements>
    </div>
  );
}
