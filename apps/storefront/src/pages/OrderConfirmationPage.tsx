import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Check, CheckCircle2, Clock, Copy, KeyRound, PackageSearch, RefreshCw, ShieldAlert } from 'lucide-react';
import type { Order } from '@ferqora/sdk';
import { useCart } from '../features/cart/CartContext';
import { useStorefront } from '../features/theme/ThemeContext';
import { EmptyState, StatusBadge } from '../components/States';
import { formatMoney } from '../lib/money';
import { formatStorefrontError } from '../lib/sdk';
import { applySeoMetadata } from '../lib/seo';

function paymentStatusTone(status: string): 'success' | 'warning' | 'danger' | 'neutral' {
  if (status === 'paid' || status === 'captured') return 'success';
  if (status === 'failed' || status === 'cancelled') return 'danger';
  return 'warning';
}

export default function OrderConfirmationPage(): React.JSX.Element {
  const { client, config, theme } = useStorefront();
  const { lastReceipt } = useCart();

  const [liveOrder, setLiveOrder] = useState<Order | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [refreshError, setRefreshError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    applySeoMetadata({
      title: `Order Confirmation — ${theme.brandName}`,
      description: 'Your order reference and one-time guest lookup token.',
      canonicalPath: '/order-confirmation',
    });
  }, [theme.brandName]);

  // Automatically trigger server-side reconciliation when returning from Stripe 3DS/redirect
  useEffect(() => {
    if (typeof window === 'undefined' || !lastReceipt) return;
    const params = new URLSearchParams(window.location.search);
    if (!params.has('payment_intent') && !params.has('redirect_status')) return;
    const { confirmation: recConf, paymentProvider: recProvider } = lastReceipt;
    if (!recConf.guest_lookup_token) return;
    let active = true;
    (async () => {
      try {
        if (
          recProvider === 'stripe_v1' &&
          recConf.payment_intent_id &&
          typeof client.reconcileStorefrontPaymentIntent === 'function'
        ) {
          try {
            await client.reconcileStorefrontPaymentIntent(recConf.payment_intent_id);
          } catch {
            // Best-effort reconciliation; guest order lookup remains authoritative
          }
        }
        const order = await client.lookupGuestOrder(
          recConf.order_number,
          recConf.guest_lookup_token!
        );
        if (active) setLiveOrder(order);
      } catch {
        // User can also retry manually with the Refresh Live Status button
      }
    })();
    return () => {
      active = false;
    };
  }, [client, lastReceipt]);

  if (!lastReceipt) {
    return (
      <EmptyState
        title="No recent order confirmation in this session"
        description="Already placed an order? Use your order number and guest lookup token to view live status."
        action={
          <Link to="/orders/lookup" className="sf-btn sf-btn-primary">
            <PackageSearch size={16} aria-hidden="true" />
            Look up an order
          </Link>
        }
      />
    );
  }

  const { confirmation, quote, customerEmail, paymentProvider } = lastReceipt;
  const currentPaymentStatus =
    liveOrder?.payment_status ??
    (confirmation.status === 'completed'
      ? 'paid'
      : confirmation.status === 'requires_action'
        ? 'requires_action'
        : 'pending');
  const currentOrderStatus = liveOrder?.order_status ?? 'pending_payment';

  const handleCopyToken = async () => {
    if (!confirmation.guest_lookup_token) return;
    try {
      await navigator.clipboard.writeText(confirmation.guest_lookup_token);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  const handleRefreshLiveStatus = async () => {
    if (!confirmation.guest_lookup_token) return;
    setRefreshing(true);
    setRefreshError(null);
    try {
      // Server-side reconciliation against Stripe when applicable (never trusts URL redirect_status!)
      if (
        paymentProvider === 'stripe_v1' &&
        confirmation.payment_intent_id &&
        typeof client.reconcileStorefrontPaymentIntent === 'function'
      ) {
        try {
          await client.reconcileStorefrontPaymentIntent(confirmation.payment_intent_id);
        } catch {
          // Best-effort reconciliation; guest order lookup remains authoritative
        }
      }
      const order = await client.lookupGuestOrder(confirmation.order_number, confirmation.guest_lookup_token);
      setLiveOrder(order);
    } catch (err) {
      setRefreshError(formatStorefrontError(err).message);
    } finally {
      setRefreshing(false);
    }
  };

  const isPaid = currentPaymentStatus === 'paid';
  const isFailed = currentPaymentStatus === 'failed' || currentPaymentStatus === 'voided';

  return (
    <div style={{ maxWidth: 820, margin: '0 auto', display: 'flex', flexDirection: 'column', gap: 20 }}>
      <section className="sf-card" data-testid="order-confirmation-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 14 }}>
          {isPaid ? (
            <CheckCircle2 size={32} color="var(--sf-success-text)" aria-hidden="true" />
          ) : isFailed ? (
            <ShieldAlert size={32} color="var(--sf-danger-text)" aria-hidden="true" />
          ) : (
            <Clock size={32} color="var(--sf-warning-text)" aria-hidden="true" />
          )}
          <div>
            <h1 style={{ fontSize: 'clamp(22px, 3vw, 30px)' }}>
              {isPaid
                ? 'Order Confirmed & Paid'
                : isFailed
                  ? 'Payment Failed — Order Not Paid'
                  : 'Order Placed — Payment Pending Confirmation'}
            </h1>
            <p style={{ margin: '4px 0 0', color: 'var(--sf-text-secondary)', fontSize: 14 }}>
              Order <strong className="sf-mono" data-testid="confirmed-order-number">{confirmation.order_number}</strong> · Confirmation for {customerEmail}
            </p>
          </div>
        </div>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 16 }}>
          <StatusBadge label={`Order: ${currentOrderStatus}`} tone={isPaid ? 'success' : 'neutral'} />
          <StatusBadge
            label={`Payment: ${currentPaymentStatus}`}
            tone={paymentStatusTone(currentPaymentStatus)}
          />
          {liveOrder ? (
            <StatusBadge label={`Fulfillment: ${liveOrder.fulfillment_status}`} tone="neutral" />
          ) : null}
        </div>

        {!isPaid && !isFailed ? (
          <div className="sf-alert sf-alert-warning" role="status" style={{ marginBottom: 16 }} data-testid="payment-pending-notice">
            <Clock size={18} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
            <span>
              {paymentProvider === 'manual_v1'
                ? 'Your order has been reserved and awaits manual payment verification by the merchant. Payment is NOT marked paid until confirmed.'
                : 'Your Payment Intent has been created and awaits authoritative provider webhook confirmation. Payment will show as paid once settled.'}
            </span>
          </div>
        ) : null}

        {isFailed ? (
          <div className="sf-alert sf-alert-error" role="alert" style={{ marginBottom: 16 }} data-testid="payment-failed-notice">
            <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
            <span>
              The payment attempt did not succeed. Your order has not been charged. You may start a new cart or contact the merchant.
            </span>
          </div>
        ) : null}

        {confirmation.guest_lookup_token ? (
          <div
            style={{
              background: 'var(--sf-bg-canvas)',
              border: '1px solid var(--sf-border-subtle)',
              borderRadius: 12,
              padding: 16,
              marginBottom: 18,
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
              <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 14 }}>
                <KeyRound size={16} aria-hidden="true" />
                One-Time Guest Order Lookup Token (Save This Now)
              </strong>
              <button
                type="button"
                className="sf-btn sf-btn-secondary"
                style={{ minHeight: 36, padding: '6px 12px', fontSize: 13 }}
                onClick={() => void handleCopyToken()}
              >
                {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                {copied ? 'Copied' : 'Copy token'}
              </button>
            </div>
            <div className="sf-token-box" data-testid="guest-lookup-token">
              {confirmation.guest_lookup_token}
            </div>
            <p style={{ margin: 0, fontSize: 12, color: 'var(--sf-text-secondary)' }}>
              For your privacy, only a cryptographic hash is stored on the server and this token is never placed in public URLs.
            </p>
          </div>
        ) : null}

        {refreshError ? (
          <div className="sf-alert sf-alert-error" role="alert" style={{ marginBottom: 14 }}>
            {refreshError}
          </div>
        ) : null}

        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          {confirmation.guest_lookup_token ? (
            <button
              type="button"
              className="sf-btn sf-btn-secondary"
              disabled={refreshing}
              onClick={() => void handleRefreshLiveStatus()}
              data-testid="refresh-order-status-btn"
            >
              <RefreshCw size={15} aria-hidden="true" />
              {refreshing ? 'Checking server status...' : 'Refresh Live Payment & Order Status'}
            </button>
          ) : null}
          <Link to="/orders/lookup" className="sf-btn sf-btn-primary">
            <PackageSearch size={15} aria-hidden="true" />
            Open Guest Order Lookup
          </Link>
          <Link to="/products" className="sf-btn sf-btn-ghost">
            Continue Shopping
          </Link>
        </div>
      </section>

      <section className="sf-card" aria-label="Confirmed order summary">
        <h2 style={{ fontSize: 18, marginBottom: 12 }}>Authoritative Financial Summary</h2>
        <div className="sf-summary-row">
          <span>Subtotal</span>
          <span className="sf-tabular">{formatMoney(liveOrder?.subtotal ?? quote.subtotal, config.defaultLocale)}</span>
        </div>
        {(liveOrder?.discount_total ?? quote.discount_total).amount_minor > 0 ? (
          <div className="sf-summary-row" style={{ color: 'var(--sf-success-text)' }}>
            <span>Discounts</span>
            <span className="sf-tabular">
              -{formatMoney(liveOrder?.discount_total ?? quote.discount_total, config.defaultLocale)}
            </span>
          </div>
        ) : null}
        <div className="sf-summary-row">
          <span>Shipping</span>
          <span className="sf-tabular">
            {formatMoney(liveOrder?.shipping_total ?? quote.shipping_total, config.defaultLocale)}
          </span>
        </div>
        <div className="sf-summary-row">
          <span>{quote.tax_inclusive ? 'Tax (included)' : 'Tax'}</span>
          <span className="sf-tabular">{formatMoney(liveOrder?.tax_total ?? quote.tax_total, config.defaultLocale)}</span>
        </div>
        <div className="sf-summary-row sf-summary-total">
          <span>Total</span>
          <span className="sf-tabular">{formatMoney(liveOrder?.total ?? quote.grand_total, config.defaultLocale)}</span>
        </div>
      </section>
    </div>
  );
}
